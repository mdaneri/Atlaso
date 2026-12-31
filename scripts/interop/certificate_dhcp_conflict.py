"""Run DHCP conflict acceptance after the ordinary trusted-host admission."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import time
import uuid
from argparse import Namespace
from pathlib import Path

from certificate_ca_rotation import settle_address_ca
from certificate_handoff_native import (
    Client,
    Refusal,
    clean_baseline,
    edit,
    evidence_values,
    restore_original,
    saved_fields,
    submit,
    wait_task,
)
from certificate_iso_bootstrap import sudo_read
from certificate_peer_proof import publish
from certificate_peer_transport import PinnedApplianceSession

from scripts.interop.dhcp_conflict_fixture import Plan, verify_capture

SYSTEMD_BUILD = "257.13-6.3.ph5"
NETWORKD_SHA256 = "31cae328df75001784a3c14d49373284501d2b28f9b9fff236e4c7b1cdda272c"


def require_photon_build(session, password):
    """Require the fixed RPM version and the corresponding running networkd executable.

    Args:
        session: Pinned SSH session on the admitted appliance.
        password: Appliance administrator password passed to the bounded sudo read.
    """
    pid_query = "systemctl show -p MainPID --value systemd-networkd.service"
    pid = session.command(pid_query).decode("ascii").strip()
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or int(pid) <= 1:
        raise Refusal("dhcp_conflict_requires_fixed_running_networkd")
    package = sudo_read(session, "rpm -q --qf '%{VERSION}-%{RELEASE}\\n' systemd", password).decode("ascii").strip()
    executable = f"/proc/{pid}/exe"
    measured = sudo_read(session, f"sha256sum {executable}", password).decode("ascii").split()
    if (package != SYSTEMD_BUILD or measured != [NETWORKD_SHA256, executable]
            or session.command(pid_query).decode("ascii").strip() != pid):
        raise Refusal("dhcp_conflict_requires_fixed_running_networkd")
    return {"systemd": SYSTEMD_BUILD, "running_networkd_sha256": NETWORKD_SHA256}


def private_peer_capture(peer, args, evidence, apply):
    """Run one bounded peer process and retrieve the original Ethernet capture.

    Args:
        peer: Pinned SSH transport to the admitted Alpine peer.
        args: Validated private-interface and DHCP lease plan.
        evidence: Base output path for the fixture receipts and capture.
        apply: Callback that submits the appliance change and follows its task.
    """
    remote = "/run/atlaso-dhcp-conflict-" + uuid.uuid4().hex
    source = Path(__file__).with_name("dhcp_conflict_fixture.py").read_bytes()
    stage = f"umask 077; mkdir {remote}; cat > {remote}/fixture.py; sha256sum {remote}/fixture.py"
    peer.topology_guard()
    installed = peer.command("sudo -n sh -ec " + shlex.quote(stage), source).decode("ascii").split()
    if installed != [hashlib.sha256(source).hexdigest(), f"{remote}/fixture.py"]:
        raise Refusal("peer_dhcp_fixture_source_changed")
    publish(evidence.with_suffix(".dhcp-peer-intent.json"), {
        "schema": 1, "peer_path": remote, "source_sha256": installed[0],
        "occupied_address": str(args.occupied), "peer_mac": args.peer_mac.hex(":"),
    })
    words = [
        "python3", f"{remote}/fixture.py", "serve", "--peer-cidr", str(args.peer),
        "--baseline", str(args.baseline), "--occupied", str(args.occupied),
        "--client-mac", args.client_mac.hex(":"), "--peer-mac", args.peer_mac.hex(":"),
        "--capture", f"{remote}/wire.pcap", "--ready", f"{remote}/ready", "--seconds", "75",
    ]
    if args.replacement is not None:
        words += ["--replacement", str(args.replacement)]
    alias = f"{args.occupied}/32"
    runner = (
        "set -eu; added=0; stop_attempted=0; "
        "restore() { status=$?; trap - EXIT; set +e; "
        f"if [ \"$added\" = 1 ]; then ip addr del {alias} dev eth1 || status=10; fi; "
        "if [ \"$stop_attempted\" = 1 ]; then rc-service dnsmasq start >/dev/null 2>&1 || status=11; fi; "
        "exit \"$status\"; }; trap restore EXIT; trap 'exit 12' HUP INT TERM; "
        "rc-service dnsmasq status >/dev/null; stop_attempted=1; rc-service dnsmasq stop >/dev/null; "
        f"ip addr add {alias} dev eth1; added=1; {shlex.join(words)}"
    )
    if peer.transport is None:
        raise Refusal("dhcp_conflict_peer_transport_inactive")
    with peer.transport.open_session(timeout=8) as channel:
        channel.exec_command("sudo -n sh -ec " + shlex.quote(runner))
        deadline = time.monotonic() + 8
        while True:
            peer.topology_guard()
            readiness = peer.command(f"sudo -n sh -c 'test -s {remote}/ready && echo ready || echo pending'")
            if readiness.strip() == b"ready":
                break
            if channel.exit_status_ready() or time.monotonic() >= deadline:
                raise Refusal("peer_dhcp_fixture_not_ready")
            time.sleep(0.25)
        try:
            result = apply()
        finally:
            deadline = time.monotonic() + 85
            while not channel.exit_status_ready() and time.monotonic() < deadline:
                time.sleep(0.25)
            if channel.exit_status_ready():
                fixture_exit = channel.recv_exit_status()
                pcap = peer.command(f"sudo -n cat {remote}/wire.pcap")
                with evidence.with_suffix(".dhcp.pcap").open("xb") as output:
                    output.write(pcap)
            else:
                raise Refusal("peer_dhcp_fixture_exit_unproven")
        if fixture_exit != 0:
            raise Refusal("peer_dhcp_fixture_or_restoration_failed")
        peer.topology_guard()
    return result


def exercise(plan, fixture, peer, client, fields, before, password, original_dns, evidence_path, measured):
    """Exercise one pool outcome and restore the exact admitted static baseline.

    Args:
        plan: Receipt-bound handoff scenario and appliance identity.
        fixture: Original peer fixture and its reserved DHCP address.
        peer: Pinned peer transport to the private LAN.
        client: Authenticated management client at the original static address.
        fields: Original desired management interface settings.
        before: Original verified TLS identity.
        password: Appliance administrator password held in memory.
        original_dns: Original resolver and upstream DNS settings.
        evidence_path: Base output path for the wire and Apply evidence.
        measured: Verified running networkd package and executable identity.
    """
    baseline = plan["peer_transport"]["baseline_address"]
    occupied = fixture["lease_address"]
    replacement = plan["static_candidate_address"] if plan["scenario"] == "dhcp-conflict-replacement" else None
    if fields["ipv4_method"] != "static" or fields["check_duplicate_ip_addresses"] is not True:
        raise Refusal("dhcp_conflict_requires_static_baseline_with_duplicate_checks")
    # A link-local fallback could succeed before the exhausted-pool rollback.
    _, page = client.request("/ui/management/physical-interfaces")
    fallback = re.findall(r'<input class="switch-input" type="checkbox" name="enabled" ([^>]*)>', page)
    if len(fallback) != 1 or fallback[0].strip():
        raise Refusal("dhcp_conflict_requires_applied_link_local_fallback_disabled")
    args = Plan.parse(Namespace(
        peer_cidr=fixture["peer_cidr"], baseline=baseline, occupied=occupied, replacement=replacement,
        client_mac=fixture["appliance_mac"].replace("-", ":"),
        peer_mac=plan["trusted_host"]["peer_private_adapter"]["mac"].replace("-", ":"),
    ))
    username = plan.get("username", "admin")
    clients = [client]
    if replacement:
        clients.append(Client("https://" + replacement, plan["ca_path"], peer=peer, connect_ip=replacement))
    changed = dict(fields, ipv4_method="dhcp", ip_cidr="", gateway="")

    def apply():
        edit(client, plan["interface"], changed, plan["mac"])
        job_id, status_path = submit(client, include_generated_dns=True)
        publish(evidence_path.with_suffix(".dhcp-apply.json"), {"job_id": job_id, "status_path": status_path})
        task, _ = wait_task(clients, status_path, username, password)
        return task

    task = private_peer_capture(peer, args, evidence_path, apply)
    capture = evidence_path.with_suffix(".dhcp.pcap")
    try:
        wire = verify_capture(capture, args)
    except ValueError:
        raise Refusal("dhcp_conflict_wire_capture_incomplete") from None
    if True in evidence_values(task, "dry_run"):
        raise Refusal("dry_run_not_native_evidence")
    if replacement:
        if task.get("status") != "succeeded":
            raise Refusal("replacement_address_apply_failed")
        candidate = clients[1]
        candidate.login(username, password)
        candidate.json("/openapi.json")
        row, _ = candidate.interface(plan["interface"])
        if saved_fields(row) != changed:
            raise Refusal("replacement_desired_interface_mismatch")
        settle_address_ca(candidate, username, password, evidence_path.with_suffix(".replacement-ca.json"))
        clean_baseline(candidate)
        with PinnedApplianceSession(
            peer, replacement, plan["appliance_user"], password, plan["appliance_ssh_host_key"]
        ) as session:
            # Require systemd's DHCP lease, independently of HTTPS and the wire ACK.
            links = json.loads(session.command("ip -j -4 addr show dev eth0"))
            index = session.command("cat /sys/class/net/eth0/ifindex").decode("ascii").strip()
            if not re.fullmatch(r"[1-9][0-9]{0,9}", index):
                raise Refusal("replacement_native_dhcp_lease_missing")
            lease = set(sudo_read(session, f"cat /run/systemd/netif/leases/{index}", password).decode("ascii").splitlines())
            addresses = [
                item["local"] for link in links for item in link.get("addr_info", [])
            ]
            if (
                addresses != [replacement] or f"ADDRESS={replacement}" not in lease
                or f"SERVER_ADDRESS={args.peer.ip}" not in lease
            ):
                raise Refusal("replacement_native_dhcp_lease_missing")
        observed = {"replacement_tls": candidate.tls_identity()}
    else:
        if (
            task.get("status") != "failed"
            or "address activation" not in evidence_values(task, "failing_layer")
            or "rolled back" not in evidence_values(task, "management_handoff")
        ):
            raise Refusal("exhausted_pool_rollback_not_proven")
        client.json("/openapi.json")
        if client.tls_identity() != before:
            raise Refusal("exhausted_pool_original_tls_identity_changed")
        observed = {"rollback_tls": before}
    restored = restore_original(
        clients, plan, fields, before, username, password, original_dns,
        ca_evidence=evidence_path.with_suffix(".restored-ca.json"),
    )
    with PinnedApplianceSession(peer, baseline, plan["appliance_user"], password, plan["appliance_ssh_host_key"]) as session:
        links = json.loads(session.command("ip -j -4 addr show dev eth0"))
        addresses = [item["local"] for link in links for item in link.get("addr_info", [])]
        routes = json.loads(session.command("ip -j -4 route show table 100"))
        if addresses != [baseline] or not any(
            route.get("dev") == "eth0" and route.get("dst") == str(args.peer.network)
            and route.get("prefsrc") == baseline and route.get("scope") == "link"
            for route in routes
        ):
            raise Refusal("dhcp_conflict_restored_address_or_route_missing")
    peer.topology_guard()
    return {
        "running_package": measured, "wire": wire, "wire_capture": str(capture),
        "wire_capture_sha256": hashlib.sha256(capture.read_bytes()).hexdigest(),
        "apply_status": task["status"], **observed, **restored,
    }
