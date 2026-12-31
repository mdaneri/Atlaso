"""Trusted operator admission for a fresh, single-host vSphere DHCP fixture."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
import ssl
import subprocess
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from pyVim.connect import Disconnect, SmartConnect
from pyVmomi import vim

from scripts.installation.inspection import (
    guest_program,
    helper_inputs,
    validate_report,
)
from scripts.interop.vsphere_topology import inspect_pair

ROOT = Path(__file__).resolve().parents[2]
ROLES = ("appliance", "peer")


def _require(ok: object) -> None:
    if not ok:
        raise ValueError("vSphere fixture admission refused")


def _digest(value: str) -> str:
    _require(re.fullmatch("[a-f0-9]{64}", value))
    return value


def _unique(items: list) -> dict:
    result = dict(items)
    _require(len(result) == len(items))
    return result


def _receipt(raw: bytes, pin: str) -> dict:
    _require(0 < len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == _digest(pin))
    result = json.loads(raw, object_pairs_hook=_unique)
    _require(isinstance(result, dict))
    return result


class _PinnedTLS(ssl.SSLContext):
    """Verify the leaf on every connection, even when its CA is trusted."""

    pin: str

    def wrap_socket(self, *args, **kwargs):
        sock = super().wrap_socket(*args, **kwargs)
        if hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest() != self.pin:
            sock.close()
            raise ssl.SSLError("vCenter certificate changed")
        return sock


def _source(scope: dict) -> None:
    commit = scope["source_commit"]
    _require(re.fullmatch("[0-9a-f]{40}", commit))
    for args, wanted in [(("rev-parse", "HEAD"), commit), (("status", "--porcelain", "-uall"), "")]:
        result = subprocess.run(["git", "--no-replace-objects", *args], cwd=ROOT, check=True,
                                timeout=15, capture_output=True)
        _require(result.stdout.decode().strip() == wanted)
    pr = json.loads(subprocess.run(
        ["gh", "pr", "view", str(scope["pr"]), "--repo", "mdaneri/Atlaso", "--json",
         "state,isCrossRepository,headRefOid,closingIssuesReferences"],
        cwd=ROOT, check=True, capture_output=True, timeout=15).stdout)
    _require(pr["state"] == "OPEN" and pr["isCrossRepository"] is False and pr["headRefOid"] == commit)
    _require(any(item["url"] == f"https://github.com/mdaneri/Atlaso/issues/{scope['issue']}"
                 for item in pr["closingIssuesReferences"]))


def _software(scope: dict, installer: str, helper: str) -> None:
    for commit in (installer, scope["deployed_commit"]):
        _require(re.fullmatch("[0-9a-f]{40}", commit))
        subprocess.run(["git", "--no-replace-objects", "merge-base", "--is-ancestor", commit,
                        scope["source_commit"]], cwd=ROOT, capture_output=True, check=True, timeout=15)
    raw = subprocess.run(["git", "--no-replace-objects", "show", installer + ":scripts/appliance/atlaso-helper"],
                         cwd=ROOT, check=True, timeout=15, capture_output=True).stdout
    _require(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == helper)


def _plan(receipts: dict, pins: dict, scope: dict) -> dict:
    """Join separately pinned intent, creation and boot records without overriding fields."""
    _require(set(receipts) == set(pins) == {"intent", "created", "boot"})
    intent, created, boot = (_receipt(receipts[k], pins[k]) for k in ("intent", "created", "boot"))
    _require(created["intent_sha256"] == pins["intent"] and boot["created_sha256"] == pins["created"])
    _require(json.dumps(intent["scope"], sort_keys=True) == json.dumps(scope, sort_keys=True)
             and scope["repository"] == "mdaneri/Atlaso")
    for key in ("issue", "pr"):
        _require(type(scope[key]) is int and scope[key] > 0)
    _require(type(scope["task_id"]) is str and scope["task_id"].strip())
    _require(scope["case"] in ("replacement", "exhausted"))
    _source(scope)
    for key in ("run_id", "vcenter_uuid"):
        _require(UUID(intent[key]).int)
    _require(intent["run_id"] == scope["run_id"])
    _digest(intent["tls_sha256"])
    _require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", intent["server"]))
    _require(created["host_id"] == intent["host_id"])
    plan = {k: created[k] for k in ("host_id", "network_id", "switch_key", "portgroup_key", *ROLES)}
    for key in ("host_id", "network_id", "switch_key", "portgroup_key"):
        _require(plan[key].strip())
    for role in ROLES:
        plan[role]["change_version"] = boot[role]["change_version"]
    for key in ("vm_id", "instance_uuid", "bios_uuid", "mac", "change_version"):
        _require(all(plan[r][key].strip() for r in ROLES))
        if key != "change_version":
            _require(plan["appliance"][key].lower() != plan["peer"][key].lower())
    for role in ROLES:
        vm = plan[role]
        for key in ("bios_uuid", "instance_uuid"):
            _require(UUID(vm[key]).int)
        _require(re.fullmatch("(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", vm["mac"]))
        _require(boot[role]["instance_uuid"] == vm["instance_uuid"])
        _require(UUID(boot[role]["boot_id"]).int)
        _require(str(UUID(boot[role]["boot_id"])) == boot[role]["boot_id"])
        _digest(boot[role]["ssh_public_file_sha256"])
    for key in ("boot_id", "ssh_public_file_sha256"):
        _require(boot["appliance"][key] != boot["peer"][key])
    for role in ROLES:
        _require(created[role]["image_sha256"] == _digest(intent[role]["image_sha256"]))
    for role in ROLES:
        path = Path(intent[role]["path"])
        _require(path.is_absolute() and path.is_file() and path.stat().st_size > 0)
    with Path(intent["peer"]["path"]).open("rb") as stream:
        _require(hashlib.file_digest(stream, "sha256").hexdigest() == intent["peer"]["image_sha256"])
    media = helper_inputs(Path(intent["appliance"]["path"]), intent["appliance"]["image_sha256"])
    helper = media.pop("helper_sha256")
    installer = media.pop("installer_source_commit")
    _require(installer == intent["installer_source_commit"] and media["source_commit"] == scope["deployed_commit"])
    _software(scope, installer, helper)
    report = json.dumps(boot["report"], sort_keys=True, separators=(",", ":")).encode()
    validate_report(report, media)
    plan.update(intent=intent, boot=boot, helper=_digest(helper), media=media,
                marker=base64.b64encode(report).decode())
    return plan


def _probe(plan: dict, role: str) -> str:
    """Compare public guest facts inside the VM. Return only a process exit code."""
    boot = plan["boot"][role]
    checks = [
        f'test "$(cat /proc/sys/kernel/random/boot_id)" = {boot["boot_id"]}',
        f'test "$(cat /sys/class/net/eth0/address)" = {plan[role]["mac"]}',
        'test "$(ls /sys/class/net | sort | xargs)" = "eth0 lo"',
        'test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0',
        'test "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0',
        f'echo "{boot["ssh_public_file_sha256"]}  /etc/ssh/ssh_host_ed25519_key.pub" | sha256sum -c -',
    ]
    if role == "appliance":
        checks.extend([
            f'echo "{plan["helper"]}  /opt/atlaso/bin/atlaso-helper" | sha256sum -c -',
            f'test "$({guest_program(plan["media"])})" = "ATLASO-INSPECTION:{plan["marker"]}:END"',
        ])
    return " && ".join(checks)


def _verify_guest(manager, vm, auth, script: str, deadline: float) -> None:
    spec = vim.vm.guest.ProcessManager.ProgramSpec(
        programPath="/bin/sh", arguments="-c " + shlex.quote(script))
    pid = manager.StartProgramInGuest(vm, auth, spec)
    _require(type(pid) is int and pid > 0)
    while time.monotonic() < deadline:
        rows = manager.ListProcessesInGuest(vm, auth, [pid])
        _require(len(rows) == 1 and rows[0].pid == pid)
        if rows[0].endTime is not None:
            _require(rows[0].exitCode == 0)
            return
        time.sleep(0.25)
    raise ValueError("guest observation expired")


def _observe(service, plan: dict, credentials: dict) -> dict:
    deadline = time.monotonic() + 60
    content = service.RetrieveContent()
    _require(content.about.instanceUuid == plan["intent"]["vcenter_uuid"])
    _require(content.sessionManager.currentSession is not None)
    _require(content.about.apiType == "VirtualCenter")
    manager = content.guestOperationsManager.processManager
    for index, role in enumerate(ROLES):
        vm = inspect_pair(content, plan)[index]
        _require(time.monotonic() < deadline)
        _verify_guest(manager, vm, credentials[role], _probe(plan, role), deadline)
    _source(plan["intent"]["scope"])
    inspect_pair(content, plan)
    _require(time.monotonic() < deadline)
    return {"run_id": plan["intent"]["run_id"], "observed": datetime.now(UTC).isoformat(),
            "build": content.about.build, "network_id": plan["network_id"],
            "vm_ids": [plan[r]["vm_id"] for r in ROLES]}


def guarded_step(*, receipts: dict, pins: dict, scope: dict, ca: Path, credentials: dict,
                 step: Callable, record: Callable) -> None:
    """Run one authorized synchronous operation between live admission checks.

    Args:
        receipts: Original immutable JSON bytes from the trusted creation journal.
        pins: Corresponding independent SHA-256 values retained at creation.
        scope: Current operator-selected task, case and reviewed source.
        ca: Approved vCenter CA bundle.
        credentials: In-memory vCenter user/password and role GuestAuthentication objects.
        step: Bounded controller operation accepting the two checked VM objects.
        record: Durable synchronous public observation writer. Raise on failure.
    """
    plan = _plan(receipts, pins, scope)
    intent = plan["intent"]
    context = _PinnedTLS(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(ca))
    context.pin = intent["tls_sha256"]
    service = SmartConnect(host=intent["server"], user=credentials["user"], pwd=credentials["password"],
                           sslContext=context, httpConnectionTimeout=10)
    try:
        deadline = time.monotonic() + 60
        before = _observe(service, plan, credentials)
        record("before", before)
        _source(scope)
        pair = inspect_pair(service.RetrieveContent(), plan)
        _require(time.monotonic() < deadline)
        try:
            step(*pair)
        finally:
            record("after", _observe(service, plan, credentials))
    finally:
        Disconnect(service)
