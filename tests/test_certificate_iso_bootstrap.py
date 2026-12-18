from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import sysconfig
import threading
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/interop"))
import certificate_iso_bootstrap as bootstrap  # noqa: E402 - Reviewed interop entrypoint.


@pytest.mark.parametrize("changed_assets", [False, True])
def test_guest_identity_validates_real_asset_marker_after_active_wheel_measurement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed_assets: bool,
) -> None:
    """Decode the original inspector marker before accepting the deployed fixture.

    Args:
        tmp_path: Pytest-owned public receipt namespace.
        monkeypatch: Substitute only immutable media/Git reads and fake SSH responses.
        changed_assets: Alter an original source digest to prove strict readback refusal.
    """
    from tests.test_certificate_iso_deployment import _receipt_fixture

    plan, context, receipt, build, expected, _probe = _receipt_fixture(tmp_path, monkeypatch)
    address = receipt["measurement"]["address"]
    plan.update(current_address=address, baseline_address=address,
                appliance_ssh_host_key=context["installed"]["host_key_sha256"])
    assets = dict(receipt["assets_report"])
    if changed_assets:
        assets["source_digest"] = "0" * 64
    marker = b"ATLASO-INSPECTION:" + base64.b64encode(json.dumps(assets).encode()) + b":END"
    replies = iter((json.dumps({"state": "proven-absent"}).encode(),
                    context["installed"]["wheel_sha256"].encode(), json.dumps(receipt["measurement"]).encode(), marker))
    monkeypatch.setattr(bootstrap, "sudo_read", lambda *_args: next(replies))
    monkeypatch.setattr(bootstrap, "reviewed_helper_identity", lambda _plan: {
        "helper_source_commit": expected["installer_source_commit"], "helper_sha256": expected["helper_sha256"],
    })
    session = SimpleNamespace(private_ip=address, command=lambda command:
        b"LoadState=loaded\nActiveState=active\n" if command.startswith("systemctl ")
        else (expected["helper_sha256"] + "  /opt/atlaso/bin/atlaso-helper\n").encode())
    if changed_assets:
        with pytest.raises(ValueError, match="installed source or trust differs"):
            bootstrap.guest_identity(session, plan, "synthetic-password")
    else:
        result = bootstrap.guest_identity(session, plan, "synthetic-password")
        assert result["wheel_sha256"] == build["wheel_sha256"]
        assert result["helper_sha256"] == expected["helper_sha256"]
    with pytest.raises(StopIteration):
        next(replies)


@pytest.mark.parametrize("changed_payload", [False, True])
def test_guest_identity_rechecks_ova_wheel_at_the_private_address(monkeypatch, changed_payload):
    """Exercise the actual encoded OVA inspection program with a synthetic guest.

    Args:
        monkeypatch: Pytest fixture for installing synthetic guest responses.
        changed_payload: Whether the returned wheel payload digest differs from the original.
    """
    from scripts.interop import certificate_ova_identity

    address = "192.168.77.10"
    remote = "/var/tmp/atlaso-ova-deploy-" + "1" * 32 + "/atlaso-0.9.500-py3-none-any.whl"
    facts = {
        "schema": 1, "wheel_sha256": "a" * 64, "helper_sha256": "b" * 64,
        "wheel_payload_sha256": "c" * 64, "installed_payload_sha256": "c" * 64,
        "verified_payload_files": 316, "mac": "00:0c:29:f9:ff:49", "interface": "eth0",
    }
    monkeypatch.setattr(certificate_ova_identity, "admit_ova_runtime", lambda _plan: facts)
    monkeypatch.setattr(bootstrap, "reviewed_helper_identity", lambda _plan: {
        "helper_source_commit": "1" * 40, "helper_sha256": facts["helper_sha256"],
    })
    plan = {"appliance_media": "ova", "appliance_ova_remote_wheel": remote}
    session = SimpleNamespace(private_ip=address, command=lambda command:
        b"LoadState=loaded\nActiveState=active\n" if command.startswith("systemctl ")
        else (facts["helper_sha256"] + "  /opt/atlaso/bin/atlaso-helper\n").encode())
    programs = []

    def read(_session, command, _password):
        """Decode the command sent to the synthetic guest.

        Args:
            _session: Unused synthetic guest session.
            command: Read-only guest command under test.
            _password: Unused synthetic sudo password.
        """
        programs.append(command)
        if len(programs) == 1:
            return b'{"state":"proven-absent"}'
        import zlib

        payload = re.search(r'b64decode\("([A-Za-z0-9+/=]+)"\)', command)
        assert payload is not None
        program = zlib.decompress(base64.b64decode(payload[1])).decode()
        definitions, call = program.rsplit("print(json.dumps(", 1)
        assert "def deployment_evidence(" in definitions
        assert "raise SystemExit(main())" not in definitions

        def measure(wheel, requested_address):
            """Return synthetic measurements for the requested wheel and address.

            Args:
                wheel: Original remote wheel path.
                requested_address: Address at which the guest is being verified.
            """
            assert wheel == Path(remote)
            assert requested_address == address
            value = dict(facts, address=address)
            if changed_payload:
                value["wheel_payload_sha256"] = "d" * 64
            return value

        assert call == f"deployment_evidence(Path({remote!r}), {address!r})))\n"
        return json.dumps(measure(Path(remote), address)).encode()

    monkeypatch.setattr(bootstrap, "sudo_read", read)
    if changed_payload:
        with pytest.raises(bootstrap.Refusal, match="bootstrap_ova_payload_changed"):
            bootstrap.guest_identity(session, plan, "synthetic-password")
    else:
        result = bootstrap.guest_identity(session, plan, "synthetic-password")
        assert result["wheel_sha256"] == facts["wheel_sha256"]
    assert len(programs) == 2


def test_guest_python_transport_preserves_multiline_docstrings_and_quotes(tmp_path):
    """Run the exact encoded command argument through a native Python process.

    Args:
        tmp_path: Unrelated directory used as the subprocess working directory.
    """
    program = ('"""A multiline probe.\nSQL uses both \'single\' and "double" quotes.\n"""\n'
               'import json\nprint(json.dumps({"query": "type = \'table\'", "line": "a\\nb"}))\n')
    command = bootstrap.guest_python_command(program)
    assert command.isascii() and "\n" not in command and "\r" not in command
    arguments = shlex.split(command)
    assert arguments[:4] == ["/opt/atlaso/.venv/bin/python", "-B", "-I", "-c"]
    result = subprocess.run([sys.executable, *arguments[1:]], cwd=tmp_path,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"query": "type = 'table'", "line": "a\nb"}


@pytest.mark.parametrize("late_stop_failure", [False, True])
def test_bootstrap_monitor_propagates_sticky_failure_on_context_exit(monkeypatch, late_stop_failure):
    """Reject sampled drift and failed watcher joins after the final synchronous check.

    Args:
        monkeypatch: Replace only the native background observer.
        late_stop_failure: Whether failure appears during shutdown instead of sampling.
    """
    failed = threading.Event()
    def stop():
        """Model the sticky marker set by an unjoined watcher."""
        if late_stop_failure:
            failed.set()
    monitor = SimpleNamespace(start=lambda: None, stop=stop, failed=failed)
    monkeypatch.setattr(bootstrap, "TrustedHostMonitor", lambda *args: monitor)
    with pytest.raises(bootstrap.Refusal, match="bootstrap_topology_observation_failed"):
        with bootstrap.watched_topology({}, {}):
            if not late_stop_failure:
                failed.set()


def test_bootstrap_imports_through_the_actual_isolated_wrapper_launcher(tmp_path: Path) -> None:
    """Exercise the wrapper's real runpy bootstrap without pytest's import path.

    Args:
        tmp_path: Unrelated working directory containing a hostile sibling name.
    """
    root = Path(__file__).resolve().parents[1]
    wrapper = (root / "scripts/windows/vmware/Atlaso.SourceSnapshot.psm1").read_text()
    function = wrapper.split("function New-AtlasoCertificatePythonArguments {", 1)[1]
    matches = re.findall(r"^\s*\$bootstrap = '([^'\r\n]+)'\s*$", function, re.MULTILINE)
    assert len(matches) == 1
    assert "return @('-I', '-S', '-B', '-c', $bootstrap, $sitePackages, $ScriptPath)" in function
    (tmp_path / "certificate_handoff_native.py").write_text("raise AssertionError('untrusted cwd import')\n")
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("ATLASO_NATIVE_") and key not in {"PYTHONPATH", "PYTHONHOME"}}
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", matches[0], sysconfig.get_path("purelib"),
         str(root / "scripts/interop/certificate_iso_bootstrap.py"), "--help"],
        cwd=tmp_path, env=environment, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "--preflight-only" in result.stdout
    assert "--execute" in result.stdout


@pytest.mark.parametrize("review,reason", [
    ({"active_task": {"id": "running"}}, "already_active"),
    ({"units": [{"id": "ldap", "changed": True}]}, "unrelated_pending"),
])
def test_bootstrap_refuses_active_apply_or_unrelated_pending_changes(review, reason):
    """Reject an active Apply or pending changes outside the bootstrap plan.

    Args:
        review: Synthetic management review payload to admit or reject.
        reason: Expected refusal marker for that payload.
    """
    client = SimpleNamespace(json=lambda _path: (200, review))
    with pytest.raises(bootstrap.Refusal, match=reason):
        bootstrap.initial_review(client)


@pytest.mark.parametrize("unit", ["network", "ca", "dnsmasq"])
def test_bootstrap_refuses_preexisting_changes_before_interface_edit(unit):
    """Generated DNS consent cannot absorb work already pending before bootstrap.

    Args:
        unit: Existing pending component in the otherwise applied fixture.
    """
    review = {"units": [{"id": unit, "changed": True, "valid": True}],
              "pending_count": 1, "initial_apply_required": False, "active_task": None}
    client = SimpleNamespace(json=lambda _path: (200, review))
    with pytest.raises(bootstrap.Refusal, match="bootstrap_unrelated_pending_units|requires_clean_applied_baseline"):
        bootstrap.initial_review(client)


def test_sudo_read_confines_password_to_stdin_and_discards_errors():
    import io

    calls = {}

    class Channel:
        def settimeout(self, _value):
            """Accept the requested timeout for the fake SSH channel.

            Args:
                _value: Timeout value requested by the bootstrap reader.
            """
            pass

        def exec_command(self, value):
            """Capture the guest command issued to the channel.

            Args:
                value: Command string to execute through sudo.
            """
            calls["command"] = value

        def sendall(self, value):
            """Capture bytes sent to the channel's standard input.

            Args:
                value: Standard-input bytes sent by the caller.
            """
            calls["stdin"] = value

        def shutdown_write(self):
            pass

        def makefile(self, _mode):
            """Return fixed public probe output.

            Args:
                _mode: Stream mode requested by the SSH client.
            """
            return io.BytesIO(b'{"state":"proven-absent"}')

        def makefile_stderr(self, _mode):
            """Return synthetic stderr to verify it is discarded.

            Args:
                _mode: Stream mode requested for stderr.
            """
            return io.BytesIO(b"sensitive diagnostic")

        def recv_exit_status(self):
            return 1

        def close(self):
            calls["closed"] = True

    channel = Channel()
    session = SimpleNamespace(transport=SimpleNamespace(open_session=lambda **_kw: channel))
    password = "synthetic-concealed-value"
    with pytest.raises(bootstrap.Refusal, match="^bootstrap_guest_readback_failed$"):
        bootstrap.sudo_read(session, "python3 -c public_probe", password)
    assert password not in calls["command"]
    assert calls["stdin"] == (password + "\n").encode()
    assert calls["closed"] is True


def test_unknown_bootstrap_apply_retains_original_and_forbids_automatic_retry(tmp_path, monkeypatch):
    """Keep the original state and refuse retry after an Apply outcome is unknown.

    Args:
        tmp_path: Isolated directory for generated evidence records.
        monkeypatch: Replacements for guest, transport, and management operations.
    """
    ca = b"-----BEGIN CERTIFICATE-----\npublic\n-----END CERTIFICATE-----\n"
    plan = {
        "trust_model": "trusted-host", "interface": "eth0", "current_address": "192.0.2.10",
        "baseline_address": "192.0.2.30", "static_candidate_address": "192.0.2.40",
        "task_id": "task", "source_commit": "a" * 40,
        "deployed_commit": "b" * 40, "pr": 1085, "vmx_path": "owned.vmx", "mac": "00:50:56:aa:bb:cc",
        "appliance_user": "admin", "appliance_ssh_host_key": "public-pin", "ca_path": "public-ca.pem",
        "ca_sha256": hashlib.sha256(ca).hexdigest(), "appliance_ownership": {"sha256": "c" * 64},
        "peer_fixture": {"sha256": "d" * 64}, "peer_identity": {"sha256": "e" * 64},
        "peer_transport": {"host": "192.0.2.1", "user": "alpine", "ssh_public_key": "public-key",
                           "ssh_host_key": "public-pin", "private_subnet": "192.0.2.0/24"},
    }
    monkeypatch.setattr(bootstrap, "admit_output", lambda *args: None)
    monkeypatch.setattr(bootstrap, "admit_fixture", lambda _plan: {
        "lease_address": "192.0.2.10", "appliance_vmx": "owned.vmx", "appliance_mac": plan["mac"], "peer_cidr": "192.0.2.1/24"})
    monkeypatch.setattr(bootstrap, "bound_json", lambda _ref: {"phase": "original-installation-vm-created", "source_commit": "a" * 40})
    monkeypatch.setattr(bootstrap, "inspect_trusted_host", lambda _plan: {})

    @contextmanager
    def monitor(*args):
        """Provide a no-drift topology monitor for the simulated bootstrap.

        Args:
            *args: Plan and baseline snapshot passed by the bootstrap flow.
        """
        yield SimpleNamespace(check=lambda: None)

    class Session:
        def __init__(self, *args):
            """Create a fake pinned SSH session.

            Args:
                *args: Connection arguments supplied by the bootstrap flow.
            """
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            """Close the fake context-managed session.

            Args:
                *args: Context-manager exception details, if any.
            """
            pass

        def command(self, _command):
            """Return the public CA bytes for the fake guest readback.

            Args:
                _command: Pinned read-only command issued to the appliance.
            """
            return ca

    fields = {name: "" for name in bootstrap.saved_fields.__globals__["FIELDS"]}
    fields.update(role="management", ipv4_method="dhcp", ipv6_enabled=False)

    class Client:
        def __init__(self, *args, **kwargs):
            """Create a fake management client.

            Args:
                *args: Positional connection arguments supplied by bootstrap.
                **kwargs: Keyword connection options supplied by bootstrap.
            """
            pass

        def login(self, *args):
            """Accept the bootstrap login attempt.

            Args:
                *args: Login arguments supplied by the bootstrap flow.
            """
            pass

        def json(self, _path):
            """Return a clean management review payload.

            Args:
                _path: Management API path requested by the client.
            """
            return 200, {"units": [], "pending_count": 0, "initial_apply_required": False}

        def interface(self, _name):
            """Return the synthetic interface settings and CSRF value.

            Args:
                _name: Interface name requested for readback.
            """
            return dict(fields, mac_address=plan["mac"]), "public-csrf-placeholder"

        def tls_identity(self):
            return {"sha256": "f" * 64, "ip_sans": [plan["current_address"]]}

    monkeypatch.setattr(bootstrap, "watched_topology", monitor)
    monkeypatch.setattr(bootstrap, "PinnedPeerTransport", Session)
    monkeypatch.setattr(bootstrap, "PinnedApplianceSession", Session)
    monkeypatch.setattr(bootstrap, "verify_peer_isolation", lambda _peer: {})
    monkeypatch.setattr(bootstrap, "verify_peer_tunnel_scope", lambda _peer, addresses: {})
    monkeypatch.setattr(bootstrap, "guest_identity", lambda *args: {
        "app_service": {}, "route_snapshot": {}, "helper_sha256": "a" * 64,
        "helper_source_commit": "b" * 40, "wheel_sha256": "b" * 64})
    monkeypatch.setattr(bootstrap, "tls_name", lambda *args: plan["current_address"])
    monkeypatch.setattr(bootstrap, "Client", Client)
    monkeypatch.setattr(bootstrap, "dns_baseline", lambda _client: {})
    calls = []
    monkeypatch.setattr(bootstrap, "edit", lambda *args: calls.append("edit"))

    def submit(_client, *, include_generated_dns):
        """Simulate a connection loss after a possible Apply submission.

        Args:
            _client: Management client whose Apply request was submitted.
            include_generated_dns: Explicit consent for the interface's generated record changes.
        """
        assert include_generated_dns is True
        calls.append("submit")
        raise OSError("connection lost after possible submission")

    monkeypatch.setattr(bootstrap, "submit", submit)
    secret = "synthetic-concealed-value"
    def refuse_scope(_peer, addresses):
        """Model a peer that denies the future static candidate tunnel.

        Args:
            _peer: Admitted peer whose effective policy is being checked.
            addresses: All addresses needed across the handoff.
        """
        assert addresses == ["192.0.2.10", "192.0.2.30", "192.0.2.40"]
        raise bootstrap.RetirementRefusal("peer_tunnel_policy_invalid")

    monkeypatch.setattr(bootstrap, "verify_peer_tunnel_scope", refuse_scope)
    rejected = tmp_path / "scope-rejected"
    rejected.mkdir()
    with pytest.raises(bootstrap.RetirementRefusal, match="peer_tunnel_policy_invalid"):
        bootstrap.setup(plan, rejected, secret, execute=True)
    assert calls == []
    assert not (rejected / "mutation-started.json").exists()
    monkeypatch.setattr(bootstrap, "verify_peer_tunnel_scope", lambda _peer, addresses: {})
    inspected = bootstrap.setup(plan, tmp_path, secret, execute=False)
    assert inspected["stage"] == "inspected_no_mutation"
    assert calls == []
    assert (tmp_path / "inspection-result.json").is_file()
    assert not (tmp_path / "source.json").exists()
    assert not (tmp_path / "original-state.json").exists()
    with pytest.raises(OSError):
        bootstrap.setup(plan, tmp_path, secret, execute=True)
    assert calls == ["edit", "submit"]
    assert (tmp_path / "original-state.json").is_file()
    result = json.loads((tmp_path / "bootstrap-result.json").read_text())
    assert result["success"] is False
    assert result["recovery"] == "preserve_unknown_apply_do_not_resubmit"
    assert not (tmp_path / "rewired-runtime.json").exists()
    assert all(secret not in path.read_text() for path in tmp_path.glob("*.json"))

    @contextmanager
    def failed_on_exit(*args):
        """Simulate drift during the last TLS readback.

        Args:
            *args: Admitted plan and initial topology.
        """
        yield SimpleNamespace(check=lambda: None)
        raise bootstrap.Refusal("bootstrap_topology_observation_failed")

    def successful_edit(_client, _interface, changed, _mac):
        """Model a completed desired-state update before the late observer failure.

        Args:
            _client: Authenticated management client.
            _interface: Management interface name.
            changed: New static baseline fields.
            _mac: Original appliance MAC.
        """
        fields.update(changed)

    monkeypatch.setattr(bootstrap, "watched_topology", failed_on_exit)
    monkeypatch.setattr(bootstrap, "edit", successful_edit)
    monkeypatch.setattr(bootstrap, "submit", lambda _client, **_kwargs: ("job-test", "/status/test"))
    monkeypatch.setattr(bootstrap, "wait_task", lambda *args: ({"status": "succeeded"}, None))
    monkeypatch.setattr(bootstrap, "clean_baseline", lambda _client: None)
    late = tmp_path / "late-topology-failure"
    late.mkdir()
    with pytest.raises(bootstrap.Refusal, match="bootstrap_topology_observation_failed"):
        bootstrap.setup(plan, late, secret, execute=True)
    terminal = json.loads((late / "bootstrap-result.json").read_text())
    assert terminal["success"] is False
    assert terminal["recovery"] == "preserve_original_state_and_reconcile"
    assert not (late / "proof-plan.json").exists()


@pytest.mark.parametrize("monitor_failure", [None, "late-drift", "unjoined"])
def test_dhcp_bootstrap_publishes_observation_without_applying(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, monitor_failure: str | None,
) -> None:
    """Observe the original fixed DHCP baseline and publish distinct no-mutation receipts.

    Args:
        tmp_path: Existing isolated evidence directory for generated immutable records.
        monkeypatch: Replacements for native topology, peer, guest, and UI operations.
        monitor_failure: Optional sticky failure after the final readback or at watcher shutdown.
    """
    ca = b"-----BEGIN CERTIFICATE-----\npublic\n-----END CERTIFICATE-----\n"
    plan = {
        "scenario": "ordinary-ca-rotation", "ordinary_ca_baseline_mode": "dhcp",
        "trust_model": "trusted-host", "interface": "eth0", "current_address": "192.0.2.10",
        "baseline_address": "192.0.2.30", "static_candidate_address": "192.0.2.40",
        "task_id": "task", "source_commit": "a" * 40, "deployed_commit": "b" * 40,
        "pr": 1118, "vmx_path": "owned.vmx", "mac": "00:50:56:aa:bb:cc",
        "appliance_user": "admin", "username": "admin", "appliance_ssh_host_key": "public-pin",
        "ca_path": "public-ca.pem", "ca_sha256": hashlib.sha256(ca).hexdigest(),
        "appliance_ownership": {"path": "ownership.json", "sha256": "c" * 64},
        "peer_fixture": {"sha256": "d" * 64}, "peer_identity": {"sha256": "e" * 64},
        "peer_transport": {"host": "192.0.2.1", "user": "alpine", "ssh_public_key": "public-key",
                           "ssh_host_key": "public-pin", "private_subnet": "192.0.2.0/24"},
    }
    fixture = {"lease_address": "192.0.2.10", "appliance_vmx": "owned.vmx",
               "appliance_mac": plan["mac"], "peer_cidr": "192.0.2.1/24"}
    monkeypatch.setattr(bootstrap, "admit_output", lambda *_args: None)
    monkeypatch.setattr(bootstrap, "admit_fixture", lambda _plan: fixture)
    monkeypatch.setattr(bootstrap, "bound_json", lambda _ref: {
        "phase": "original-installation-vm-created", "source_commit": "a" * 40,
    })
    monkeypatch.setattr(bootstrap, "inspect_trusted_host", lambda _plan: {})
    monkeypatch.setattr(bootstrap, "verify_peer_isolation", lambda _peer: {})
    monkeypatch.setattr(bootstrap, "verify_peer_tunnel_scope", lambda _peer, _addresses: {})
    monkeypatch.setattr(bootstrap, "reviewed_helper_identity", lambda _plan: {})
    monkeypatch.setattr(bootstrap, "guest_identity", lambda *_args: {
        "app_service": {"ActiveState": "active"}, "route_snapshot": {"state": "proven-absent"},
        "helper_sha256": "f" * 64, "helper_source_commit": "b" * 40, "wheel_sha256": "e" * 64,
    })
    monkeypatch.setattr(bootstrap, "observe_dhcp_baseline", lambda *_args: {
        "interface": "eth0", "mac": "00:50:56:aa:bb:cc", "address": "192.0.2.10",
        "prefixlen": 24, "lease_state": "unexpired_reserved_for_original_mac",
        "connected_route": "management_table_on_link", "default_routes": 0,
    })
    monkeypatch.setattr(bootstrap, "tls_name", lambda *_args: "192.0.2.10")
    monkeypatch.setattr(bootstrap, "dns_baseline", lambda _client: {})
    monkeypatch.setattr(bootstrap, "clean_baseline", lambda _client: None)

    class Monitor:
        """Stand in for the sticky trusted-host observation during the operation."""

        def __init__(self, *_args: object) -> None:
            """Initialize the test monitor.

            Args:
                *_args: Plan and original topology passed by the bootstrap flow.
            """
            self.failed = threading.Event()

        def start(self) -> None:
            """Start the no-drift test observer."""

        def stop(self) -> None:
            """Stop the no-drift test observer."""
            if monitor_failure == "unjoined":
                self.failed.set()

        def check(self) -> None:
            """Accept the unchanged synthetic topology."""
            if monitor_failure == "late-drift":
                self.failed.set()

    monkeypatch.setattr(bootstrap, "TrustedHostMonitor", Monitor)

    class Transport:
        """Context-managed pinned transport double for the original fixture."""

        def __init__(self, *_args: object, **_kwargs: object) -> None:
            """Accept the already-admitted synthetic peer selectors.

            Args:
                *_args: Peer connection selectors.
                **_kwargs: Optional peer authentication settings.
            """
            self.topology_guard = None

        def __enter__(self) -> Transport:
            return self

        def __exit__(self, *_args: object) -> None:
            """Close the synthetic peer transport.

            Args:
                *_args: Context-manager exception details.
            """

        def command(self, _command: str) -> bytes:
            """Return the pinned public DHCP data where requested.

            Args:
                _command: Bounded public command from the bootstrap flow.
            """
            return b""

    class Appliance(Transport):
        """Context-managed appliance readback double."""

        def command(self, command: str) -> bytes:
            """Return the public CA for its exact pinned readback command.

            Args:
                command: Bounded public command from the bootstrap flow.
            """
            assert command == "cat /etc/atlaso/ca/root.crt"
            return ca

    class Client:
        """Authenticated management client double with a clean DHCP interface."""

        def __init__(self, *_args: object, **_kwargs: object) -> None:
            """Accept the receipt-selected appliance URL and peer transport.

            Args:
                *_args: Connection selectors passed by bootstrap.
                **_kwargs: Optional pinned peer settings.
            """

        def login(self, *_args: object) -> None:
            """Accept the bounded test login.

            Args:
                *_args: In-memory authentication values, not recorded.
            """

        def json(self, _path: str) -> tuple[int, dict[str, object]]:
            """Return a clean applied baseline review.

            Args:
                _path: Public review route requested by bootstrap.
            """
            return 200, {"active_task": None, "units": [], "pending_count": 0,
                         "initial_apply_required": False}

        def interface(self, _name: str) -> tuple[dict[str, object], str]:
            """Return the original DHCP management fields.

            Args:
                _name: Management interface requested by bootstrap.
            """
            return ({"role": "management", "ipv4_method": "dhcp", "ip_cidr": "", "gateway": "",
                     "ipv6_enabled": False, "ipv6_cidr": "", "ipv6_gateway": ""}, "csrf")

        def tls_identity(self) -> dict[str, object]:
            """Return the receipt-pinned public address identity."""
            return {"sha256": "1" * 64, "ip_sans": ["192.0.2.10"]}

    monkeypatch.setattr(bootstrap, "PinnedPeerTransport", Transport)
    monkeypatch.setattr(bootstrap, "PinnedApplianceSession", Appliance)
    monkeypatch.setattr(bootstrap, "Client", Client)
    mutation_calls: list[str] = []
    monkeypatch.setattr(bootstrap, "edit", lambda *_args: mutation_calls.append("edit"))
    monkeypatch.setattr(bootstrap, "submit", lambda *_args, **_kwargs: mutation_calls.append("submit"))
    monkeypatch.setattr(bootstrap, "wait_task", lambda *_args: mutation_calls.append("wait"))

    if monitor_failure:
        with pytest.raises(bootstrap.Refusal, match="bootstrap_topology_observation_failed"):
            bootstrap.setup(plan, tmp_path, "synthetic-concealed-value", execute=True)
        result = json.loads((tmp_path / "bootstrap-result.json").read_text())
        assert result["success"] is False
        assert result["recovery"] == "no_desired_mutation_started"
        assert mutation_calls == []
        assert (tmp_path / "dhcp-baseline-observation.json").is_file()
        assert (tmp_path / "bootstrap-runtime.json").is_file()
        assert not (tmp_path / "proof-plan.json").exists()
        assert not (tmp_path / "rewired-runtime.json").exists()
        return

    result = bootstrap.setup(plan, tmp_path, "synthetic-concealed-value", execute=True)

    assert result["success"] is True
    assert result["stage"] == "dhcp_baseline_observed"
    assert result["mutation_state"] == "none"
    assert mutation_calls == []
    assert (tmp_path / "dhcp-baseline-observation.json").is_file()
    assert not (tmp_path / "management-rewire-intent.json").exists()
    assert not (tmp_path / "rewired-runtime.json").exists()
    compiled = json.loads((tmp_path / "proof-plan.json").read_text())
    assert compiled["dhcp_baseline_observation"]["sha256"] == result["dhcp_baseline_observation_sha256"]
    observation = json.loads((tmp_path / "dhcp-baseline-observation.json").read_text())
    assert observation["phase"] == "iso-dhcp-baseline-observed"
    assert observation["apply_state"] == "clean-applied-baseline"
    assert observation["mutation_state"] == "none"


@pytest.mark.parametrize("pid_after", ["742", "743"])
def test_dhcp_package_verification_reads_rpm_and_the_same_running_binary(monkeypatch, pid_after):
    """Permit native readbacks without a privileged shell and reject a restarted daemon.

    Args:
        monkeypatch: Substitute public SSH and sudo observations.
        pid_after: Process ID reported after the executable is measured.
    """
    import certificate_dhcp_conflict as conflict

    pids = iter((b"742\n", pid_after.encode()))
    session = SimpleNamespace(command=lambda _command: next(pids))
    replies = {
        "rpm -q --qf '%{VERSION}-%{RELEASE}\\n' systemd": (conflict.SYSTEMD_BUILD + "\n").encode(),
        "sha256sum /proc/742/exe": (conflict.NETWORKD_SHA256 + "  /proc/742/exe\n").encode(),
    }
    monkeypatch.setattr(conflict, "sudo_read", lambda _session, command, _password: replies.pop(command))

    if pid_after == "742":
        assert conflict.require_photon_build(session, "synthetic-password") == {
            "systemd": conflict.SYSTEMD_BUILD, "running_networkd_sha256": conflict.NETWORKD_SHA256,
        }
    else:
        with pytest.raises(conflict.Refusal, match="dhcp_conflict_requires_fixed_running_networkd"):
            conflict.require_photon_build(session, "synthetic-password")
    assert replies == {}
