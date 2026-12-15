"""Focused admission and data-boundary tests for the live Workstation viewer."""

import argparse
import io
import json
import os
import subprocess
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from scripts.virtualization import workstation_console as viewer
from scripts.virtualization import workstation_console_inspect as inspector
from scripts.virtualization import workstation_console_worker as worker

UID = 1000
RUN = "123"
ATTEMPT = "2"
VMWARE = 'users:(("vmware-vmx",pid=231,fd=45))'


@pytest.fixture
def attempt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Model runner ownership metadata while exercising actual record parsing.

    Args:
        tmp_path: Temporary directory for the simulated workflow records.
        monkeypatch: Fixture that supplies synthetic filesystem ownership.
    """
    base = tmp_path / "build"
    if os.name == "nt":
        base = Path("\\\\?\\" + str(base))
    stem = f"vmware-{RUN}-{ATTEMPT}"
    root = base / f"{stem}.ABcd1234"
    tools = root / "tools/.git"
    state = root / "state"
    name = f"Atlaso-Release-v0-9-5-{'a' * 12}-Photon-Builder-VMware-run-{RUN}"
    vmx = state / name / f"{name}.vmx"
    tools.mkdir(parents=True)
    vmx.parent.mkdir(parents=True)
    vmx.touch()
    (base / f".{stem}.intent").write_text(f"{worker.BUILD_REPOSITORY} {RUN} {ATTEMPT} {'b' * 40}\n")
    (base / f".{stem}.created").write_bytes(f"1 234 {root}\n".encode())
    (tools / "HEAD").write_bytes(b"b" * 40 + b"\n")
    (state / "admitted.json").write_text(json.dumps({"source_commit": "a" * 40, "version": "0.9.5"}))
    (state / "build-intent.json").write_text(json.dumps({"run_id": int(RUN), "vmx": str(vmx), "commit": "a" * 40}))

    def directory(path: Path, uid: int, *, private: bool = False):
        """Supply directory ownership for the fixture.

        Args:
            path: Directory being checked in the simulated build tree.
            uid: Expected synthetic builder user ID.
            private: Whether the directory should use private permissions.
        """
        assert uid == UID and path.is_dir() and not path.is_symlink()
        assert private == (path in (base, root, state))
        return SimpleNamespace(st_dev=1, st_ino=234 if path == root else 987)

    def read_file(path: Path, uid: int, limit: int):
        """Read a fixture file with synthetic ownership.

        Args:
            path: File being read in the simulated build tree.
            uid: Expected synthetic builder user ID.
            limit: Maximum admitted file size in bytes.
        """
        assert uid == UID and path.is_relative_to(base) and not path.is_symlink()
        data = path.read_bytes()
        assert len(data) <= limit
        return data, (1, 365)

    monkeypatch.setattr(worker, "owned_directory", directory)
    monkeypatch.setattr(worker, "read_owned", read_file)
    return base, vmx


def test_bind_original_attempt_and_exact_vmx(attempt):
    """Require the selected attempt to match the VMX in the workflow records.

    Args:
        attempt: Simulated build attempt and its exact VMX path.
    """
    base, vmx = attempt
    assert worker.admit_build(base, RUN, ATTEMPT, UID) == vmx
    with pytest.raises(FileNotFoundError):
        worker.admit_build(base, RUN, "1", UID)


@pytest.mark.parametrize("record", ["intent", "created", "commit", "vm", "duplicate"])
def test_refuse_changed_records(attempt, record):
    """Reject workflow records that diverge from the admitted build.

    Args:
        attempt: Simulated build attempt and its exact VMX path.
        record: Workflow record or field to alter before admission.
    """
    base, vmx = attempt
    state = vmx.parent.parent
    root = state.parent
    stem = f"vmware-{RUN}-{ATTEMPT}"
    match record:
        case "intent":
            (base / f".{stem}.intent").write_text(f"another/repository {RUN} {ATTEMPT} {'b' * 40}\n")
        case "created":
            (base / f".{stem}.created").write_bytes(f"1 235 {root}\n".encode())
        case "commit":
            (root / "tools/.git/HEAD").write_text("c" * 40 + "\n")
        case "vm":
            changed = {"run_id": int(RUN), "vmx": str(vmx.with_name("another.vmx")), "commit": "a" * 40}
            (state / "build-intent.json").write_text(json.dumps(changed))
        case "duplicate":
            (state / "build-intent.json").write_text('{"run_id": 123, "run_id": 456}')
    with pytest.raises(worker.ConsoleError):
        worker.admit_build(base, RUN, ATTEMPT, UID)


@pytest.mark.skipif(os.name == "nt", reason="Linux worker uses the kernel's no-follow open flag.")
def test_worker_file_reads_refuse_aliases(tmp_path):
    """Reject symlinks and multiply linked files during admission.

    Args:
        tmp_path: Temporary directory for the regular file and its aliases.
    """
    original = tmp_path / "original"
    original.write_bytes(b"source")
    assert worker.read_owned(original, os.getuid(), 1024)[0] == b"source"
    symlink = tmp_path / "linked"
    symlink.symlink_to(original)
    with pytest.raises(OSError):
        worker.read_owned(symlink, os.getuid(), 1024)
    os.link(original, tmp_path / "hardlink")
    with pytest.raises(worker.ConsoleError):
        worker.read_owned(original, os.getuid(), 1024)


def test_ssh_uses_agent_and_strict_trust(monkeypatch):
    """Require strict host trust and agent-only SSH authentication.

    Args:
        monkeypatch: Fixture that replaces SSH configuration discovery with a mock.
    """
    command = viewer.ssh_command("workstation-builder")
    assert command[1:4] == ["-T", "-l", "builder"]
    assert command[-2:] == ["--", "workstation-builder"]
    assert {
        "BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no", "IdentityFile=none",
        "PreferredAuthentications=publickey", "ClearAllForwardings=yes", "ForwardAgent=no", "ControlPath=none",
    } <= set(command)
    run = Mock(return_value=SimpleNamespace(stdout=b"identityfile none\ncertificatefile none\n"))
    monkeypatch.setattr(viewer.subprocess, "run", run)
    viewer.require_agent_only(command)
    assert run.call_args.args[0] == [command[0], "-G", *command[1:]]
    run.return_value.stdout += b"identityfile /private/key\n"
    with pytest.raises(worker.ConsoleError, match="without configured identity"):
        viewer.require_agent_only(command)


@pytest.mark.parametrize("host", ["-F", "builder@host", "ssh://host", "one two", "host; echo", "fe80::1%eth0"])
def test_refuse_unexpected_ssh_selectors(host):
    """Reject destination syntax outside the supported host selectors.

    Args:
        host: Invalid SSH destination candidate.
    """
    with pytest.raises(argparse.ArgumentTypeError):
        viewer.ssh_host(host)


def test_worker_command_has_only_bounded_public_arguments(monkeypatch):
    """Pass only validated run selectors to the worker command.

    Args:
        monkeypatch: Fixture that records the launched SSH subprocess arguments.
    """
    popen = Mock()
    monkeypatch.setattr(viewer.subprocess, "Popen", popen)
    command = ["ssh", "--", "builder-host"]
    viewer.launch(command, RUN, ATTEMPT, 2)
    assert popen.call_args.args[0] == [
        "ssh", "--", "builder-host", f"exec timeout --kill-after=2s 122s python3 -I -B -u - {RUN} {ATTEMPT} 2",
    ]
    assert popen.call_args.kwargs["stderr"] == subprocess.DEVNULL
    assert popen.call_args.kwargs["stdin"] == popen.call_args.kwargs["stdout"] == subprocess.PIPE
    with pytest.raises(argparse.ArgumentTypeError):
        viewer.launch(command, RUN, "1; echo", 2)
    with pytest.raises(argparse.ArgumentTypeError):
        viewer.launch(command, RUN, ATTEMPT, 31)
    assert popen.call_count == 1


def test_vnc_credential_is_rejected_if_endpoint_is_ambiguous(monkeypatch):
    """Reject missing, ambiguous, and nonloopback console settings.

    Args:
        monkeypatch: Fixture that supplies synthetic VMX contents.
    """
    content = (
        b'RemoteDisplay.vnc.enabled = "TRUE"\nremotedisplay.vnc.ip = "127.0.0.1"\n'
        b'remotedisplay.vnc.port = "5901"\nremotedisplay.vnc.password = "synthKEY"\n'
    )
    read_owned = Mock(return_value=(content, (1, 2)))
    monkeypatch.setattr(worker, "read_owned", read_owned)
    assert worker.vnc_configuration(Path("console.vmx"), UID) == (5901, b"synthKEY", (1, 2))
    for invalid in (
        content.replace(b"127.0.0.1", b"0.0.0.0"),
        content + b'REMOTEDISPLAY.VNC.PORT = "5902"',
        content.replace(b"synthKEY", b""),
    ):
        read_owned.return_value = invalid, (1, 2)
        with pytest.raises(worker.ConsoleError) as error:
            worker.vnc_configuration(Path("console.vmx"), UID)
        assert "synthKEY" not in str(error.value)


def test_listener_requires_exact_binding_before_privileged_inspection(monkeypatch):
    """Require the exact loopback binding before asking the inspector for ownership.

    Args:
        monkeypatch: Fixture that replaces the native socket inventory with synthetic observations.
    """
    inspect = Mock(side_effect=[
        ["LISTEN 0 4 127.0.0.1:5901 0.0.0.0:*"],
        [f"LISTEN 0 4 127.0.0.1:5901 0.0.0.0:* {VMWARE}"],
    ])
    monkeypatch.setattr(worker, "socket_lines", inspect)
    assert worker.listener_pid(5901) == (231, True)
    assert [call.args[1] for call in inspect.call_args_list] == [False, True]
    inspect.reset_mock(side_effect=True)
    inspect.return_value = [f"LISTEN 0 4 0.0.0.0:5901 0.0.0.0:* {VMWARE}"]
    with pytest.raises(worker.ConsoleError):
        worker.listener_pid(5901)
    assert inspect.call_count == 1


def test_refuse_wrong_accepted_socket_owner(monkeypatch):
    """Reject an accepted connection owned by a different process.

    Args:
        monkeypatch: Fixture that replaces the accepted socket inventory.
    """
    def inspect(port, elevated, *, peer):
        """Return an accepted socket owned by the wrong process.

        Args:
            port: Expected VMware console port.
            elevated: Whether privileged inspection was requested.
            peer: Expected loopback client port.
        """
        assert (port, peer) == (5901, 49152)
        assert elevated
        return [f"ESTAB 0 0 127.0.0.1:5901 127.0.0.1:49152 {VMWARE.replace('231', '232')}"]

    monkeypatch.setattr(worker, "socket_lines", inspect)
    connection = Mock()
    connection.getsockname.return_value = ("127.0.0.1", 49152)
    with pytest.raises(worker.ConsoleError, match="different process"):
        worker.check_connection(connection, 5901, 231, True)


@pytest.mark.parametrize("bad_frame", [
    b"private banner",
    worker.FRAME_HEADER.pack(worker.FRAME_MAGIC, 0, 1, 3) + b"123",
    worker.FRAME_HEADER.pack(worker.FRAME_MAGIC, 1, 1, worker.MAX_COMPRESSED_FRAME + 1),
    worker.FRAME_HEADER.pack(worker.FRAME_MAGIC, 1, 1, 1),
])
def test_reject_bad_wire_frame_without_echoing_data(bad_frame):
    """Reject malformed frames without including their payload in the error.

    Args:
        bad_frame: Malformed or truncated worker output.
    """
    with pytest.raises((worker.ConsoleError, EOFError)) as error:
        viewer.read_frame(io.BytesIO(bad_frame))
    assert "private banner" not in str(error.value)


def test_wire_limits_decompressed_pixels_and_rejects_trailing_streams():
    for data in (zlib.compress(bytes(2048)), zlib.compress(b"rgb") + zlib.compress(b"hidden")):
        header = worker.FRAME_HEADER.pack(worker.FRAME_MAGIC, 1, 1, len(data))
        with pytest.raises(worker.ConsoleError):
            viewer.read_frame(io.BytesIO(header + data))


@pytest.mark.parametrize(("viewport", "dimensions", "samples"), [
    ((8, 7), b"8 4", range(32)),
    ((4, 3), b"4 2", (9, 11, 13, 15, 25, 27, 29, 31)),
    ((7, 2), b"4 2", (9, 11, 13, 15, 25, 27, 29, 31)),
    ((1, 1), b"1 1", (20,)),
])
def test_fit_frame_in_viewport(viewport, dimensions, samples):
    """Keep the full console in both viewport dimensions.

    Args:
        viewport: Available console width and height in pixels.
        dimensions: Expected fitted PPM dimensions.
        samples: Expected source pixel indexes after resizing.
    """
    frame = b"P6\n8 4\n255\n" + b"".join(bytes([index, 0, 0]) for index in range(32))
    pixels = b"".join(bytes([index, 0, 0]) for index in samples)
    assert viewer.fit_frame(frame, *viewport) == b"P6\n" + dimensions + b"\n255\n" + pixels


@pytest.fixture
def transport(monkeypatch, tmp_path):
    """Provide a simulated VMware console and record its socket operations.

    Args:
        monkeypatch: Fixture that replaces transport and VMware metadata lookups.
        tmp_path: Temporary directory for the simulated build VMX.
    """
    vmx = tmp_path / "build.vmx"
    vmx.touch()
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connect = Mock(return_value=connection)
    monkeypatch.setattr(worker.socket, "create_connection", connect)
    monkeypatch.setattr(worker, "check_running", Mock())
    monkeypatch.setattr(worker, "vnc_configuration", Mock(return_value=(5901, b"synthKEY", worker.identity(vmx.stat()))))
    monkeypatch.setattr(worker, "listener_pid", Mock(return_value=(231, True)))
    monkeypatch.setattr(worker, "process_identity", Mock(return_value=b"1234"))
    monkeypatch.setattr(worker, "process_start", Mock(return_value=b"1234"))
    return vmx, connection, connect


def test_unproven_socket_never_receives_a_credential(monkeypatch, transport):
    """Withhold the VNC handshake when socket ownership cannot be proved.

    Args:
        monkeypatch: Fixture that makes accepted socket verification fail.
        transport: Simulated VMware socket and its admitted VMX.
    """
    vmx, connection, _ = transport
    connection.makefile.return_value = io.BytesIO()
    monkeypatch.setattr(worker, "check_connection", Mock(side_effect=worker.ConsoleError))
    with pytest.raises(worker.ConsoleError):
        worker.stream_console(vmx, UID, 10, io.BytesIO())
    connection.sendall.assert_not_called()


def test_shared_rfb_session_writes_only_negotiation_and_frame_requests(monkeypatch, transport):
    """Verify that the shared session sends only negotiation and display requests.

    Args:
        monkeypatch: Fixture that supplies verification and clock observations.
        transport: Simulated VMware socket and its admitted VMX.
    """
    vmx, connection, connect = transport
    version = b"RFB 003.008\n"
    connection.makefile.return_value = io.BytesIO(
        version + b"\x01\x02" + b"\x01" * 16 + b"\0" * 4
        + b"\x00\x01\x00\x01" + bytes(16) + b"\0\0\0\x07" + b"private"
        + b"\x03" + bytes(6) + b"\x06" + b"secret"
        + b"\0\0\0\x01" + b"\0\0\0\0\0\x01\0\x01" + bytes(4) + b"\x20\x40\x80\0"
    )
    check_socket = Mock()
    monkeypatch.setattr(worker, "check_connection", check_socket)
    clock = Mock()
    clock.monotonic.return_value = 0
    clock.sleep.side_effect = lambda _: clock.monotonic.configure_mock(return_value=10)
    monkeypatch.setattr(worker, "time", clock)
    output = io.BytesIO()
    worker.stream_console(vmx, UID, 10, output)
    connect.assert_called_once_with(("127.0.0.1", 5901), timeout=5)
    check_socket.assert_called_once_with(connection, 5901, 231, True)
    messages = [call.args[0] for call in connection.sendall.call_args_list]
    assert len(messages[2]) == 16 and messages[2] != b"synthKEY"
    assert [*messages[:2], messages[3]] == [version, b"\x02", b"\x01"]
    assert [message[0] for message in messages[4:]] == [0, 2, 3]
    output.seek(0)
    assert viewer.read_frame(output) == b"P6\n1 1\n255\n\x80\x40\x20"
    assert viewer.read_frame(output) is None


@pytest.mark.parametrize("arguments", [
    ["listener", "5901", "-K"],
    ["listener", "5901 or sport = :22"],
    ["peer", "5901", "--kill"],
    ["peer", "5901", "22"],
    ["executable", "../../exe"],
    ["ss", "-K"],
])
def test_root_inspector_rejects_unbounded_commands(monkeypatch, arguments):
    """Reject malformed inspector operations and selectors.

    Args:
        monkeypatch: Fixture that records whether a native command or process lookup occurred.
        arguments: Inspector arguments to reject before any native lookup.
    """
    native = Mock()
    process = Mock()
    monkeypatch.setattr(inspector.subprocess, "check_output", native)
    monkeypatch.setattr(inspector, "workstation_process", process)
    with pytest.raises(ValueError):
        inspector.inspect(arguments, UID)
    native.assert_not_called()
    process.assert_not_called()


def test_root_inspector_only_emits_an_owned_workstation_socket(monkeypatch):
    """Return socket metadata only for the verified VMware process.

    Args:
        monkeypatch: Fixture that supplies the native socket and process ownership observations.
    """
    row = f"ESTAB 0 0 127.0.0.1:5901 127.0.0.1:49152 {VMWARE}"
    native = Mock(return_value=row + "\n")
    process = Mock(return_value=True)
    monkeypatch.setattr(inspector.subprocess, "check_output", native)
    monkeypatch.setattr(inspector, "workstation_process", process)
    assert inspector.inspect(["peer", "5901", "49152"], UID) == row
    native.assert_called_once()
    assert native.call_args.args[0] == [
        "/usr/bin/ss", "-H", "-O", "-tnp", "( sport = :5901 and dport = :49152 )",
    ]
    process.assert_called_once_with(231, UID)
    process.return_value = False
    with pytest.raises(ValueError):
        inspector.inspect(["peer", "5901", "49152"], UID)
