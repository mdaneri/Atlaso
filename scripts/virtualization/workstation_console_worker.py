"""Standalone Linux Workstation console worker, sent over authenticated SSH stdin."""

from __future__ import annotations

import json
import os
import re
import socket
import stat
import struct
import subprocess
import sys
import time
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO

BUILD_ROOT = Path("/srv/atlaso-build")
BUILD_REPOSITORY = "mdaneri/atlaso-vmware-build"
COMMIT = re.compile(r"[0-9a-f]{40}")
RUN_NUMBER = re.compile(r"[1-9][0-9]{0,19}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
MAX_MINUTES = 30
MAX_WIDTH, MAX_HEIGHT = 2560, 1600
MAX_COMPRESSED_FRAME = MAX_WIDTH * MAX_HEIGHT * 3 + 8192
FRAME_HEADER = struct.Struct("!4sHHI")
FRAME_MAGIC = b"AVF1"
LOOPBACK = "127.0.0.1"
VMWARE_EXECUTABLE = "/usr/lib/vmware/bin/vmware-vmx"
INSPECTOR = "/usr/local/libexec/atlaso-workstation-console-inspect"
INSPECTOR_UNAVAILABLE = 3


class ConsoleError(ValueError):
    """The console could not be safely admitted or decoded."""


class InspectorUnavailable(ConsoleError):
    """Kernel process metadata requires a read-only privilege the runner lacks."""


def read_exact(stream: BinaryIO, length: int) -> bytes:
    """Read one complete, caller-bounded binary field.

    Args:
        stream: Binary stream positioned at the requested field.
        length: Number of bytes the caller has already bounded.
    """
    data = stream.read(length)
    if len(data) != length:
        raise EOFError
    return data


def pixel_count(width: int, height: int) -> int:
    """Return the pixel count of a supported framebuffer.

    Args:
        width: Framebuffer width in pixels.
        height: Framebuffer height in pixels.
    """
    if not (1 <= width <= MAX_WIDTH and 1 <= height <= MAX_HEIGHT):
        raise ConsoleError("Unsupported framebuffer dimensions.")
    return width * height


def owned_directory(path: Path, uid: int, *, private: bool = False) -> os.stat_result:
    """Check the directory itself without following a symlink leaf.

    Args:
        path: Expected directory path.
        uid: Linux user ID that must own the directory.
        private: Whether to require mode 0700.
    """
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != uid
        or (private and stat.S_IMODE(info.st_mode) != 0o700)
    ):
        raise ConsoleError("Build directory failed ownership checks.")
    return info


def identity(info: os.stat_result) -> tuple[int, int]:
    """Return the kernel identity of an ordinary path.

    Args:
        info: Stat result for the selected path.
    """
    return info.st_dev, info.st_ino


def read_owned(path: Path, uid: int, limit: int) -> tuple[bytes, tuple[int, int]]:
    """Read a bounded, unchanged, runner-owned regular file through one handle.

    Args:
        path: Expected regular file path.
        uid: Linux user ID that must own the file.
        limit: Maximum file size in bytes.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with open(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != uid
            or before.st_nlink != 1
            or before.st_mode & 0o022
            or not 0 < before.st_size <= limit
        ):
            raise ConsoleError("Build file failed ownership checks.")
        data = stream.read(limit + 1)
        after = path.lstat()
        if (identity(before), before.st_mtime_ns, before.st_size) != (
            identity(after), after.st_mtime_ns, after.st_size
        ) or len(data) != before.st_size:
            raise ConsoleError("Build file changed during admission.")
        return data, identity(before)


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    """Refuse duplicate keys in an original workflow record.

    Args:
        pairs: Decoded JSON object entries in source order.
    """
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ConsoleError("Ambiguous build record.")
    return result


def read_record(path: Path, uid: int) -> dict:
    """Read an ordinary JSON object from the original runner state.

    Args:
        path: Expected runner record path.
        uid: Linux user ID that must own the record.
    """
    record = json.loads(read_owned(path, uid, 65536)[0], object_pairs_hook=unique_object)
    if not isinstance(record, dict):
        raise ConsoleError("Invalid build record.")
    return record


def admit_build(base: Path, run: str, attempt: str, uid: int) -> Path:
    """Resolve the exact VMX from the run-attempt and VM creation records.

    Args:
        base: Canonical directory containing the workflow build records.
        run: Actions run ID.
        attempt: Actions run attempt number.
        uid: Linux user ID of the builder.
    """
    if not all(RUN_NUMBER.fullmatch(value) for value in (run, attempt)):
        raise ConsoleError("Invalid Actions identity.")
    if base.resolve(strict=True) != base:
        raise ConsoleError("Unexpected build root.")
    owned_directory(base, uid, private=True)
    stem = f"vmware-{run}-{attempt}"
    intent = read_owned(base / f".{stem}.intent", uid, 1024)[0].decode("ascii").split()
    if len(intent) != 4 or intent[:3] != [BUILD_REPOSITORY, run, attempt] or not COMMIT.fullmatch(intent[3]):
        raise ConsoleError("Unexpected workflow intent.")

    created = read_owned(base / f".{stem}.created", uid, 4096)[0].decode("utf-8").rstrip("\n").split(" ", 2)
    device, inode, root_path = created
    root = Path(root_path)
    if (
        root.parent != base
        or not re.fullmatch(re.escape(stem) + r"\.[A-Za-z0-9]{8}", root.name)
        or identity(owned_directory(root, uid, private=True)) != (int(device), int(inode))
    ):
        raise ConsoleError("Build root did not match its creation record.")

    # The workflow clones a fresh tools checkout and detaches at the intent SHA.
    tools = root / "tools"
    owned_directory(tools, uid)
    owned_directory(tools / ".git", uid)
    if read_owned(tools / ".git/HEAD", uid, 128)[0] != f"{intent[3]}\n".encode("ascii"):
        raise ConsoleError("Workflow tools checkout did not match the original intent.")

    state = root / "state"
    owned_directory(state, uid, private=True)
    release = read_record(state / "admitted.json", uid)
    build = read_record(state / "build-intent.json", uid)
    version, commit = release.get("version"), release.get("source_commit")
    if (
        not isinstance(version, str)
        or not VERSION.fullmatch(version)
        or not isinstance(commit, str)
        or not COMMIT.fullmatch(commit)
        or type(build.get("run_id")) is not int
        or build["run_id"] != int(run)
        or build.get("commit") != commit
    ):
        raise ConsoleError("Build intent did not match the admitted release and run.")
    name = f"Atlaso-Release-v{version.replace('.', '-')}-{commit[:12]}-Photon-Builder-VMware-run-{run}"
    vmx = state / name / f"{name}.vmx"
    if build.get("vmx") != str(vmx):
        raise ConsoleError("Unexpected VMX in the build intent.")
    owned_directory(vmx.parent, uid)
    if vmx.resolve(strict=True) != vmx:
        raise ConsoleError("Unexpected VMX path.")
    return vmx


def native_lines(command: list[str]) -> list[str]:
    """Read a bounded-time native observation without emitting provider output.

    Args:
        command: Native executable and argument list.
    """
    data = subprocess.check_output(command, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    if len(data) > 1024 * 1024:
        raise ConsoleError("Native inventory exceeded its limit.")
    return data.decode("utf-8").splitlines()


def check_running(vmx: Path) -> None:
    """Require one exact match in the native running Workstation inventory.

    Args:
        vmx: Exact VMX path admitted from the build records.
    """
    header, *running = native_lines(["vmrun", "-T", "ws", "list"])
    if (
        header != f"Total running VMs: {len(running)}"
        or any(not Path(path).is_absolute() for path in running)
        or running.count(str(vmx)) != 1
    ):
        raise ConsoleError("The exact build VM is unavailable.")


def vnc_configuration(vmx: Path, uid: int) -> tuple[int, bytes, tuple[int, int]]:
    """Read the loopback endpoint and disposable password in worker memory.

    Args:
        vmx: Exact VMX path admitted from the build records.
        uid: Linux user ID that must own the VMX file.
    """
    data, vmx_identity = read_owned(vmx, uid, 512 * 1024)
    fields: dict[bytes, bytes] = {}
    for line in data.splitlines():
        key, separator, value = line.partition(b"=")
        key = key.strip().lower()
        if not key.startswith(b"remotedisplay.vnc."):
            continue
        value = value.strip()
        if not separator or key in fields or not re.fullmatch(rb'"[^"\r\n]*"', value):
            raise ConsoleError("Ambiguous VMX console settings.")
        fields[key] = value[1:-1]
    address = fields.get(b"remotedisplay.vnc.ip")
    enabled = fields.get(b"remotedisplay.vnc.enabled", b"").lower()
    port = fields.get(b"remotedisplay.vnc.port", b"")
    password = fields.get(b"remotedisplay.vnc.password", b"")
    if (
        enabled != b"true"
        or address != LOOPBACK.encode("ascii")
        or not re.fullmatch(rb"[0-9]{4,5}", port)
        or not 5900 <= int(port) <= 65535
        or not re.fullmatch(rb"[\x21-\x7e]{1,64}", password)
        or b"|" in password  # VMX escape syntax is outside the generated password contract.
    ):
        raise ConsoleError("The VMX lacks an admitted private VNC endpoint.")
    return int(port), password, vmx_identity


def privileged_lines(*args: str) -> list[str]:
    """Use only the runner's explicitly configured noninteractive inspection access.

    Args:
        *args: Inspector operation and its validated selectors.
    """
    try:
        return native_lines(["/usr/bin/sudo", "-n", "--", INSPECTOR, *args])
    except (OSError, subprocess.SubprocessError):
        raise InspectorUnavailable("Runner process inspection is unavailable.") from None


def socket_owner(line: str, *, state: str, local: str, peer: str | None = None) -> int | None:
    """Identify a VMware process or recognize a socket with hidden ownership.

    Args:
        line: One socket inventory line.
        state: Expected kernel socket state.
        local: Expected local address and port.
        peer: Expected peer address and port when inspecting an accepted connection.
    """
    fields = line.split(maxsplit=5)
    if len(fields) < 5 or fields[0] != state or fields[3] != local or (peer is not None and fields[4] != peer):
        raise ConsoleError("Unexpected VNC socket binding.")
    if len(fields) == 5:
        return None
    owner = re.fullmatch(r'users:\(\("vmware-vmx",pid=([1-9][0-9]*),fd=[0-9]+\)\)', fields[5])
    if not owner:
        raise ConsoleError("The VNC socket has ambiguous provider ownership.")
    return int(owner[1])


def socket_lines(port: int, elevated: bool, *, peer: int | None = None) -> list[str]:
    """Observe only the selected TCP port or connection tuple.

    Args:
        port: Local VMware console port.
        elevated: Whether to request metadata through the configured inspector.
        peer: Loopback client port when inspecting an accepted connection.
    """
    if peer is None:
        if elevated:
            return privileged_lines("listener", str(port))
        return native_lines(["ss", "-H", "-O", "-ltnp", f"sport = :{port}"])
    if elevated:
        return privileged_lines("peer", str(port), str(peer))
    return native_lines(["ss", "-H", "-O", "-tnp", f"( sport = :{port} and dport = :{peer} )"])

def listener_pid(port: int, elevated: bool = False) -> tuple[int, bool]:
    """Require one kernel listener on IPv4 loopback with one VMware owner.

    Args:
        port: Expected VMware console port.
        elevated: Whether to start with the configured inspector.
    """
    listeners = socket_lines(port, elevated)
    if len(listeners) != 1:
        raise ConsoleError("The VNC listener is absent or ambiguous.")
    owner = socket_owner(listeners[0], state="LISTEN", local=f"{LOOPBACK}:{port}")
    if owner is not None:
        return owner, elevated
    if elevated:
        raise InspectorUnavailable("Runner process inspection is unavailable.")
    return listener_pid(port, elevated=True)


def process_start(pid: int) -> bytes:
    """Read the kernel start time, accounting for spaces in the process name.

    Args:
        pid: VMware process ID reported by the socket inventory.
    """
    fields = (Path("/proc") / str(pid) / "stat").read_bytes().rsplit(b") ", 1)[1].split()
    return fields[19]  # Overall field 22, counting the parenthesized comm as field 2.


def process_identity(pid: int, uid: int, vmx: Path) -> bytes:
    """Bind the admitted Workstation executable and start time to the exact VMX.

    Args:
        pid: VMware process ID reported by the socket inventory.
        uid: Linux user ID that must own the process.
        vmx: Exact VMX path that the process must be running.
    """
    process = Path("/proc") / str(pid)
    start = process_start(pid)
    if process.stat().st_uid != uid:
        raise ConsoleError("The VMware process is owned by a different account.")
    try:
        executable = os.readlink(process / "exe")
    except PermissionError:
        executable, = privileged_lines("executable", str(pid))
    if executable != VMWARE_EXECUTABLE:
        raise ConsoleError("The VNC process is not the installed VMware provider.")
    with (process / "cmdline").open("rb") as stream:
        args = stream.read(65537)
    if (
        len(args) > 65536
        or [arg for arg in args.split(b"\0") if arg.lower().endswith(b".vmx")] != [os.fsencode(vmx)]
        or process_start(pid) != start
    ):
        raise ConsoleError("The VMware process does not match the running build VMX.")
    return start


def check_connection(connection: socket.socket, port: int, pid: int, elevated: bool) -> None:
    """Prove the actual accepted peer belongs to the admitted VMware listener.

    Args:
        connection: TCP connection to the candidate loopback listener.
        port: Expected VMware console port.
        pid: Expected VMware process ID.
        elevated: Whether to request metadata through the configured inspector.
    """
    client_address, client_port = connection.getsockname()
    if client_address != LOOPBACK:
        raise ConsoleError("The console socket is not loopback.")
    deadline = time.monotonic() + 2
    while True:
        rows = socket_lines(port, elevated, peer=client_port)
        if len(rows) == 1:
            owner = socket_owner(rows[0], state="ESTAB", local=f"{LOOPBACK}:{port}", peer=f"{LOOPBACK}:{client_port}")
            if owner == pid:
                return
            if owner is not None:
                raise ConsoleError("The accepted VNC socket belongs to a different process.")
        if len(rows) > 1 or time.monotonic() >= deadline:
            raise ConsoleError("The accepted VNC socket could not be verified.")
        time.sleep(0.1)


class Framebuffer:
    """Process the two encodings requested from the VMware console."""

    def __init__(self, width: int, height: int) -> None:
        """Initialize storage for the admitted framebuffer dimensions.

        Args:
            width: Initial framebuffer width in pixels.
            height: Initial framebuffer height in pixels.
        """
        self.width = width
        self.height = height
        self.rgb = bytearray(pixel_count(width, height) * 3)

    def update(self, message: int, recv: Callable[[int], bytes]) -> bool:
        """Read a bounded update and retain only its RGB pixels.

        Args:
            message: RFB server message type.
            recv: Callback that reads an exact number of bytes from the admitted socket.
        """
        if message == 2:  # Bell.
            return False
        if message == 3:  # ServerCutText. Discard it without forwarding.
            _, length = struct.unpack("!3sI", recv(7))
            if length > 65536:
                raise ConsoleError("Unsupported console clipboard length.")
            recv(length)
            return False
        if message != 0:
            raise ConsoleError("Unsupported RFB message.")
        _, count = struct.unpack("!BH", recv(3))
        if count > 512:
            raise ConsoleError("Too many framebuffer rectangles.")
        remaining = len(self.rgb) // 3
        for index in range(count):
            x, y, width, height, encoding = struct.unpack("!HHHHi", recv(12))
            if encoding == -223 and index == count - 1:  # DesktopSize.
                self.__init__(width, height)
                return False  # Request a fresh full framebuffer at the new size.
            if (
                encoding != 0 or not width or not height
                or x + width > self.width or y + height > self.height or width * height > remaining
            ):
                raise ConsoleError("Unsupported framebuffer rectangle.")
            remaining -= width * height
            raw = recv(width * height * 4)
            rgb = bytearray(width * height * 3)
            rgb[0::3], rgb[1::3], rgb[2::3] = raw[2::4], raw[1::4], raw[0::4]
            for row in range(height):
                offset = ((y + row) * self.width + x) * 3
                start = row * width * 3
                self.rgb[offset:offset + width * 3] = rgb[start:start + width * 3]
        return count > 0

    def write(self, output: BinaryIO) -> None:
        """Send one bounded frame over SSH without saving an image.

        Args:
            output: Binary pipe carrying frames back to the local viewer.
        """
        data = zlib.compress(self.rgb, 3)
        output.write(FRAME_HEADER.pack(FRAME_MAGIC, self.width, self.height, len(data)))
        output.write(data)
        output.flush()


def authenticate(connection: socket.socket, recv: Callable[[int], bytes], password: bytes) -> None:
    """Perform only standard VNC challenge-response on the verified socket.

    Args:
        connection: Verified TCP connection to the VMware console.
        recv: Callback that reads an exact number of bytes from the admitted socket.
        password: Disposable VNC credential from the admitted VMX.
    """
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    version = recv(12)
    if version not in (b"RFB 003.003\n", b"RFB 003.007\n", b"RFB 003.008\n"):
        raise ConsoleError("Unsupported RFB version.")
    connection.sendall(version)
    if version == b"RFB 003.003\n":
        if recv(4) != b"\0\0\0\x02":
            raise ConsoleError("The console did not require VNC authentication.")
    else:
        available = recv(recv(1)[0])
        if 2 not in available:
            raise ConsoleError("The console did not offer VNC authentication.")
        connection.sendall(b"\x02")

    # RFB VNC authentication uses single DES with the key bits reversed.
    # TripleDES with the same eight-byte key repeated performs single DES.
    key = bytes(int(f"{value:08b}"[::-1], 2) for value in password[:8].ljust(8, b"\0"))
    cipher = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    connection.sendall(cipher.update(recv(16)) + cipher.finalize())
    if recv(4) != b"\0" * 4:
        raise ConsoleError("VNC authentication failed.")


def stream_console(vmx: Path, uid: int, deadline: float, output: BinaryIO) -> None:
    """Observe the exact build VM using one shared, read-only RFB session.

    Args:
        vmx: Exact VMX path admitted from the build records.
        uid: Linux user ID of the builder.
        deadline: Monotonic deadline for the remote viewing session.
        output: Binary pipe carrying frames back to the local viewer.
    """
    check_running(vmx)
    port, password, file_id = vnc_configuration(vmx, uid)
    pid, elevated = listener_pid(port)
    start_time = process_identity(pid, uid, vmx)
    with socket.create_connection((LOOPBACK, port), timeout=5) as connection, connection.makefile("rb") as stream:
        check_connection(connection, port, pid, elevated)
        if (
            listener_pid(port, elevated)[0] != pid
            or process_identity(pid, uid, vmx) != start_time
            or identity(vmx.lstat()) != file_id
        ):
            raise ConsoleError("The build console changed during admission.")

        def recv(length: int) -> bytes:
            """Read the next RFB field within the viewing deadline.

            Args:
                length: Exact byte count for the next RFB field.
            """
            if time.monotonic() >= deadline:
                raise TimeoutError
            return read_exact(stream, length)

        authenticate(connection, recv, password)
        del password
        connection.sendall(b"\x01")  # Shared ClientInit keeps existing viewers connected.
        width, height = struct.unpack("!HH", recv(4))
        frame = Framebuffer(width, height)
        recv(16)  # Default pixel format is replaced before asking for pixels.
        name_length = struct.unpack("!I", recv(4))[0]
        if name_length > 4096:
            raise ConsoleError("Unsupported console desktop name.")
        recv(name_length)
        connection.sendall(struct.pack("!BxxxBBBBHHHBBBxxx", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
        connection.sendall(struct.pack("!BxHii", 2, 2, 0, -223))
        while time.monotonic() < deadline:
            if process_start(pid) != start_time or identity(vmx.lstat()) != file_id:
                raise ConsoleError("The build console changed while viewing.")
            connection.sendall(struct.pack("!BBHHHH", 3, 0, 0, 0, frame.width, frame.height))
            for _ in range(12):
                message = recv(1)[0]
                if frame.update(message, recv):
                    frame.write(output)
                if message == 0:
                    break
            else:
                raise ConsoleError("No framebuffer update received.")
            time.sleep(min(1.5, max(0, deadline - time.monotonic())))


def main() -> int:
    """Run only as the build runner user and report a value-free exit status."""
    import pwd
    import resource

    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        run, attempt, minutes = sys.argv[1:]
        uid = os.getuid()
        if pwd.getpwuid(uid).pw_name != "builder" or not 1 <= int(minutes) <= MAX_MINUTES:
            return 1
        deadline = time.monotonic() + int(minutes) * 60
        vmx = admit_build(BUILD_ROOT, run, attempt, uid)
        stream_console(vmx, uid, deadline, sys.stdout.buffer)
    except InspectorUnavailable:
        return INSPECTOR_UNAVAILABLE
    except Exception:  # noqa: BLE001 - Never expose VMX credentials or native diagnostic text.
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
