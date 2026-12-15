"""Open the live, view-only console of a private Linux VMware Actions build."""

from __future__ import annotations

import argparse
import ipaddress
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path
from typing import BinaryIO

from scripts.virtualization import workstation_console_worker as wire

SSH_OPTIONS = (
    "BatchMode=yes",
    "StrictHostKeyChecking=yes",
    "UpdateHostKeys=no",
    "VerifyHostKeyDNS=no",
    "KnownHostsCommand=none",
    "PreferredAuthentications=publickey",
    "PubkeyAuthentication=yes",
    "IdentityFile=none",
    "CertificateFile=none",
    "IdentitiesOnly=no",
    "PKCS11Provider=none",
    "SecurityKeyProvider=internal",
    "ControlMaster=no",
    "ControlPath=none",
    "ClearAllForwardings=yes",
    "ForwardAgent=no",
    "ForwardX11=no",
    "Tunnel=no",
    "ProxyCommand=none",
    "SessionType=default",
    "RemoteCommand=none",
    "PermitLocalCommand=no",
    "ForkAfterAuthentication=no",
    "StdinNull=no",
    "EscapeChar=none",
    "ConnectTimeout=8",
    "ServerAliveInterval=10",
    "ServerAliveCountMax=2",
)
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def positive_id(value: str) -> str:
    """Accept only canonical Actions selectors.

    Args:
        value: Run ID or attempt number supplied on the command line.
    """
    if not wire.RUN_NUMBER.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a positive decimal Actions identifier")
    return value


def ssh_host(value: str) -> str:
    """Accept a direct host, address, or OpenSSH alias without shell syntax.

    Args:
        value: Direct host name, address, or OpenSSH alias supplied by the operator.
    """
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", value):
        return value
    if "%" not in value:
        try:
            return str(ipaddress.IPv6Address(value))
        except ValueError:
            pass
    raise argparse.ArgumentTypeError("expected a host name, address, or SSH alias")


def viewing_minutes(value: str) -> int:
    """Bound the session on both sides of the connection.

    Args:
        value: Requested viewing duration as a decimal string.
    """
    if not wire.RUN_NUMBER.fullmatch(value) or int(value) > wire.MAX_MINUTES:
        raise argparse.ArgumentTypeError(f"expected 1 through {wire.MAX_MINUTES} minutes")
    return int(value)


def ssh_command(host: str) -> list[str]:
    """Use the Windows OpenSSH client or the system client on other desktops.

    Args:
        host: Validated destination for the Linux build runner.
    """
    if os.name == "nt":
        executable = Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh.exe"
    else:
        resolved = shutil.which("ssh")
        if resolved is None:
            raise FileNotFoundError
        executable = Path(resolved)
    command = [str(executable), "-T", "-l", "builder"]
    for option in SSH_OPTIONS:
        command.extend(("-o", option))
    return [*command, "--", host]


def require_agent_only(command: list[str]) -> None:
    """Reject identity or certificate files appended by trusted SSH configuration.

    Args:
        command: SSH argument list before a remote command is appended.
    """
    result = subprocess.run(
        [command[0], "-G", *command[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW, timeout=8, check=True,
    )
    keys = {b"identityfile", b"certificatefile"}
    settings = [line.partition(b" ") for line in result.stdout.splitlines()]
    files = [(key, value) for key, _, value in settings if key in keys]
    if {key for key, _ in files} != keys or any(value != b"none" for _, value in files):
        raise wire.ConsoleError("Use an SSH alias without configured identity or certificate files.")


def launch(command: list[str], run: str, attempt: str, minutes: int) -> subprocess.Popen[bytes]:
    """Start a single SSH command, passing source and receiving frames on private pipes.

    Args:
        command: SSH argument list for the trusted destination.
        run: Actions run ID.
        attempt: Actions run attempt number.
        minutes: Maximum worker lifetime in minutes.
    """
    run, attempt = positive_id(run), positive_id(attempt)
    minutes = viewing_minutes(str(minutes))
    remote = f"exec timeout --kill-after=2s {minutes * 60 + 2}s python3 -I -B -u - {run} {attempt} {minutes}"
    return subprocess.Popen(
        [*command, remote], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW,
    )


def read_frame(stream: BinaryIO) -> bytes | None:
    """Convert one validated wire frame to the binary PPM format accepted by Tk.

    Args:
        stream: Binary pipe carrying the worker's framed output.
    """
    header = stream.read(wire.FRAME_HEADER.size)
    if not header:
        return None
    if len(header) != wire.FRAME_HEADER.size:
        raise wire.ConsoleError("Truncated console frame header.")
    magic, width, height, size = wire.FRAME_HEADER.unpack(header)
    if magic != wire.FRAME_MAGIC or not 0 < size <= wire.MAX_COMPRESSED_FRAME:
        raise wire.ConsoleError("Invalid console frame header.")
    expected = wire.pixel_count(width, height) * 3
    decoder = zlib.decompressobj()
    rgb = decoder.decompress(wire.read_exact(stream, size), expected + 1)
    if len(rgb) != expected or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise wire.ConsoleError("Invalid console frame payload.")
    return f"P6\n{width} {height}\n255\n".encode("ascii") + rgb


def fit_frame(frame: bytes, max_width: int, max_height: int) -> bytes:
    """Fit a validated PPM frame in the Tk viewport while preserving its proportions.

    Args:
        frame: Complete binary PPM image returned by read_frame.
        max_width: Available viewport width in pixels.
        max_height: Available viewport height in pixels.
    """
    _, dimensions, _, pixels = frame.split(b"\n", 3)
    width, height = map(int, dimensions.split())
    if width <= max_width and height <= max_height:
        return frame

    if max_width * height <= max_height * width:
        fitted_width = max_width
        fitted_height = max(1, height * max_width // width)
    else:
        fitted_height = max_height
        fitted_width = max(1, width * max_height // height)

    x_offsets = [3 * ((2 * column + 1) * width // (2 * fitted_width)) for column in range(fitted_width)]
    source_stride = width * 3
    output = bytearray(f"P6\n{fitted_width} {fitted_height}\n255\n".encode("ascii"))
    for row in range(fitted_height):
        source_row = (2 * row + 1) * height // (2 * fitted_height)
        start = source_row * source_stride
        row_pixels = pixels[start:start + source_stride]
        output.extend(b"".join(row_pixels[offset:offset + 3] for offset in x_offsets))
    return bytes(output)


def receive(
    process: subprocess.Popen[bytes], source: bytes, frames: queue.Queue[bytes], finished: threading.Event,
) -> None:
    """Deliver only the latest complete frame to Tk and discard all transport diagnostics.

    Args:
        process: SSH subprocess with private input and output pipes.
        source: Standalone Python source for the remote worker.
        frames: Single-slot queue that transfers the latest decoded frame to Tk.
        finished: Event set when the reader has exited.
    """
    try:
        if process.stdin is None or process.stdout is None:
            return
        with process.stdin as worker_input:
            worker_input.write(source)
        with process.stdout as worker_output:
            while (frame := read_frame(worker_output)) is not None:
                try:
                    frames.get_nowait()
                except queue.Empty:
                    pass
                frames.put_nowait(frame)
    except (EOFError, OSError, ValueError, zlib.error):
        pass
    finally:
        finished.set()


def stop(process: subprocess.Popen[bytes]) -> None:
    """Close the exact SSH transport on window expiry or operator exit.

    Args:
        process: SSH subprocess owned by this viewer.
    """
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def view(args: argparse.Namespace, command: list[str], source: bytes, deadline: float) -> int:
    """Show the framebuffer in the approved native window without input bindings.

    Args:
        args: Parsed run selectors and viewing duration.
        command: SSH argument list for the trusted destination.
        source: Standalone Python source for the remote worker.
        deadline: Local monotonic deadline for the viewing window.
    """
    try:
        import tkinter as tk
    except ImportError:
        raise wire.ConsoleError("Install Python's Tk support.") from None
    try:
        window = tk.Tk()
    except tk.TclError:
        raise wire.ConsoleError("Tk could not open a desktop window.") from None
    window.title(f"Atlaso build {args.run_id} / attempt {args.attempt} · View only")
    status = tk.Label(window, text="Connecting over SSH · View only", anchor="w", padx=10, pady=6)
    status.pack(side="bottom", fill="x")
    screen = tk.Label(
        window, background="black", foreground="white", text="Connecting to the running build VM…",
        borderwidth=0, highlightthickness=0, padx=0, pady=0,
    )
    screen.pack(fill="both", expand=True)
    window.geometry("1040x785")

    frames: queue.Queue[bytes] = queue.Queue(maxsize=1)
    finished = threading.Event()
    latest_frame: bytes | None = None
    rendered_size: tuple[int, int] | None = None
    image: tk.PhotoImage | None = None
    refused = False
    process = launch(command, args.run_id, args.attempt, args.minutes)
    reader = threading.Thread(target=receive, args=(process, source, frames, finished), daemon=True)
    reader.start()

    def display() -> None:
        nonlocal latest_frame, rendered_size, image, refused
        if time.monotonic() >= deadline:
            window.destroy()
            return
        try:
            latest_frame = frames.get_nowait()
        except queue.Empty:
            pass
        else:
            rendered_size = None
            status.configure(text="Connected · View only")

        size = screen.winfo_width(), screen.winfo_height()
        if latest_frame is not None and size != rendered_size:
            image = tk.PhotoImage(data=fit_frame(latest_frame, *size), format="PPM")
            screen.configure(image=image, text="")
            rendered_size = size
        if finished.is_set():
            if image is None:
                refused = True
                message = "Check SSH trust, the run attempt, and whether its VM is running."
                if process.poll() == wire.INSPECTOR_UNAVAILABLE:
                    message = "The runner could not verify VMware socket ownership."
                screen.configure(text=f"Console unavailable. {message}", wraplength=850)
                status.configure(text="Connection refused")
            else:
                status.configure(text="Disconnected · Last frame")
        window.after(200, display)

    try:
        window.after(0, display)
        window.mainloop()
    finally:
        stop(process)
        reader.join(timeout=2)
    return int(refused)


def main(argv: list[str] | None = None) -> int:
    """Parse public selectors and launch the time-limited console.

    Args:
        argv: Optional command-line arguments for the viewer.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True, type=positive_id)
    parser.add_argument("--attempt", required=True, type=positive_id)
    parser.add_argument("--host", required=True, type=ssh_host, help="Trusted SSH host or alias for the Linux builder")
    parser.add_argument("--minutes", default=10, type=viewing_minutes, help="Viewing window in minutes (1 to 30, default 10)")
    args = parser.parse_args(argv)
    deadline = time.monotonic() + args.minutes * 60
    try:
        source = Path(wire.__file__).read_bytes()
        command = ssh_command(args.host)
        require_agent_only(command)
        return view(args, command, source, deadline)
    except wire.ConsoleError as error:
        print(f"Console unavailable. {error}", file=sys.stderr)
    except (KeyError, OSError, subprocess.SubprocessError):
        print("Console unavailable. Check OpenSSH, Tk, and the trusted host configuration.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
