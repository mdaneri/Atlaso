#!/usr/bin/python3 -IB
"""Expose only builder-owned Workstation loopback socket metadata through sudo."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

VMX = "/usr/lib/vmware/bin/vmware-vmx"
SOCKET_OWNER = re.compile(r'users:\(\("vmware-vmx",pid=([1-9][0-9]{0,9}),fd=[0-9]+\)\)')


def number(value: str, lower: int, upper: int) -> int:
    """Accept a bounded decimal port or PID before passing data to a native tool.

    Args:
        value: Decimal candidate supplied to the inspector.
        lower: Smallest accepted value.
        upper: Largest accepted value.
    """
    if not re.fullmatch(r"[1-9][0-9]{0,9}", value) or not lower <= int(value) <= upper:
        raise ValueError
    return int(value)


def workstation_process(pid: int, uid: int) -> bool:
    """Check the process owner and the real installed executable.

    Args:
        pid: Candidate VMware process ID.
        uid: Linux user ID that must own the process.
    """
    process = Path("/proc") / str(pid)
    return process.stat().st_uid == uid and os.readlink(process / "exe") == VMX


def socket_row(uid: int, port: int, peer_port: int | None = None) -> str:
    """Return only one builder-owned VMware socket on the requested loopback tuple.

    Args:
        uid: Linux user ID that must own the process.
        port: Local VMware console port.
        peer_port: Loopback client port for an accepted connection, or None to inspect a listener.
    """
    if peer_port is None:
        flag, predicate = "-ltnp", f"sport = :{port}"
    else:
        flag, predicate = "-tnp", f"( sport = :{port} and dport = :{peer_port} )"
    result = subprocess.check_output(
        ["/usr/bin/ss", "-H", "-O", flag, predicate], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"LC_ALL": "C"}, timeout=3, text=True, encoding="ascii",
    )
    if not result and peer_port is not None:
        return ""  # The server may not have accepted the TCP connection yet.
    row, = result.splitlines()
    state, _, _, address, peer, owners = row.split(maxsplit=5)
    owner = SOCKET_OWNER.fullmatch(owners)
    if (
        address != f"127.0.0.1:{port}"
        or state != ("LISTEN" if peer_port is None else "ESTAB")
        or (peer_port is not None and peer != f"127.0.0.1:{peer_port}")
        or owner is None
        or not workstation_process(int(owner[1]), uid)
    ):
        raise ValueError
    return row


def inspect(arguments: list[str], uid: int) -> str:
    """Dispatch only read-only observations.

    Args:
        arguments: Inspector operation and its decimal selectors.
        uid: Linux user ID of the builder account.
    """
    match arguments:
        case ["listener", port]:
            return socket_row(uid, number(port, 5900, 65535))
        case ["peer", port, client_port]:
            return socket_row(uid, number(port, 5900, 65535), number(client_port, 1024, 65535))
        case ["executable", pid] if workstation_process(number(pid, 1, 2**31 - 1), uid):
            return VMX
        case _:
            raise ValueError


def main() -> int:
    """Return only admitted socket metadata or a value-free refusal."""
    import pwd

    if os.geteuid() != 0 or os.environ.get("SUDO_USER") != "builder":
        return 1
    try:
        result = inspect(sys.argv[1:], pwd.getpwnam("builder").pw_uid)
    except (KeyError, OSError, ValueError, subprocess.SubprocessError):
        return 1
    if result:
        print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
