"""Export and boot-smoke a completed Linux Workstation template."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

from scripts.virtualization.validate_ova import validate_ovf_package
from scripts.virtualization.workstation_image import (
    TOOL_ROOT,
    WorkstationBuildError,
    _new_json,
    _private_directory,
    _prove_stopped,
    _run,
    _running_vms,
)
from scripts.virtualization.workstation_release import RELEASE_TAG

SMOKE_LOG_WINDOW = 256 * 1024
TOOLS_HALT_REQUEST = b"Tools: sending 'OS_Halt' (state = 1) state change request"
TOOLS_HALT_ACK = b"Tools: State change '1' progress: last event 0, event 1, success 1."
RECENT_TOOLS_HEARTBEAT = re.compile(
    rb"Tools: \[RunningStatus\] Last heartbeat value [1-9][0-9]* \(last received (?:[0-9]|1[0-9])s ago\)"
)
CONNECT_AT_BOOT = re.compile(r"^\s*ethernet[01]\.startConnected\s*=", re.IGNORECASE)
SMOKE_IDENTITY_FIELD = re.compile(
    r'^\s*(displayName|scsi[0-9]+:[0-9]+\.fileName|ethernet[01]\.startConnected)\s*=\s*"([^"]+)"\s*$',
    re.IGNORECASE,
)


def _assert_path(state: Path, run_id: int) -> Path:
    """Verify the original action identity and exact builder VMX before export.

    Args:
        state: Directory holding the invocation's build intent.
        run_id: GitHub run ID that created the owned builder.
    """
    intent = json.loads((state / "build-intent.json").read_text(encoding="utf-8"))
    vmx = Path(intent["vmx"])
    if (
        intent["run_id"] != run_id
        or vmx.resolve(strict=True) != vmx
        or vmx.parent.parent != state
        or vmx.stem != vmx.parent.name
    ):
        raise WorkstationBuildError("The Workstation export target differs from its build intent.")
    _prove_stopped(vmx)
    return vmx


def _verify_tools(vmx: Path) -> bool:
    """Wait for the imported guest to boot far enough to start native VMware Tools.

    Args:
        vmx: Exact imported VM configuration path.

    Returns:
        Whether Workstation reported VMware Tools running before the deadline.
    """
    deadline = time.monotonic() + 420
    while time.monotonic() < deadline:
        result = subprocess.run(
            ["vmrun", "-T", "ws", "checkToolsState", str(vmx)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip() == "running":
            return True
        if not any(path.resolve() == vmx for path in _running_vms()):
            raise WorkstationBuildError("The imported Workstation VM powered off before VMware Tools was ready.")
        time.sleep(5)
    return False


def _stop_smoke(vmx: Path, *, probe_guest_tools: bool) -> bool:
    """Soft-stop the smoke VM and optionally verify a fresh Tools response.

    Args:
        vmx: Exact running smoke guest already admitted by its owner.
        probe_guest_tools: Check the Workstation log for guest acknowledgment.
    """
    with ExitStack() as stack:
        log = None
        if probe_guest_tools:
            log_path = vmx.parent / "vmware.log"
            try:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                candidate = stack.enter_context(os.fdopen(os.open(log_path, flags), "rb"))
                metadata = os.fstat(candidate.fileno())
                if (
                    stat.S_ISREG(metadata.st_mode)
                    and metadata.st_nlink == 1
                    and log_path.resolve(strict=True) == log_path
                    and os.path.samestat(metadata, log_path.stat())
                ):
                    candidate.seek(0, os.SEEK_END)
                    log = candidate
            except OSError:
                pass  # A missing or inaccessible log cannot confirm Tools.

        _run(["vmrun", "-T", "ws", "stop", str(vmx), "soft"], "Shut down the verified smoke guest", 80, cwd=vmx.parent)

        if log is None:
            return False
        appended = log.read(SMOKE_LOG_WINDOW + 1)
        if len(appended) > SMOKE_LOG_WINDOW:
            return False
        _, request, after_request = appended.partition(TOOLS_HALT_REQUEST)
        before_ack, ack, _ = after_request.partition(TOOLS_HALT_ACK)
        return bool(request and ack and RECENT_TOOLS_HEARTBEAT.search(before_ack))


def _smoke_identity(vmx: Path, owner: tuple[int, int]) -> tuple[tuple[int, int], dict[str, str]]:
    """Bind an ordinary VMX and its stable configuration to the imported guest directory.

    Args:
        vmx: Exact VMX from the original smoke import.
        owner: Original device and inode of the smoke directory.
    """
    directory = vmx.parent.lstat()
    current = vmx.lstat()
    if (
        (directory.st_dev, directory.st_ino) != owner
        or not stat.S_ISDIR(directory.st_mode)
        or not stat.S_ISREG(current.st_mode)
        or current.st_nlink != 1
        or vmx.resolve(strict=True) != vmx
    ):
        raise WorkstationBuildError("The smoke VMX or its owning directory changed unexpectedly.")

    identity = (current.st_dev, current.st_ino)
    settings: dict[str, str] = {}
    for line in vmx.read_text(encoding="utf-8").splitlines():
        match = SMOKE_IDENTITY_FIELD.fullmatch(line)
        if match is None:
            continue
        key, value = match.groups()
        key = key.lower()
        if key in settings:
            raise WorkstationBuildError("The smoke VMX has ambiguous identity fields.")
        if key.startswith("scsi"):
            disk = (vmx.parent / value).resolve(strict=True)
            if disk.parent != vmx.parent or not disk.is_file():
                raise WorkstationBuildError("A smoke VM disk escaped the owned import directory.")
            value = str(disk)
        settings[key] = value.lower() if key.endswith(".startconnected") else value

    after = vmx.lstat()
    after_directory = vmx.parent.lstat()
    if (
        (after.st_dev, after.st_ino) != identity
        or (after_directory.st_dev, after_directory.st_ino) != owner
        or not settings.get("displayname")
        or not any(key.startswith("scsi") for key in settings)
        or any(settings.get(f"ethernet{index}.startconnected") != "false" for index in range(2))
    ):
        raise WorkstationBuildError("The smoke VMX identity or disconnected NIC configuration could not be verified.")
    return identity, settings


def _smoke_import(directory: Path, descriptor: Path, state: Path) -> None:
    """Import the exported descriptor and boot a separate VM with disconnected NICs.

    Args:
        directory: New invocation-owned VM import directory.
        descriptor: Validated OVF descriptor to import.
        state: Build state directory for the smoke intent receipt.
    """
    directory.mkdir(mode=0o700)
    original_directory = directory.lstat()
    owner = (original_directory.st_dev, original_directory.st_ino)
    vmx = directory / "Atlaso-OVF-Smoke.vmx"
    _new_json(state / "smoke-intent.json", {"vmx": str(vmx), "descriptor": str(descriptor)})
    _run(
        ["ovftool", "--acceptAllEulas", "--targetType=VMX", "--diskMode=monolithicSparse", str(descriptor), str(vmx)],
        "Import the exported OVF in Workstation", 900, cwd=directory,
    )
    if vmx.resolve(strict=True) != vmx or not vmx.is_file():
        raise WorkstationBuildError("OVF Tool did not create the expected smoke VM.")
    vmx_text = vmx.read_text(encoding="utf-8")
    settings = [line for line in vmx_text.splitlines() if not CONNECT_AT_BOOT.match(line)]
    settings.extend(['ethernet0.startConnected = "FALSE"', 'ethernet1.startConnected = "FALSE"'])
    staged = vmx.with_suffix(".staged")
    with staged.open("x", encoding="utf-8") as sink:
        sink.write("\n".join(settings) + "\n")
    staged.replace(vmx)
    _, imported_settings = _smoke_identity(vmx, owner)
    tools_ready: bool | None = None
    tools_responded_to_shutdown = False
    try:
        print("Boot the imported OVF in Workstation", flush=True)
        subprocess.run(
            ["vmrun", "-T", "ws", "start", str(vmx), "nogui"],
            cwd=directory,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
            check=True,
        )
        tools_ready = _verify_tools(vmx)
    finally:
        running = _running_vms()
        matches = [path for path in running if path.resolve() == vmx]
        if matches:
            if matches != [vmx]:
                raise WorkstationBuildError("Workstation did not identify one exact running smoke VM.")
            # Workstation may replace the VMX while booting. Admit only the
            # imported settings at the exact running provider path.
            admitted = _smoke_identity(vmx, owner)
            if admitted[1] != imported_settings or _running_vms().count(vmx) != 1 or _smoke_identity(vmx, owner) != admitted:
                raise WorkstationBuildError("The running smoke VM no longer matches its imported identity.")
            tools_responded_to_shutdown = _stop_smoke(vmx, probe_guest_tools=tools_ready is False)
            deadline = time.monotonic() + 45
            while any(path.resolve() == vmx for path in _running_vms()) and time.monotonic() < deadline:
                time.sleep(2)
    _prove_stopped(vmx)
    if not tools_ready and not tools_responded_to_shutdown:
        raise WorkstationBuildError(
            "The imported guest did not report running VMware Tools or acknowledge the native soft shutdown."
        )
    if tools_responded_to_shutdown:
        print("The imported guest confirmed VMware Tools through a fresh heartbeat and native soft shutdown.", flush=True)


def produce(state: Path, run_id: int) -> Path:
    """Validate and boot-smoke the complete descriptor, payload, manifest, and provenance.

    Args:
        state: Invocation-owned directory with the admitted build artifacts.
        run_id: Original GitHub run ID.
    """
    state = _private_directory(state)
    if run_id <= 0:
        raise WorkstationBuildError("The OVF export requires the original GitHub run ID.")
    vmx = _assert_path(state, run_id)
    admitted = json.loads((state / "admitted.json").read_text(encoding="utf-8"))
    version = admitted["version"]
    if RELEASE_TAG.fullmatch(f"v{version}") is None:
        raise WorkstationBuildError("The export release version is invalid.")
    name = f"atlaso-v{version}"
    output = state / f"{name}-ovf"
    if output.exists() or output.is_symlink():
        raise WorkstationBuildError("The OVF output directory already exists.")
    _run(
        [
            "pwsh", "-NoProfile", "-File", str(TOOL_ROOT / "scripts/windows/vmware/export-ovf.ps1"),
            "-ProtectedExport", "-NoOva", "-Name", name, "-SourceVmxPath", str(vmx),
            "-VirtualizationSourceMetadata", str(state / "software/virtualization-source.json"),
            "-OutputDirectory", str(output),
        ],
        "Export and validate the canonical VMware OVF", 900, cwd=TOOL_ROOT,
    )
    descriptors = list(output.rglob("*.ovf"))
    if len(descriptors) != 1:
        raise WorkstationBuildError("OVF Tool did not emit one canonical OVF descriptor.")
    descriptor = descriptors[0]
    if not (descriptor.parent == output or descriptor.parent.parent == output):
        raise WorkstationBuildError("The exported descriptor was not under the owned package directory.")
    package = validate_ovf_package(descriptor.parent)
    if package["product_version"] != version or package["source_commit"] != admitted["source_commit"]:
        raise WorkstationBuildError("The exported OVF does not identify the selected software version.")
    _smoke_import(state / "smoke", descriptor, state)
    _prove_stopped(vmx)
    if validate_ovf_package(descriptor.parent) != package:
        raise WorkstationBuildError("The VMware package changed during the import smoke.")
    return descriptor.parent


def main() -> int:
    """Export a VMware-only artifact and provide its final path to GitHub Actions."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--run-id", type=int, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = produce(args.state, args.run_id)
    except WorkstationBuildError as error:
        parser.exit(1, f"{error}\n")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as sink:
        sink.write(f"package={result}\n")
    print("The complete VMware OVF imported and reached running guest tools.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
