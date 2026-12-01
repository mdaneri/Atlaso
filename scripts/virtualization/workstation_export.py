"""Export and boot-smoke a completed Linux Workstation template."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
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

CONNECT_AT_BOOT = re.compile(r"^\s*ethernet[01]\.startConnected\s*=", re.IGNORECASE)


def _assert_path(state: Path, run_id: int) -> Path:
    """Verify the original action identity and exact builder VMX before export."""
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


def _verify_tools(vmx: Path) -> None:
    """Wait for the imported guest to boot far enough to start native VMware Tools."""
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
            return
        if not any(path.resolve() == vmx for path in _running_vms()):
            raise WorkstationBuildError("The imported Workstation VM powered off before VMware Tools was ready.")
        time.sleep(5)
    raise WorkstationBuildError("The imported guest did not report running VMware Tools by the boot deadline.")


def _smoke_import(directory: Path, descriptor: Path, state: Path) -> None:
    """Import the exported descriptor and boot a separate VM with disconnected NICs."""
    directory.mkdir(mode=0o700)
    vmx = directory / "Atlaso-OVF-Smoke.vmx"
    _new_json(state / "smoke-intent.json", {"vmx": str(vmx), "descriptor": str(descriptor)})
    _run(
        ["ovftool", "--acceptAllEulas", "--diskMode=thin", str(descriptor), str(vmx)],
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
    original = vmx.stat()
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
        _verify_tools(vmx)
    finally:
        if any(path.resolve() == vmx for path in _running_vms()):
            current = vmx.stat()
            if vmx.is_symlink() or (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
                raise WorkstationBuildError("The smoke VMX changed identity. Preserve it for scoped verification.")
            _run(["vmrun", "-T", "ws", "stop", str(vmx), "soft"], "Shut down the verified smoke guest", 80, cwd=directory)
            deadline = time.monotonic() + 45
            while any(path.resolve() == vmx for path in _running_vms()) and time.monotonic() < deadline:
                time.sleep(2)
    _prove_stopped(vmx)


def produce(state: Path, run_id: int) -> Path:
    """Validate and boot-smoke the complete descriptor, payload, manifest, and provenance."""
    state = _private_directory(state)
    if run_id <= 0:
        raise WorkstationBuildError("The OVF export requires the original GitHub run ID.")
    vmx = _assert_path(state, run_id)
    admitted = json.loads((state / "admitted.json").read_text(encoding="utf-8"))
    version = admitted["version"]
    if RELEASE_TAG.fullmatch(f"v{version}") is None:
        raise WorkstationBuildError("The export release version is invalid.")
    name = f"atlaso-v{version}"
    output = TOOL_ROOT / "image/vmware-workstation/ovf" / f"{name}-{run_id}"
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
