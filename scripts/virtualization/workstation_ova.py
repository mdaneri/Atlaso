"""Assemble a validated VMware OVA from the native Workstation export."""

from __future__ import annotations

import argparse
import os
import shutil
import tarfile
from pathlib import Path

from scripts.virtualization.validate_ova import (
    OvaValidationError,
    require_ova_release_size,
    validate_ova,
    validate_ovf_package,
)


def build_ova(state: Path, package: Path) -> Path:
    """Create and revalidate the release archive using invocation-owned state.

    Args:
        state: Original run's private build state.
        package: Boot-tested OVF package within that state.
    """
    if state.resolve(strict=True) != state or package.resolve(strict=True) != package or state not in package.parents:
        raise OvaValidationError("The OVF package must be inside the original build state.")
    contract = validate_ovf_package(package)
    members = [contract["ovf"], contract["manifest"]]
    members.extend(sorted([contract["provenance"], *(disk["file"] for disk in contract["payloads"])]))
    block = tarfile.BLOCKSIZE
    record = tarfile.RECORDSIZE
    stream = sum(block + ((package / name).stat().st_size + block - 1) // block * block for name in members)
    archive_bytes = ((stream + 2 * block + record - 1) // record) * record
    require_ova_release_size(archive_bytes)
    if shutil.disk_usage(state).free < 2 * archive_bytes:
        raise OvaValidationError("The runner needs room for the OVA and its validation extraction.")

    output = state / "standalone-ova"
    output.mkdir(mode=0o700)
    archive = output / f"atlaso-v{contract['product_version']}.ova"
    with tarfile.open(archive, mode="x", format=tarfile.USTAR_FORMAT) as tar:
        for name in members:
            tar.add(package / name, arcname=name, recursive=False)

    require_ova_release_size(archive.stat().st_size)
    verified = validate_ova(archive, extraction_directory=output / "extracted")
    if (
        archive.stat().st_size != archive_bytes
        or any(verified[key] != contract[key] for key in ("source_commit", "product_version", "payloads"))
        or validate_ovf_package(package) != contract
    ):
        raise OvaValidationError("The verified OVA differs from the original OVF package.")
    print(f"Verified the standalone VMware OVA ({archive_bytes} bytes).")
    return archive


def main() -> None:
    """Create the owned OVA and identify it for Actions artifact staging."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--package", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        archive = build_ova(args.state, args.package)
    except OvaValidationError as error:
        parser.exit(1, f"{error}\n")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as sink:
        sink.write(f"archive={archive}\n")


if __name__ == "__main__":
    main()
