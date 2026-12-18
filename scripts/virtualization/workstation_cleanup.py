"""Release only the original build directory after verified public OVA delivery."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
from pathlib import Path

from scripts.virtualization.validate_ova import (
    OvaValidationError,
    require_ova_release_size,
)
from scripts.virtualization.workstation_export import _assert_path
from scripts.virtualization.workstation_image import (
    BUILDER_ROOT,
    WorkstationBuildError,
    _hash,
    _new_json,
    _prove_stopped,
    _running_vms,
)
from scripts.virtualization.workstation_publish import (
    _require_tag,
    match_asset,
    public_release,
)
from scripts.virtualization.workstation_release import COMMIT, RELEASE_TAG

BUILDER_REPOSITORY = "mdaneri/atlaso-vmware-build"


def _read_receipt(path: Path) -> str:
    """Read one small, ordinary, builder-owned receipt.

    Args:
        path: Exact receipt path within the owned build data.
    """
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_size > 16_384:
        raise WorkstationBuildError("An original build receipt failed ownership validation.")
    return path.read_text(encoding="utf-8")


def owned_root(run_id: int, attempt: int, tools_commit: str) -> tuple[Path, tuple[int, int]]:
    """Resolve the original private run directory through its outside creation receipt.

    Args:
        run_id: Original private workflow run ID.
        attempt: Original build attempt, including when only the cleanup job is rerun.
        tools_commit: Reviewed tools commit used by that build.
    """
    if run_id <= 0 or attempt <= 0 or not COMMIT.fullmatch(tools_commit):
        raise WorkstationBuildError("The cleanup build identity is invalid.")
    if BUILDER_ROOT.resolve(strict=True) != BUILDER_ROOT:
        raise WorkstationBuildError("The VMware build root is not an ordinary private directory.")
    parent = BUILDER_ROOT.lstat()
    if (parent.st_uid, stat.S_IMODE(parent.st_mode)) != (os.getuid(), 0o700):
        raise WorkstationBuildError("The VMware build root is not owned by this runner account.")
    stem = f"vmware-{run_id}-{attempt}"
    receipt = BUILDER_ROOT / f".{stem}"
    if _read_receipt(receipt.with_suffix(".intent")).split() != [
        BUILDER_REPOSITORY, str(run_id), str(attempt), tools_commit,
    ]:
        raise WorkstationBuildError("Cleanup does not match the original build intent.")
    device, inode, name = _read_receipt(receipt.with_suffix(".created")).strip().split(maxsplit=2)
    root = Path(name)
    identity = (int(device), int(inode))
    if root.parent != BUILDER_ROOT or not re.fullmatch(rf"{stem}\.[A-Za-z0-9]{{8}}", root.name):
        raise WorkstationBuildError("The original directory is outside the admitted build root.")
    if (
        os.path.lexists(root)
        and (
            root.resolve(strict=True) != root
            or not stat.S_ISDIR((info := root.lstat()).st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700
            or (info.st_dev, info.st_ino) != identity
        )
    ):
        raise WorkstationBuildError("The build directory no longer matches its original owner and identity.")
    return root, identity


def _prove_first_cleanup(root: Path, run_id: int, publication: dict) -> None:
    """Match the owned source, archive, and stopped VMs before first removal.

    Args:
        root: Original receipted run directory.
        run_id: Original workflow run number.
        publication: Independently verified public asset identity.
    """
    state = root / "state"
    archive = state / "standalone-ova" / publication["name"]
    if (
        archive.resolve(strict=True) != archive
        or archive.stat().st_size != publication["size"]
        or _hash(archive, "sha256") != publication["sha256"]
    ):
        raise WorkstationBuildError("The published OVA receipt does not match the owned archive.")
    admitted = json.loads(_read_receipt(state / "admitted.json"))
    if admitted["source_commit"] != publication["commit"] or admitted["source_software_tag"] != publication["tag"]:
        raise WorkstationBuildError("The OVA publication identifies a different software build.")
    _assert_path(state, run_id)
    smoke = Path(json.loads(_read_receipt(state / "smoke-intent.json"))["vmx"])
    if smoke != state / "smoke" / "Atlaso-OVF-Smoke.vmx" or smoke.resolve(strict=True) != smoke:
        raise WorkstationBuildError("The smoke VM no longer matches its intent.")
    _prove_stopped(smoke)
    if os.path.lexists(state / "private"):
        raise WorkstationBuildError("Build-private recovery state still exists.")


def clean(run_id: int, attempt: int, tools_commit: str, publication: dict) -> dict:
    """Verify public asset, run ownership, and VM shutdown before releasing disk space.

    Args:
        run_id: Original build run.
        attempt: Original build attempt.
        tools_commit: Exact pinned tools commit for the original build.
        publication: Public asset receipt from this run's protected hosted publisher.
    """
    root, identity = owned_root(run_id, attempt, tools_commit)
    tag, name, size, checksum = (publication[key] for key in ("tag", "name", "size", "sha256"))
    if (
        not RELEASE_TAG.fullmatch(tag) or name != f"atlaso-{tag}.ova"
        or not COMMIT.fullmatch(publication["commit"]) or not re.fullmatch(r"[0-9a-f]{64}", checksum)
    ):
        raise WorkstationBuildError("Cleanup requires a version-bound public OVA receipt.")
    require_ova_release_size(size)
    _require_tag(tag, publication["commit"])
    release = public_release(tag)
    asset = match_asset(release, name, size, checksum)
    if asset is None or asset["id"] != publication["asset_id"] or release["id"] != publication["release_id"]:
        raise WorkstationBuildError("The original public release no longer serves the verified OVA.")

    stem = f".vmware-{run_id}-{attempt}"
    receipt = BUILDER_ROOT / f"{stem}.cleanup.json"
    completion = BUILDER_ROOT / f"{stem}.released.json"
    evidence = {"run_id": run_id, "attempt": attempt, "identity": list(identity), "publication": publication}
    completed = os.path.lexists(completion)
    if completed:
        recorded = json.loads(_read_receipt(completion))
        if os.path.lexists(root) or any(recorded.get(key) != value for key, value in evidence.items()):
            raise WorkstationBuildError("A previous completion has different ownership or publication evidence.")
        return recorded
    if os.path.lexists(receipt):
        recorded = json.loads(_read_receipt(receipt))
        if any(recorded.get(key) != value for key, value in evidence.items()):
            raise WorkstationBuildError("An earlier cleanup recorded different ownership or publication evidence.")
        free_before = recorded["free_before_bytes"]
    else:
        _prove_first_cleanup(root, run_id, publication)
        free_before = shutil.disk_usage(BUILDER_ROOT).free

    if any(vm.resolve().is_relative_to(root) for vm in _running_vms()):
        raise WorkstationBuildError("A VM within the build directory is still running.")
    mount_points = [Path(line.split()[4]) for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    if any(path.is_relative_to(root) for path in mount_points) or not shutil.rmtree.avoids_symlink_attacks:
        raise WorkstationBuildError("The host cannot safely remove this owned directory.")
    if any(root.rglob("*.lck")):
        raise WorkstationBuildError("The build still holds VMware locks.")

    evidence["free_before_bytes"] = free_before
    if not os.path.lexists(receipt):
        _new_json(receipt, evidence)
    if os.path.lexists(root):
        fd = os.open(BUILDER_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.stat(root.name, dir_fd=fd, follow_symlinks=False)
            if (info.st_dev, info.st_ino) != identity:
                raise WorkstationBuildError("The original directory changed before cleanup.")
            shutil.rmtree(root.name, dir_fd=fd)
        finally:
            os.close(fd)
    result = {**evidence, "free_after_bytes": shutil.disk_usage(BUILDER_ROOT).free}
    _new_json(completion, result)
    return result


def main() -> None:
    """Release one receipted build on its original Workstation runner."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--attempt", type=int, required=True)
    parser.add_argument("--tools-commit", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = clean(args.run_id, args.attempt, args.tools_commit, json.loads(os.environ["OVA_PUBLICATION"]))
    except (WorkstationBuildError, OvaValidationError) as error:
        parser.exit(1, f"{error}\n")
    except (OSError, TypeError, ValueError, KeyError):
        parser.exit(1, "The owned worker directory could not be safely released. Review the cleanup receipt.\n")
    print(f"Released the published build on the worker. Free space is {result['free_after_bytes']} bytes.")


if __name__ == "__main__":
    main()
