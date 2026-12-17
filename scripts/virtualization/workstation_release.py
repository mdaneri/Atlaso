"""Select and authenticate one Atlaso software release for a Linux VMware build."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

from scripts.prepare_virtualization_source import prepare, verify_directory

SOURCE_URL = "https://github.com/mdaneri/Atlaso.git"
RELEASE_URL = "https://github.com/mdaneri/Atlaso/releases/download"
RELEASE_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
COMMIT = re.compile(r"[0-9a-f]{40}")
TRUST_KEY = "image/common/update-trust/atlaso-release-2026-01.pem"


def _git(repository: Path, *command: str) -> str:
    """Run Git against the exact release mirror.

    Args:
        repository: Path to the invocation-owned Git mirror.
        *command: Git arguments for the requested operation.
    """
    return subprocess.check_output(
        ["git", f"--git-dir={repository}", *command],
        text=True,
        timeout=300,
    ).strip()


def _fetch_assets(tag: str, version: str, destination: Path) -> tuple[Path, Path, Path]:
    """Fetch the three required artifacts before signature and digest validation.

    Args:
        tag: Exact published Atlaso tag.
        version: Selected software version without the tag prefix.
        destination: Invocation-owned asset download directory.
    """
    manifest = destination / "release-manifest.json"
    signature = destination / "release-manifest.json.sig"
    bundle = destination / f"atlaso-appliance-{version}.tar.gz"
    for path in (manifest, signature, bundle):
        subprocess.run(
            [
                "curl", "--silent", "--show-error", "--fail", "--location", "--proto", "=https",
                "--proto-redir", "=https", "--connect-timeout", "10", "--max-time", "300",
                "--output", str(path), f"{RELEASE_URL}/{tag}/{path.name}",
            ],
            check=True,
            timeout=310,
        )
    return manifest, signature, bundle


def _archive(repository: Path, commit: str, destination: Path) -> None:
    """Stage the exact committed source tree without enabling checkout hooks.

    Args:
        repository: Verified release Git mirror.
        commit: Exact source commit to export.
        destination: New source snapshot directory.
    """
    archive_path = destination.parent / "source.tar"
    try:
        _git(repository, "-c", "tar.umask=0022", "archive", "--format=tar", f"--output={archive_path}", commit)
        destination.mkdir(mode=0o700)
        # Packer transfers these modes to the guest, where the bootstrap administrator reads the PowerCLI files.
        subprocess.run(
            ["tar", "--same-permissions", "-xf", str(archive_path), "-C", str(destination)],
            timeout=120,
            check=True,
        )
    finally:
        archive_path.unlink(missing_ok=True)


def stage(tag: str, trust_root: Path, state: Path) -> dict:
    """Authenticate the release and prepare its exact provisioning source and software.

    Args:
        tag: Published release tag selected for the build.
        trust_root: Checked source root containing the release trust key.
        state: Empty invocation-owned state directory.
    """
    if RELEASE_TAG.fullmatch(tag) is None:
        raise ValueError("Select a full Atlaso release tag with the form vX.Y.Z.")
    if state.is_symlink() or not state.is_dir() or any(state.iterdir()):
        raise ValueError("The release requires an empty, invocation-owned build directory.")
    version = tag[1:]
    mirror = state / "git"
    _git(mirror, "init", "--bare")
    _git(mirror, "remote", "add", "origin", SOURCE_URL)
    _git(mirror, "config", "remote.origin.promisor", "true")
    _git(
        mirror, "fetch", "--filter=blob:none", "--no-tags", "origin",
        "+refs/heads/main:refs/heads/main", f"refs/tags/{tag}:refs/tags/{tag}",
    )
    commit = _git(mirror, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    if COMMIT.fullmatch(commit) is None:
        raise ValueError("The release tag did not resolve to one full commit.")
    _git(mirror, "merge-base", "--is-ancestor", commit, "refs/heads/main")

    downloads = state / "download"
    downloads.mkdir()
    manifest, signature, bundle = _fetch_assets(tag, version, downloads)
    software = state / "software"
    trust = trust_root / TRUST_KEY
    prepare(
        manifest_path=manifest,
        signature_path=signature,
        bundle_path=bundle,
        trust_key_path=trust,
        output=software,
        expected_version=version,
        expected_commit=commit,
    )
    verified = verify_directory(software, trust, version, commit)
    _archive(mirror, commit, state / "source")
    with (state / "admitted.json").open("x", encoding="utf-8") as sink:
        json.dump(verified, sink)
        sink.write("\n")
    return verified


def main() -> int:
    """Admit a source release for a later credential-bearing build step."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--state", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    tool_root = Path(__file__).resolve().parents[2]
    verified = stage(args.tag, tool_root, args.state)
    print(f"Verified software release {verified['source_software_tag']}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
