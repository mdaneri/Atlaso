"""Publish one verified Workstation OVA to its existing Atlaso software release."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from urllib.request import Request, urlopen

from scripts.prepare_virtualization_source import prepare, verify_directory
from scripts.virtualization.validate_ova import (
    OvaValidationError,
    require_ova_release_size,
    validate_ova,
)
from scripts.virtualization.workstation_release import (
    COMMIT,
    RELEASE_TAG,
    SOURCE_URL,
    TRUST_KEY,
    _fetch_assets,
)

REPOSITORY = "mdaneri/Atlaso"
REPOSITORY_URL = f"https://github.com/{REPOSITORY}"


def public_release(tag: str) -> dict:
    """Read the published Atlaso release without sending a credential.

    Args:
        tag: Exact software release tag.
    """
    if not RELEASE_TAG.fullmatch(tag):
        raise OvaValidationError("Select a full Atlaso software release tag.")
    request = Request(
        f"https://api.github.com/repos/{REPOSITORY}/releases/tags/{tag}",
        headers={
            "Accept": "application/vnd.github+json", "User-Agent": "Atlaso-Workstation-release",
            "Cache-Control": "no-cache",
        },
    )
    with urlopen(request, timeout=30) as response:
        release = json.loads(response.read(1024 * 1024))
    if release.get("tag_name") != tag or release.get("draft") is not False or not release.get("published_at"):
        raise OvaValidationError("The matching published Atlaso software release is unavailable.")
    if type(release.get("id")) is not int or release["id"] <= 0:
        raise OvaValidationError("The Atlaso software release identity is invalid.")
    return release


def match_asset(release: dict, name: str, size: int, sha256: str) -> dict | None:
    """Return an identical uploaded asset or refuse a conflicting name.

    Args:
        release: Fresh metadata for the exact published software release.
        name: Canonical OVA filename.
        size: Verified OVA length in bytes.
        sha256: Verified OVA SHA-256 hex digest.
    """
    matches = [asset for asset in release["assets"] if asset["name"].casefold() == name.casefold()]
    if not matches:
        return None
    url = f"{REPOSITORY_URL}/releases/download/{release['tag_name']}/{name}"
    if len(matches) != 1 or any(
        matches[0].get(key) != value
        for key, value in {
            "name": name, "size": size, "digest": f"sha256:{sha256}",
            "state": "uploaded", "browser_download_url": url,
        }.items()
    ):
        raise OvaValidationError("The release already has a conflicting OVA asset. Existing assets were preserved.")
    if type(matches[0].get("id")) is not int or matches[0]["id"] <= 0:
        raise OvaValidationError("The uploaded OVA asset has an invalid identity.")
    return matches[0]


def _require_tag(tag: str, commit: str) -> None:
    """Verify the public tag points to the admitted release commit.

    Args:
        tag: Exact software release tag.
        commit: Commit declared in the validated OVA.
    """
    ref = f"refs/tags/{tag}"
    result = subprocess.run(
        ["git", "ls-remote", "--tags", SOURCE_URL, ref, f"{ref}^{{}}"],
        capture_output=True, text=True, check=True, timeout=30,
    )
    refs = dict(reversed(line.split()) for line in result.stdout.splitlines())
    if refs.get(ref + "^{}", refs.get(ref)) != commit:
        raise OvaValidationError("The software release tag differs from the OVA source commit.")


def _verify_source(tag: str, archive: Path, scratch: Path, trust_root: Path) -> dict:
    """Independently verify the complete OVA and its signed software identity.

    Args:
        tag: Requested software release tag.
        archive: OVA staged by the same workflow run after native boot verification.
        scratch: Private hosted job directory for validation.
        trust_root: Checked-out pinned Atlaso tools and public key.
    """
    if not RELEASE_TAG.fullmatch(tag) or archive.name != f"atlaso-{tag}.ova":
        raise OvaValidationError("OVA filename does not identify the selected Atlaso version.")
    if archive.resolve(strict=True) != archive or archive.stat().st_nlink != 1 or not archive.is_file():
        raise OvaValidationError("Publishing requires one ordinary OVA file.")
    require_ova_release_size(archive.stat().st_size)
    extraction = scratch / "extracted"
    contract = validate_ova(archive, extraction_directory=extraction)
    commit = contract["source_commit"]
    if not COMMIT.fullmatch(commit) or contract["product_version"] != tag[1:]:
        raise OvaValidationError("OVA provenance does not identify the requested Atlaso release.")
    _require_tag(tag, commit)
    downloads = scratch / "release"
    downloads.mkdir(mode=0o700)
    manifest, signature, bundle = _fetch_assets(tag, tag[1:], downloads)
    software, trust = scratch / "software", trust_root / TRUST_KEY
    prepare(
        manifest_path=manifest, signature_path=signature, bundle_path=bundle, trust_key_path=trust,
        output=software, expected_version=tag[1:], expected_commit=commit,
    )
    source = verify_directory(software, trust, tag[1:], commit)
    provenance = json.loads((extraction / contract["provenance"]).read_bytes())
    if (
        provenance.get("software_release_source") != {
            "tag": tag,
            **{key: source[key] for key in (
                "release_manifest_sha256", "release_bundle_sha256", "application_wheel_sha256", "python_abi",
            )},
        }
        or provenance.get("template_contract") != {
            "schema_version": 1, "state": "uninitialized", "software_source": source,
        }
    ):
        raise OvaValidationError("OVA provenance differs from the signed Atlaso software release.")
    return contract


def _upload(release_id: int, archive: Path, size: int) -> None:
    """Stream exactly one OVA to GitHub's release asset upload host.

    Args:
        release_id: Original public Atlaso release database ID.
        archive: Validated OVA file to upload.
        size: Verified archive size in bytes.
    """
    connection = HTTPSConnection("uploads.github.com", timeout=120)
    try:
        with archive.open("rb") as stream:
            connection.request(
                "POST", f"/repos/{REPOSITORY}/releases/{release_id}/assets?name={archive.name}",
                body=stream,
                headers={
                    "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(size),
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "Atlaso-Workstation-release",
                },
            )
            with connection.getresponse() as response:
                if response.status != 201:
                    raise OvaValidationError(
                        f"GitHub rejected the OVA upload (HTTP {response.status}). Existing assets were preserved."
                    )
    finally:
        connection.close()


def publish(tag: str, archive: Path, scratch: Path, trust_root: Path) -> dict:
    """Append the one verified OVA and confirm the public asset by digest and size.

    Args:
        tag: Exact pre-existing Atlaso software release tag.
        archive: Canonical OVA to attach.
        scratch: Private validation directory.
        trust_root: Admitted Atlaso tools and trust key checkout.
    """
    size = archive.stat().st_size
    contract = _verify_source(tag, archive, scratch, trust_root)
    checksum = contract["ova_sha256"]
    release = public_release(tag)
    asset = match_asset(release, archive.name, size, checksum)
    if asset is None:
        if release.get("immutable") is not False:
            raise OvaValidationError("The published release is immutable. GitHub cannot append the OVA.")
        _require_tag(tag, contract["source_commit"])
        # Address the existing Release ID and append only. GitHub rejects duplicate names.
        _upload(release["id"], archive, size)
    current = public_release(tag)
    _require_tag(tag, contract["source_commit"])
    asset = match_asset(current, archive.name, size, checksum)
    if asset is None or current["id"] != release["id"]:
        raise OvaValidationError("The OVA could not be verified on the original public release.")
    return {"tag": tag, "commit": contract["source_commit"], "name": archive.name, "size": size, "sha256": checksum,
            "release_id": current["id"], "asset_id": asset["id"], "url": asset["browser_download_url"]}


def main() -> None:
    """Publish the staged OVA from a protected hosted job and write its receipt."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    args = parser.parse_args()
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or not os.environ.get("GH_TOKEN"):
        parser.error("OVA publication requires the protected GitHub-hosted publisher credential.")
    os.umask(0o077)
    args.scratch.mkdir(mode=0o700)
    try:
        result = publish(args.tag, args.archive, args.scratch, Path(__file__).resolve().parents[2])
    except OvaValidationError as error:
        parser.exit(1, f"{error}\n")
    except (OSError, HTTPException, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        parser.exit(1, "The Atlaso release or OVA upload could not be verified. Builder state was retained.\n")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as sink:
        sink.write(f"publication={json.dumps(result, separators=(',', ':'))}\n")
    print(f"Verified {result['url']} ({result['size']} bytes, SHA-256 {result['sha256']}).")


if __name__ == "__main__":
    main()
