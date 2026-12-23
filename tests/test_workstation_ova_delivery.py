"""Test publication and ownership gates for the VMware Workstation delivery."""

from __future__ import annotations

import hashlib
import json
import sys
from io import BytesIO
from pathlib import Path

import pytest
import yaml

from scripts.installation import combined_release
from scripts.virtualization import (
    validate_ova,
    workstation_cleanup,
    workstation_image,
    workstation_ova,
)
from scripts.virtualization import workstation_publish as publisher
from tests.test_virtualization_ova import _members

TAG = "v0.9.572"
COMMIT = "a" * 40
TOOLS = "b" * 40
OVA = f"atlaso-{TAG}.ova"


@pytest.mark.parametrize("size", [2_000_000_000, 2_000_000_001])
def test_release_ova_size_limit_reports_exact_bytes(size: int) -> None:
    """An OVA needs to be smaller than two decimal gigabytes.

    Args:
        size: Boundary or over-limit archive length in bytes.
    """
    validate_ova.require_ova_release_size(1_999_999_999)
    with pytest.raises(validate_ova.OvaSizeLimitError, match=rf"OVA_SIZE_LIMIT_EXCEEDED: archive is {size} bytes"):
        validate_ova.require_ova_release_size(size)


def test_archive_size_error_precedes_creation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Oversize prediction blocks creation of an OVA or extraction tree.

    Args:
        tmp_path: Temporary run-owned directory provided by pytest.
        monkeypatch: Fixture used to set a small OVA size limit.
    """
    state = tmp_path.resolve()
    package = state / "ovf"
    package.mkdir()
    for name, data in _members().items():
        (package / name).write_bytes(data)
    monkeypatch.setattr(validate_ova, "OVA_RELEASE_LIMIT_BYTES", 1)
    with pytest.raises(validate_ova.OvaSizeLimitError, match="OVA_SIZE_LIMIT_EXCEEDED"):
        workstation_ova.build_ova(state, package)
    assert not (state / "standalone-ova").exists()


def _asset(data: bytes) -> dict:
    """Make public metadata for the canonical GitHub release asset.

    Args:
        data: Expected OVA file bytes for the fixture.
    """
    return {
        "id": 41, "name": OVA, "size": len(data), "digest": f"sha256:{hashlib.sha256(data).hexdigest()}",
        "state": "uploaded", "browser_download_url": f"{publisher.REPOSITORY_URL}/releases/download/{TAG}/{OVA}",
    }


def test_release_upload_streams_the_ova_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The public Release attachment contains the raw OVA bytes.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Fixture that intercepts the GitHub upload transport.
    """
    archive = tmp_path / OVA
    data = b"exact OVA bytes"
    archive.write_bytes(data)
    calls = []

    class Connection:
        """Capture the request sent to the GitHub upload host."""

        def __init__(self, host: str, *, timeout: int) -> None:
            """Record the selected host and timeout.

            Args:
                host: Release asset upload host.
                timeout: Network operation timeout in seconds.
            """
            assert host == "uploads.github.com"
            assert timeout > 0

        def request(self, method: str, url: str, *, body: BytesIO, headers: dict) -> None:
            """Capture exactly the bytes that publication will upload.

            Args:
                method: Expected POST method.
                url: Exact release asset URL path.
                body: Readable archive stream.
                headers: HTTP headers sent for the stream.
            """
            calls.append((method, url, headers["Content-Type"], headers["Content-Length"], body.read()))

        def getresponse(self) -> BytesIO:
            """Report a successful asset creation."""
            response = BytesIO()
            response.status = 201
            return response

        def close(self) -> None:
            """Close the synthetic transport."""

    monkeypatch.setattr(publisher, "HTTPSConnection", Connection)
    monkeypatch.setenv("GH_TOKEN", "synthetic-test-value")
    publisher._upload(5, archive, len(data))
    assert calls == [(
        "POST", f"/repos/mdaneri/Atlaso/releases/5/assets?name={OVA}",
        "application/octet-stream", str(len(data)), data,
    )]


@pytest.mark.parametrize("already_published", [False, True])
def test_publisher_appends_once_and_verifies_readback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, already_published: bool,
) -> None:
    """Use the original release ID and recognize a byte-identical retry.

    Args:
        tmp_path: Temporary staging directory provided by pytest.
        monkeypatch: Fixture used to supply verified provenance and GitHub responses.
        already_published: Whether GitHub already exposes the expected asset.
    """
    archive = tmp_path / OVA
    archive.write_bytes(b"exact OVA")
    expected = _asset(archive.read_bytes())
    release = {"id": 5, "tag_name": TAG, "immutable": False, "assets": [expected] if already_published else []}
    uploads = []

    def upload(release_id: int, path: Path, size: int) -> None:
        """Capture the upload and expose the uploaded asset on subsequent reads.

        Args:
            release_id: Target GitHub release database ID.
            path: Source OVA to upload.
            size: Source OVA size in bytes.
        """
        uploads.append((release_id, path, size))
        release["assets"] = [expected]

    monkeypatch.setattr(publisher, "public_release", lambda _: release.copy())
    monkeypatch.setattr(publisher, "_require_tag", lambda *_: None)
    monkeypatch.setattr(
        publisher, "_verify_source", lambda *_: {"source_commit": COMMIT, "ova_sha256": expected["digest"][7:]},
    )
    monkeypatch.setattr(publisher, "_upload", upload)
    receipt = publisher.publish(TAG, archive, tmp_path, tmp_path)
    assert receipt["asset_id"] == expected["id"]
    assert receipt["release_id"] == release["id"]
    assert uploads == ([] if already_published else [(release["id"], archive, expected["size"])])


def test_conflicting_asset_cannot_authorize_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A mismatched public digest blocks cleanup before local files are inspected.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Fixture used to supply the owned state and conflicting release.
    """
    expected, conflicting = _asset(b"exact OVA"), _asset(b"other OVA")
    monkeypatch.setattr(workstation_cleanup, "owned_root", lambda *_: (tmp_path, (1, 2)))
    monkeypatch.setattr(workstation_cleanup, "_require_tag", lambda *_: None)
    monkeypatch.setattr(
        workstation_cleanup, "public_release", lambda _: {"id": 5, "tag_name": TAG, "assets": [conflicting]},
    )
    receipt = {
        "tag": TAG, "name": OVA, "size": expected["size"], "sha256": expected["digest"][7:], "commit": COMMIT,
        "release_id": 5, "asset_id": expected["id"],
    }
    with pytest.raises(validate_ova.OvaValidationError, match="conflicting OVA asset"):
        workstation_cleanup.clean(1, 1, TOOLS, receipt)
    assert tmp_path.is_dir()


@pytest.mark.skipif(sys.platform != "linux", reason="Worker cleanup requires Linux directory identities")
def test_cleanup_recovers_after_directory_removal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Use the original creation receipt and keep evidence outside the removed tree.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Fixture that substitutes public GitHub and VMware observations.
    """
    base = tmp_path.resolve() / "builder"
    root = base / "vmware-1-1.Aa123456"
    base.mkdir(mode=0o700)
    root.mkdir(mode=0o700)
    state = root / "state"
    for child in ("template", "smoke", "standalone-ova"):
        (state / child).mkdir(parents=True)
    (base / ".vmware-1-1.intent").write_text(f"mdaneri/atlaso-vmware-build 1 1 {TOOLS}\n")
    info = root.stat()
    (base / ".vmware-1-1.created").write_text(f"{info.st_dev} {info.st_ino} {root}\n")
    vmx = state / "template" / "template.vmx"
    smoke = state / "smoke" / "Atlaso-OVF-Smoke.vmx"
    vmx.touch()
    smoke.touch()
    (state / "build-intent.json").write_text(json.dumps({"run_id": 1, "vmx": str(vmx)}))
    (state / "smoke-intent.json").write_text(json.dumps({"vmx": str(smoke)}))
    (state / "admitted.json").write_text(json.dumps({"source_commit": COMMIT, "source_software_tag": TAG}))
    archive = b"exact OVA"
    (state / "standalone-ova" / OVA).write_bytes(archive)
    expected = _asset(archive)
    monkeypatch.setattr(workstation_cleanup, "BUILDER_ROOT", base)
    monkeypatch.setattr(workstation_image, "_running_vms", lambda: [])
    monkeypatch.setattr(workstation_cleanup, "_running_vms", lambda: [])
    monkeypatch.setattr(workstation_cleanup, "_require_tag", lambda *_: None)
    monkeypatch.setattr(
        workstation_cleanup, "public_release", lambda _: {"id": 5, "tag_name": TAG, "assets": [expected]},
    )
    receipt = {
        "tag": TAG, "name": OVA, "size": expected["size"], "sha256": expected["digest"][7:], "commit": COMMIT,
        "release_id": 5, "asset_id": expected["id"],
    }
    result = workstation_cleanup.clean(1, 1, TOOLS, receipt)
    assert not root.exists()
    assert (base / ".vmware-1-1.created").exists()
    assert workstation_cleanup.clean(1, 1, TOOLS, receipt) == result
    (base / ".vmware-1-1.released.json").unlink()
    assert workstation_cleanup.clean(1, 1, TOOLS, receipt)["publication"] == receipt


def test_software_inventory_excludes_the_canonical_published_ova() -> None:
    """Installer replay keeps its exact asset inventory after the public OVA upload."""
    manifest = {"id": 6, "name": "release-manifest.json", "size": 30, "digest": f"sha256:{'f' * 64}", "state": "uploaded"}
    ova = _asset(b"exact OVA")
    record = {"draft": False, "assets": [manifest, ova]}
    assert combined_release.asset_records(record, TAG) == {
        "release-manifest.json": (manifest["id"], manifest["size"], manifest["digest"]),
    }
    with pytest.raises(ValueError, match="unexpected or incomplete"):
        combined_release.asset_records({**record, "draft": True}, TAG)
    with pytest.raises(validate_ova.OvaSizeLimitError, match="OVA_SIZE_LIMIT_EXCEEDED"):
        combined_release.asset_records({"draft": False, "assets": [{**ova, "size": 2_000_000_000}]}, TAG)


def test_workstation_dispatch_artifacts() -> None:
    """Only diagnostics upload the OVF. Publication retries consume the original build."""
    path = Path(__file__).parents[1] / "scripts/virtualization/workstation-build.yml"
    workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    option = workflow["on"]["workflow_dispatch"]["inputs"]["upload_ovf"]
    assert (option["type"], option["required"], option["default"]) == ("boolean", "false", "false")
    jobs = workflow["jobs"]
    build = jobs["build"]
    archive = next(step for step in build["steps"] if step.get("id") == "archive")
    assert "if" not in archive and archive["env"]["PACKAGE"] == "${{ steps.ovf.outputs.package }}"
    wheel, raw, ova = [
        step
        for job in jobs.values()
        for step in job["steps"]
        if step.get("uses", "").startswith("actions/upload-artifact@")
    ]
    assert raw["if"] == "inputs.upload_ovf"
    assert raw["with"]["path"] == "${{ steps.ovf.outputs.package }}/*"
    assert raw["with"]["retention-days"] == "1"
    for step in (wheel, ova):
        assert "if" not in step and step["with"]["retention-days"] == "3"
    assert ova["with"]["path"] == "${{ steps.archive.outputs.archive }}"
    assert build["outputs"]["attempt"] == "${{ steps.state.outputs.attempt }}"
    assert ova["with"]["name"].endswith("-${{ steps.state.outputs.attempt }}")
    retry = ova["with"]["name"].replace("steps.state", "needs.build")
    assert jobs["publish"]["environment"] == "vmware-publish"
    assert {
        name: [step["with"]["name"] for step in job["steps"]
               if step.get("uses", "").startswith("actions/download-artifact@")]
        for name, job in jobs.items()
    } == {
        "wheelhouse": [],
        "build": [wheel["with"]["name"]],
        "publish": [wheel["with"]["name"], retry],
        "cleanup": [wheel["with"]["name"]],
    }
