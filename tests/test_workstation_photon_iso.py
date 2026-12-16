"""Regression coverage for the runner-local copy of Photon boot media."""

import hashlib
import os
import stat
from pathlib import Path

import pytest

from scripts.virtualization import workstation_image as image

ISO_BYTES = b"pinned Photon boot media"


@pytest.fixture
def iso_paths(tmp_path_factory, monkeypatch):
    """Create an isolated state directory and a cache for known fixture bytes.

    Args:
        tmp_path_factory: Pytest factory for short temporary directory names.
        monkeypatch: Pytest fixture for substituting the cache location and digest.
    """
    tmp_path = tmp_path_factory.mktemp("iso")
    if os.name == "nt":
        # The full SHA-512 cache filename may exceed MAX_PATH in a deep checkout.
        tmp_path = Path("\\\\?\\" + str(tmp_path))
    cache = tmp_path / "cache"
    cache.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    digest = hashlib.sha512(ISO_BYTES).hexdigest()
    monkeypatch.setattr(image, "PHOTON_ISO_HASH", digest)
    monkeypatch.setattr(image, "_photon_iso_cache", lambda: cache)
    return state, cache / f"photon-{digest}.iso"


def test_first_run_caches_a_verified_download_and_later_run_reuses_it(iso_paths, monkeypatch):
    """Seed the cache once and reuse its verified contents.

    Args:
        iso_paths: Test state directory and expected cache file.
        monkeypatch: Pytest fixture for replacing the downloader.
    """
    state, cached = iso_paths
    calls = []
    if os.name != "posix":
        # Keep the test output removable under Windows' read-only attribute rules.
        monkeypatch.setattr(Path, "chmod", lambda path, mode: None)

    def download(command, stage, seconds, *, cwd):
        """Record the cold download and supply exact fixture bytes.

        Args:
            command: Native command and arguments.
            stage: Progress label for the download.
            seconds: Native process deadline.
            cwd: Invocation-owned working directory.
        """
        calls.append(stage)
        assert cwd == state
        assert not cached.exists()
        assert command[1] == "--disable"
        assert command[command.index("--max-time") + 1] == "1800"
        assert seconds > 1800
        partial = Path(command[command.index("--output") + 1])
        assert partial.parent == cached.parent
        assert partial.suffix == ".part"
        partial.write_bytes(ISO_BYTES)

    monkeypatch.setattr(image, "_run", download)

    assert image._photon_iso(state) == cached
    assert cached.read_bytes() == ISO_BYTES
    if os.name == "posix":
        assert stat.S_IMODE(cached.stat().st_mode) == 0o400
    assert not (state / "photon.iso").exists()
    assert list(cached.parent.iterdir()) == [cached]
    assert image._photon_iso(state) == cached
    assert calls == ["Fetch the pinned Photon ISO"]


def test_corrupt_download_is_preserved_and_never_cached(iso_paths, monkeypatch):
    """Fail verification and retain a rejected download in run state.

    Args:
        iso_paths: Test state directory and expected cache file.
        monkeypatch: Pytest fixture for replacing the downloader.
    """
    state, cached = iso_paths
    corrupt = b"unexpected input"

    def download(command, stage, seconds, *, cwd):
        """Supply incorrect download bytes on a cache miss.

        Args:
            command: Native command and arguments.
            stage: Progress label for the download.
            seconds: Native process deadline.
            cwd: Invocation-owned working directory.
        """
        Path(command[command.index("--output") + 1]).write_bytes(corrupt)

    monkeypatch.setattr(image, "_run", download)

    with pytest.raises(image.WorkstationBuildError, match="digest did not match"):
        image._photon_iso(state)

    assert (state / "photon.iso").read_bytes() == corrupt
    assert not list(cached.parent.iterdir())


def test_corrupt_cache_entry_is_replaced_and_retained_for_diagnosis(iso_paths, monkeypatch):
    """Recover a corrupt cache entry without requiring manual intervention.

    Args:
        iso_paths: Test state directory and expected cache file.
        monkeypatch: Pytest fixture for replacing the downloader.
    """
    state, cached = iso_paths
    corrupt = b"unexpected cached bytes"
    cached.write_bytes(corrupt)

    def download(command, stage, seconds, *, cwd):
        """Supply valid replacement bytes while the cache still holds the rejected input.

        Args:
            command: Native command and arguments.
            stage: Progress label for the download.
            seconds: Native process deadline.
            cwd: Invocation-owned working directory.
        """
        assert cached.read_bytes() == corrupt
        Path(command[command.index("--output") + 1]).write_bytes(ISO_BYTES)

    monkeypatch.setattr(image, "_run", download)

    assert image._photon_iso(state) == cached
    assert cached.read_bytes() == ISO_BYTES
    assert (state / "rejected-cached-photon.iso").read_bytes() == corrupt


def test_interrupted_download_with_unproven_exit_stays_unpublished(iso_paths, monkeypatch):
    """Keep a possibly active download away from the published cache entry.

    Args:
        iso_paths: Test state directory and expected cache file.
        monkeypatch: Pytest fixture for replacing the downloader.
    """
    state, cached = iso_paths

    def download(command, stage, seconds, *, cwd):
        """Leave a partial file and fail to prove its writer stopped.

        Args:
            command: Native command and arguments.
            stage: Progress label for the download.
            seconds: Native process deadline.
            cwd: Invocation-owned working directory.
        """
        Path(command[command.index("--output") + 1]).write_bytes(b"partial")
        raise image.WorkstationProcessError("Transfer still active")

    monkeypatch.setattr(image, "_run", download)

    with pytest.raises(image.WorkstationProcessError, match="Transfer still active"):
        image._photon_iso(state)
    assert not cached.exists()
    partial, = cached.parent.glob("*.part")
    assert partial.read_bytes() == b"partial"


@pytest.mark.skipif(os.name != "posix", reason="Runner directory admission uses POSIX ownership and modes")
def test_invalid_cache_directory_is_rejected(tmp_path, monkeypatch):
    """Reject a cache directory with group or public access.

    Args:
        tmp_path: Pytest directory to use as the builder root.
        monkeypatch: Pytest fixture for selecting the builder root.
    """
    monkeypatch.setattr(image, "BUILDER_ROOT", tmp_path)
    cache = tmp_path / ".photon-iso-cache"
    cache.mkdir(mode=0o700)
    assert image._photon_iso_cache() == cache

    cache.chmod(0o755)
    with pytest.raises(image.WorkstationBuildError, match="mode-0700 directory"):
        image._photon_iso_cache()
