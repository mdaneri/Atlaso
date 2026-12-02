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
    tmp_path = tmp_path_factory.mktemp("iso")
    cache = tmp_path / "cache"
    cache.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    digest = hashlib.sha512(ISO_BYTES).hexdigest()
    monkeypatch.setattr(image, "PHOTON_ISO_HASH", digest)
    monkeypatch.setattr(image, "_photon_iso_cache", lambda: cache)
    return state, cache / f"photon-{digest}.iso"


def test_first_run_caches_a_verified_download_and_later_run_reuses_it(iso_paths, monkeypatch):
    state, cached = iso_paths
    calls = []
    if os.name != "posix":
        # NTFS read-only attributes block unlink, unlike the runner's POSIX permissions.
        monkeypatch.setattr(Path, "chmod", lambda path, mode: None)

    def download(command, stage, seconds, *, cwd):
        calls.append(stage)
        assert cwd == state
        assert not cached.exists()
        assert command[command.index("--max-time") + 1] == "1800"
        assert seconds > 1800
        Path(command[command.index("--output") + 1]).write_bytes(ISO_BYTES)

    monkeypatch.setattr(image, "_run", download)

    assert image._photon_iso(state) == cached
    assert cached.read_bytes() == ISO_BYTES
    if os.name == "posix":
        assert stat.S_IMODE(cached.stat().st_mode) == 0o400
    assert not (state / "photon.iso").exists()
    assert image._photon_iso(state) == cached
    assert calls == ["Fetch the pinned Photon ISO"]


@pytest.mark.parametrize("already_cached", [False, True])
def test_corrupt_iso_is_preserved_and_never_used(iso_paths, monkeypatch, already_cached):
    state, cached = iso_paths
    corrupt = b"unexpected input"
    if already_cached:
        cached.write_bytes(corrupt)

    def download(*args, **kwargs):
        assert not already_cached
        (state / "photon.iso").write_bytes(corrupt)

    monkeypatch.setattr(image, "_run", download)

    with pytest.raises(image.WorkstationBuildError, match="digest did not match"):
        image._photon_iso(state)

    suspect = cached if already_cached else state / "photon.iso"
    assert suspect.read_bytes() == corrupt
    assert cached.exists() == already_cached


@pytest.mark.skipif(os.name != "posix", reason="Runner directory admission uses POSIX ownership and modes")
def test_invalid_cache_directory_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(image, "BUILDER_ROOT", tmp_path)
    cache = tmp_path / ".photon-iso-cache"
    cache.mkdir(mode=0o700)
    assert image._photon_iso_cache() == cache

    cache.chmod(0o755)
    with pytest.raises(image.WorkstationBuildError, match="mode-0700 directory"):
        image._photon_iso_cache()
