"""Focused checks for the signed release source staged for VMware Workstation."""

from __future__ import annotations

import io
import os
import stat
import sys
import tarfile
from pathlib import Path

import pytest

from scripts.virtualization import workstation_release


@pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() == 0,
    reason="The VMware runner extracts with GNU tar as an unprivileged Linux user.",
)
def test_source_archive_preserves_guest_readable_modes_under_private_umask(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep the staged archive private while preserving its guest-facing permissions.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Fixture used to substitute a small Git archive.
    """
    powercli = Path("image/common/powershell")
    directories = (*reversed(powercli.parents[:-1]), powercli)
    files = {"provision-powercli.ps1": b"sample script\n", "powercli-lock.json": b"{}\n"}

    def archive(_repository: Path, *command: str) -> None:
        """Provide representative Git archive entries without making a repository.

        Args:
            _repository: Unused Git mirror path.
            *command: Git archive arguments from the staging function.
        """
        assert command[:4] == ("-c", "tar.umask=0022", "archive", "--format=tar")
        with tarfile.open(tmp_path / "source.tar", "w") as fixture:
            for directory in directories:
                entry = tarfile.TarInfo(directory.as_posix())
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                fixture.addfile(entry)
            for filename, content in files.items():
                entry = tarfile.TarInfo((powercli / filename).as_posix())
                entry.mode = 0o644
                entry.size = len(content)
                fixture.addfile(entry, io.BytesIO(content))

    monkeypatch.setattr(workstation_release, "_git", archive)
    source = tmp_path / "source"
    prior_umask = os.umask(0o077)
    try:
        workstation_release._archive(tmp_path / "git", "a" * 40, source)
    finally:
        os.umask(prior_umask)

    assert stat.S_IMODE(source.stat().st_mode) == 0o700
    for directory in directories:
        assert stat.S_IMODE((source / directory).stat().st_mode) == 0o755
    for filename, content in files.items():
        path = source / powercli / filename
        assert stat.S_IMODE(path.stat().st_mode) == 0o644
        assert path.read_bytes() == content
