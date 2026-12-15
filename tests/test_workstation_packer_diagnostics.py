"""Check that Workstation build diagnostics expose only fixed messages."""

import os
import subprocess
import sys
import time

import pytest

from scripts.virtualization.workstation_packer_diagnostics import (
    PackerDiagnostics,
    read_packer_progress,
)


def test_packer_diagnostics_only_print_fixed_messages(capsys):
    """Split Packer records across reads and discard raw arguments.

    Args:
        capsys: Pytest fixture for inspecting emitted diagnostic labels.
    """
    log = PackerDiagnostics()
    log.feed(b"1710000000,,ui,say,build-password-fixture awaiting output\n")
    log.feed(b"1710000001,,ui,say,Connected to ")
    log.feed(
        b"SSH: fixture-secret\n1710000002,,ui,say,Connected to SSH\n"
        b"1710000003,,ui,say,Uploading fixture-source => /tmp/atlaso-software\n"
        b"1710000003,,ui,message,Applying Photon OS updates\n"
        b"1710000004,,ui,error,Script exited with non-zero exit status: fixture-secret\n"
        b"1710000005,build,artifact,0,id,private-artifact-fixture\n"
        b"1710000006,,ui,error,Timeout waiting for virtual machine to shut down\n"
    )
    assert capsys.readouterr().out.splitlines() == [
        "Packer: Connected to guest SSH.",
        "Packer: Transferring provisioning files.",
        "Packer: Transferring the signed release bundle.",
        "Packer: Applying Photon OS updates.",
        "Packer: A guest provisioning script returned an error.",
        "Packer: Guest shutdown timed out.",
    ]


def test_packer_diagnostics_resynchronize_after_oversized_record(capsys):
    """Drop an oversized record even if its suffix resembles a UI event.

    Args:
        capsys: Pytest fixture for inspecting emitted diagnostic labels.
    """
    log = PackerDiagnostics()
    log.feed(b"x" * 8192)
    log.feed(b"1710000000,,ui,error,No space left on device\n")
    log.feed(b"1710000001,,ui,say,Compacting the disks\n")
    assert capsys.readouterr().out == "Packer: Compacting the VMware disks.\n"


@pytest.mark.skipif(os.name != "posix", reason="The Workstation monitor selects on a Linux pipe")
def test_packer_progress_reader_keeps_the_deadline(capsys):
    """Drain a stage from a live process and honor the monitor deadline.

    Args:
        capsys: Pytest fixture for inspecting emitted diagnostic labels.
    """
    command = [
        sys.executable,
        "-c",
        "import time; print('1710000000,,ui,say,Waiting for SSH to become available', flush=True); time.sleep(20)",
    ]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as child:
        try:
            assert child.stdout is not None
            with pytest.raises(subprocess.TimeoutExpired):
                read_packer_progress(child, child.stdout, time.monotonic() + 2)
            assert child.poll() is None
        finally:
            child.kill()
    assert capsys.readouterr().out == "Packer: Waiting for guest SSH.\n"
