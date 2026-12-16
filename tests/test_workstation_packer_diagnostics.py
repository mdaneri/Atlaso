"""Check that Workstation build diagnostics expose only approved fields."""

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


def test_opt_in_powercli_reports_only_locked_packages_and_known_error_fields(capsys):
    """Keep the operation and HTTP status while dropping package names and text outside the allowlist.

    Args:
        capsys: Pytest fixture for inspecting emitted diagnostic labels.
    """
    log = PackerDiagnostics(frozenset({b"VCF.PowerCLI 9.1.2.25952617"}))
    log.feed(
        b"1710000000,,ui,message,==> photon: Invoke-WebRequest: unrelated-secret\n"
        b"1710000001,,ui,message,==> photon: installing VCF PowerCLI 9.1.2.25952617\n"
        b"1710000002,,ui,message,==> photon: Saving locked PowerCLI module VMware.Secret 1.2.3\n"
        b"1710000003,,ui,message,==> photon: Saving locked PowerCLI module VCF.PowerCLI 9.1.2.25952617\n"
        b"1710000004,,ui,message,==> photon: \x1b[31;1mInvoke-WebRequest: \x1b[0msecret-path\n"
        b"1710000005,,ui,message,==> photon: Response status code does not indicate success: 503 (secret-reason).\n"
        b"1710000006,,ui,error,Script exited with non-zero exit status: secret-exit-context\n"
    )
    assert capsys.readouterr().out.splitlines() == [
        "Packer: Installing VCF PowerCLI.",
        "Packer: PowerCLI diagnostic mode is active.",
        "Packer: Saving locked PowerCLI module VCF.PowerCLI 9.1.2.25952617.",
        "Packer: PowerCLI failing operation: Invoke-WebRequest.",
        "Packer: PowerCLI HTTP error: 503.",
        "Packer: A guest provisioning script returned an error.",
    ]


@pytest.mark.parametrize("enabled", [False, True])
def test_powercli_diagnostics_scope_and_unrecognized_failure(capsys, enabled):
    """Report unrecognized failures only in the opt-in PowerCLI section.

    Args:
        capsys: Pytest fixture for inspecting emitted diagnostic labels.
        enabled: Whether to enable PowerCLI diagnostics.
    """
    log = PackerDiagnostics(frozenset({b"VCF.PowerCLI 9.1.2.25952617"}) if enabled else frozenset())
    log.feed(
        b"1710000000,,ui,message,installing VCF PowerCLI\n"
        b"1710000001,,ui,message,arbitrary secret text\n"
        b"1710000002,,ui,error,Script exited with non-zero exit status\n"
        b"1710000003,,ui,message,Import-Module: unrelated late error\n"
        b"1710000004,,ui,message,installing VCF PowerCLI\n"
        b"1710000005,,ui,message,verifying Photon OS updates after package install\n"
        b"1710000006,,ui,message,Get-FileHash: unrelated late error\n"
    )
    output = capsys.readouterr().out
    assert ("PowerCLI failed without a recognized exception detail." in output) is enabled
    assert "secret" not in output
    assert "failing operation" not in output


def test_opt_in_reports_bounded_tdnf_failure_after_powercli(capsys):
    """Report the failed TDNF operation and code without forwarding its raw output.

    Args:
        capsys: Pytest fixture for inspecting emitted diagnostic labels.
    """
    log = PackerDiagnostics(frozenset({b"VCF.PowerCLI 9.1.2.25952617"}))
    log.feed(
        b"1710000000,,ui,message,==> photon: Error(12): before-package-failure\n"
        b"1710000001,,ui,message,==> photon: installing VCF PowerCLI\n"
        b"1710000002,,ui,message,==> photon: verifying Photon OS updates after package install\n"
        b"1710000003,,ui,message,==> photon: Photon OS update verification completed in 2m 15s\n"
        b"1710000004,,ui,message,==> photon: staging signed Photon Python runtime packages\n"
        b"1710000005,,ui,message,==> photon: Photon Python runtime signed package closure failed after 1m 11s "
        b"(reported an error despite exit status 0); last TDNF output:\n"
        b"1710000006,,ui,message,==> photon: Error(1200): fixture-secret-in-url\n"
        b"1710000007,,ui,error,Script exited with non-zero exit status: irrelevant-secret\n"
    )
    assert capsys.readouterr().out.splitlines() == [
        "Packer: Installing VCF PowerCLI.",
        "Packer: PowerCLI diagnostic mode is active.",
        "Packer: PowerCLI completed. Verifying Photon OS updates.",
        "Packer: Photon update verification completed.",
        "Packer: Staging signed Photon Python runtime packages.",
        "Packer: Photon Python runtime signed package closure failed (reported an error despite exit status 0).",
        "Packer: TDNF error code: 1200.",
        "Packer: A guest provisioning script returned an error.",
    ]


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
