"""Check that Workstation build diagnostics expose only approved fields."""

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scripts.virtualization.workstation_image import (
    _GUEST_FAILURE_PROBE,
    _provisioner_diagnostic_template,
)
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


@pytest.mark.parametrize("legacy", [False, True])
def test_diagnostic_template_only_changes_main_guest_provisioner(legacy):
    """Use the original signed guest script with the diagnostic launcher.

    Args:
        legacy: Whether the fixture uses the older nested shell launcher.
    """
    template = Path("image/vmware-workstation/atlaso-photon.pkr.hcl").read_text(encoding="utf-8")
    if legacy:
        template = template.replace("env {{ .Vars }} {{ .Path }}", "sh -c '{{ .Vars }} {{ .Path }}'")
    modified = _provisioner_diagnostic_template(template)
    assert modified is not None
    differences = [
        (old, new)
        for old, new in zip(template.splitlines(), modified.splitlines(), strict=True)
        if old != new
    ]
    assert len(differences) == 1
    old, new = differences[0]
    assert old.lstrip().startswith("execute_command = ")
    command = json.loads(new.split(" = ", 1)[1])
    launcher = shlex.split(command[command.index("/bin/bash"):])
    assert launcher[:4] == ["/bin/bash", "--posix", "-E", "-c"]
    assert "$${BASH_SOURCE" in launcher[4]
    assert launcher[4].replace("$${", "${") == _GUEST_FAILURE_PROBE
    assert command.endswith(" {{ .Path }}")


def test_guest_failure_probe_reports_only_source_line_and_status(tmp_path):
    """Report the actual failing line of the original sourced script.

    Args:
        tmp_path: Temporary directory containing the original guest script fixture.
    """
    bash = shutil.which("bash")
    if os.name == "nt":
        bash = str(Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe")
    if not bash or not Path(bash).is_file():
        pytest.skip("A local Bash is required to run the diagnostic fixture")

    guest = tmp_path / "provision-atlaso.sh"
    guest.write_text("set -eu\ninner() {\n  return 23\n}\nfixture_secret='not-logged'\ninner\n",
                     encoding="utf-8", newline="\n")
    result = subprocess.run(
        [bash, "--posix", "-E", "-c", _GUEST_FAILURE_PROBE, guest.as_posix()],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )
    assert result.returncode == 23
    assert result.stderr == "ATLASO_GUEST_FAILURE line=6 exit=23\n"
    assert not result.stdout


def test_guest_failure_line_requires_numeric_fields(capsys):
    """Discard any additional fields from a guest failure record.

    Args:
        capsys: Pytest fixture for inspecting emitted diagnostic labels.
    """
    log = PackerDiagnostics(frozenset({b"VCF.PowerCLI 9.1.2.25952617"}))
    log.feed(
        b"1710000001,,ui,message,==> photon: ATLASO_GUEST_FAILURE line=918 exit=1 fixture-secret\n"
        b"1710000002,,ui,message,==> photon: ATLASO_GUEST_FAILURE line=918 exit=1\n"
    )
    assert capsys.readouterr().out == "Packer: Guest provisioner failed at source line 918 (exit 1).\n"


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
