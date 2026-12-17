"""Reduce Linux Workstation Packer output to fixed diagnostic messages."""

from __future__ import annotations

import os
import re
import selectors
import subprocess
import time
from typing import BinaryIO

_MAX_RECORD_BYTES = 8192
_MESSAGES = (
    (b"powering on virtual machine", "Starting the VMware guest."),
    (b"waiting for ssh to become available", "Waiting for guest SSH."),
    (b"connected to ssh", "Connected to guest SSH."),
    (b"uploading", "Transferring provisioning files."),
    (b" => /tmp/atlaso-software", "Transferring the signed release bundle."),
    (b"provisioning with shell script", "Running guest provisioning."),
    (b"establishing the trusted photon 5 updates repository", "Checking the Photon updates repository."),
    (b"refreshing photon package metadata", "Refreshing Photon package metadata."),
    (b"applying photon os updates", "Applying Photon OS updates."),
    (b"installing photon appliance packages", "Installing Photon appliance packages."),
    (b"installing vcf powercli", "Installing VCF PowerCLI."),
    (b"verifying photon os updates after package install", "PowerCLI completed. Verifying Photon OS updates."),
    (b"photon os update verification completed in", "Photon update verification completed."),
    (b"staging signed photon python runtime packages", "Staging signed Photon Python runtime packages."),
    (b"photon python runtime signed package closure completed in", "Signed Photon Python package download completed."),
    (b"leaving only photon ntpsec", "Configuring the Photon time service."),
    (b"installing stable virtual-disk identity policy", "Installing the virtual disk identity rules."),
    (b"syncing atlaso application files", "Staging Atlaso application files."),
    (b"staging bundled ipxe bootloaders", "Staging bundled iPXE bootloaders."),
    (b"installing atlaso python environment", "Installing the Atlaso Python environment."),
    (b"revalidating photon compatibility", "Validating the installed Photon runtime."),
    (b"scrubbing template credentials", "Scrubbing guest build credentials."),
    (b"gracefully halting virtual machine", "Shutting down the provisioned guest."),
    (b"compacting", "Compacting the VMware disks."),
)
_ERRORS = (
    (b"unable to authenticate", "Guest SSH authentication failed."),
    (b"timeout waiting for ssh", "Guest SSH did not become ready before the timeout."),
    (b"could not resolve", "A dependency hostname failed to resolve."),
    (b"failed to synchronize cache", "A package repository metadata refresh failed."),
    (b"disabling repo:", "TDNF disabled a package repository."),
    (b"photon python runtime package closure is empty", "The signed Photon Python package closure is empty."),
    (b"bundled ipxe bootloaders are missing", "The staged iPXE bootloaders are missing."),
    (b"could not resolve the photon default boot kernel", "The installed default Photon kernel could not be resolved."),
    (b"gpg check failed", "The Photon package signature check failed."),
    (b"no matching packages", "A required package was unavailable."),
    (b"no space left on device", "A build filesystem ran out of space."),
    (b"connection reset by peer", "An established connection was reset."),
    (b"broken pipe", "A build subprocess or transport closed its pipe."),
    (b"i/o timeout", "A build input or network operation timed out."),
    (b"error uploading", "Packer failed to transfer a provisioning file."),
    (b"script exited with non-zero exit status", "A guest provisioning script returned an error."),
    (b"timeout waiting for virtual machine to shut down", "Guest shutdown timed out."),
    (b"error compacting", "VMware disk compaction failed."),
)
_RULES = _MESSAGES + _ERRORS
_ANSI_SGR = re.compile(rb"\x1b\[[0-9;:]*m")
_TDNF_FAILURE = re.compile(
    rb"\b(Photon OS update verification|Photon Python runtime signed package closure) failed after "
    rb"[0-9hms ]{1,24}\((exit status [0-9]{1,3}|reported an error despite exit status 0)\); last TDNF output:"
)
_TDNF_ERROR_CODE = re.compile(rb"(?:^|: )Error\(([0-9]{1,5})\)\s*:")
_GUEST_FAILURE = re.compile(rb"(?:^|: )ATLASO_GUEST_FAILURE line=([1-9][0-9]{0,4}) exit=([1-9][0-9]{0,2})\s*$")
_POWERCLI_PACKAGE = re.compile(
    rb"(Saving locked PowerCLI module|Loaded locked PowerCLI module|PowerCLI failure inventory:) "
    rb"((?:VCF|VMware)\.[A-Za-z0-9.]+ \d+(?:\.\d+){2,3})\s*$"
)
_POWERCLI_COMMAND = re.compile(
    rb"(?:^|: )(Invoke-WebRequest|Import-Module|Get-FileHash|ExtractToDirectory|"
    rb"Test-ModuleManifest|Get-PowerCLIConfiguration|Set-PowerCLIConfiguration):"
)
_POWERCLI_HTTP_ERROR = re.compile(rb"response status code does not indicate success:\s*([45]\d\d)\b", re.I)
_POWERCLI_ERRORS = (
    (b"powercli archive hash mismatch", "PowerCLI archive hash mismatch."),
    (b"powercli content hash mismatch", "PowerCLI content hash mismatch."),
    (b"powercli manifest version mismatch", "PowerCLI manifest version mismatch."),
    (b"powercli lock omits dependency", "The PowerCLI lock is missing a required dependency."),
    (b"powercli dependency guid mismatch", "PowerCLI dependency GUID mismatch."),
    (b"powercli bundle top-level inventory", "PowerCLI bundle inventory does not match the lock."),
    (b"powercli install destination already exists", "PowerCLI install destination already exists."),
    (b"powercli requested version does not match", "PowerCLI requested version does not match the lock."),
    (b"powercli discovery is ambiguous", "PowerCLI module discovery is ambiguous or outside the locked tree."),
    (b"is not loaded", "A required PowerCLI module is not loaded."),
    (b"with the specified version", "PowerShell could not find the specified module version."),
    (b"fresh-process powercli ceip verification failed", "Fresh-process PowerCLI CEIP verification failed."),
    (b"powercli appliance-wide ceip default is not disabled", "The appliance-wide PowerCLI CEIP default is enabled."),
    (b"no space left on device", "No space left on device."),
    (b"end of central directory record could not be found", "The ZIP end-of-central-directory record is missing."),
    (b"certificate validation", "PowerCLI reported a certificate validation error."),
    (b"ssl connection could not be established", "The SSL connection could not be established."),
    (b"remote certificate is invalid", "The remote certificate is invalid."),
    (b"connection refused", "The PowerCLI connection was refused."),
    (b"temporary failure in name resolution", "Temporary failure in name resolution."),
    (b"request was canceled due to the configured", "The HTTP request exceeded its configured timeout."),
    (b"connection timed out", "The PowerCLI connection timed out."),
    (b"permission denied", "Permission denied during PowerCLI provisioning."),
)


class PackerDiagnostics:
    """Process bounded records and emit only predefined messages."""

    def __init__(self, powercli_modules: frozenset[bytes] = frozenset()) -> None:
        """Initialize bounded output handling for one Packer build.

        Args:
            powercli_modules: Allowed public package identities, or empty for ordinary logging.
        """
        self._record = b""
        self._discard = False
        self._reported: set[str] = set()
        self._powercli_modules = powercli_modules
        self._powercli_active = False
        self._powercli_error_seen = False
        self._tdnf_failed = False

    def _emit(self, label: str) -> None:
        """Publish each approved label once.

        Args:
            label: Approved diagnostic text to publish.
        """
        if label not in self._reported:
            print(f"Packer: {label}", flush=True)
            self._reported.add(label)

    def _powercli_record(self, record: bytes) -> None:
        """Extract only approved fields from the PowerCLI part of provisioning.

        Args:
            record: Packer UI message body to match against the diagnostic rules.
        """
        record = _ANSI_SGR.sub(b"", record)
        text = record.lower()
        if b"installing vcf powercli" in text:
            self._powercli_active = True
            self._emit("PowerCLI diagnostic mode is active.")
        if (b"verifying photon os updates after package install" in text
                or b"installing atlaso python environment" in text):
            self._powercli_active = False
        if not self._powercli_active:
            return

        package = _POWERCLI_PACKAGE.search(record)
        if package and package[2] in self._powercli_modules:
            self._emit(f"{package[1].decode('ascii')} {package[2].decode('ascii')}.")

        command = _POWERCLI_COMMAND.search(record)
        status = _POWERCLI_HTTP_ERROR.search(record)
        if command:
            self._emit(f"PowerCLI failing operation: {command[1].decode('ascii')}.")
            self._powercli_error_seen = True
        if status:
            self._emit(f"PowerCLI HTTP error: {status[1].decode('ascii')}.")
            self._powercli_error_seen = True
        for marker, message in _POWERCLI_ERRORS:
            if marker in text:
                self._emit(f"PowerCLI error: {message}")
                self._powercli_error_seen = True

        if b"script exited with non-zero exit status" in text:
            if not self._powercli_error_seen:
                self._emit("PowerCLI failed without a recognized exception detail.")
            self._powercli_active = False

    def feed(self, chunk: bytes) -> None:
        """Accept a pipe read without retaining oversized records.

        Args:
            chunk: Next block of stdout from Packer.
        """
        while chunk:
            segment, delimiter, chunk = chunk.partition(b"\n")
            if len(self._record) + len(segment) > _MAX_RECORD_BYTES:
                self._record = b""
                self._discard = True
            if not self._discard:
                self._record += segment
            if delimiter:
                self._publish_record()
                self._record = b""
                self._discard = False

    def _publish_record(self) -> None:
        """Recognize Packer UI records without forwarding their content."""
        fields = self._record.split(b",", 4)
        if len(fields) != 5 or not fields[0].isdigit() or fields[2] != b"ui":
            return
        kind, record = fields[3:]
        if kind not in (b"say", b"message", b"error"):
            return
        text = record.lower()
        for marker, label in _RULES:
            if marker in text:
                self._emit(label)
        if self._powercli_modules:
            self._powercli_record(record)
            self._tdnf_record(record)
            if failure := _GUEST_FAILURE.search(record):
                self._emit(f"Guest provisioner failed at source line {failure[1].decode('ascii')} "
                           f"(exit {failure[2].decode('ascii')}).")

    def _tdnf_record(self, record: bytes) -> None:
        """Report the signed provisioning script’s bounded package-manager diagnostics.

        Args:
            record: Packer UI message body from the provisioning stream.
        """
        record = _ANSI_SGR.sub(b"", record)
        failure = _TDNF_FAILURE.search(record)
        if failure:
            self._tdnf_failed = True
            self._emit(f"{failure[1].decode('ascii')} failed ({failure[2].decode('ascii')}).")
        if self._tdnf_failed and (code := _TDNF_ERROR_CODE.search(record)):
            self._emit(f"TDNF error code: {code[1].decode('ascii')}.")


def read_packer_progress(
    process: subprocess.Popen[bytes], output: BinaryIO, deadline: float, *,
    powercli_modules: frozenset[bytes] = frozenset(),
) -> None:
    """Drain Packer stdout under the same deadline as the native process.

    Args:
        process: Owned Packer process controlling the output stream.
        output: Packer stdout pipe, limited to the current build process group.
        deadline: Monotonic deadline shared with the process wait.
        powercli_modules: Public package identities from the signed release lock, or empty for ordinary logging.
    """
    diagnostics = PackerDiagnostics(powercli_modules)
    with selectors.DefaultSelector() as selector:
        selector.register(output, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired("Packer build", 0)
            if not selector.select(min(0.25, remaining)):
                if process.poll() is not None:
                    return
                continue
            chunk = os.read(output.fileno(), _MAX_RECORD_BYTES)
            if not chunk:
                return
            diagnostics.feed(chunk)
