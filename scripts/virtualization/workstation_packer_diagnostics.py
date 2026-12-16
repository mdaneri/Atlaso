"""Reduce Linux Workstation Packer output to fixed diagnostic messages."""

from __future__ import annotations

import os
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


class PackerDiagnostics:
    """Process bounded records and emit only predefined messages."""

    def __init__(self) -> None:
        self._record = b""
        self._discard = False
        self._reported: set[str] = set()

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
        kind, text = fields[3], fields[4].lower()
        if kind not in (b"say", b"message", b"error"):
            return
        for marker, label in _RULES:
            if marker in text and label not in self._reported:
                print(f"Packer: {label}", flush=True)
                self._reported.add(label)


def read_packer_progress(process: subprocess.Popen[bytes], output: BinaryIO, deadline: float) -> None:
    """Drain Packer stdout under the same deadline as the native process.

    Args:
        process: Owned Packer process controlling the output stream.
        output: Packer stdout pipe, limited to the current build process group.
        deadline: Monotonic deadline shared with the process wait.
    """
    diagnostics = PackerDiagnostics()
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
