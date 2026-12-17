"""Run the canonical Photon Packer template on an owned Linux Workstation runner."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from scripts.prepare_virtualization_source import verify_directory
from scripts.virtualization.workstation_credentials import (
    BuildPasswords,
    CredentialError,
    load_build_passwords,
)
from scripts.virtualization.workstation_packer_diagnostics import read_packer_progress
from scripts.virtualization.workstation_release import COMMIT, RELEASE_TAG, TRUST_KEY

PHOTON_ISO_URL = "https://packages.broadcom.com/photon/5.0/GA/iso/photon-5.0-dde71ec57.x86_64.iso"
PHOTON_ISO_HASH = (
    "6a7a258399a258da742032987c043ab25503698d35edafaf1ae000f12127da1a161d"
    "8b84caa17fd8f23d129e81e1faa7ab087c20ab9229772a643f8f9475305f"
)
BUILDER_ROOT = Path("/srv/atlaso-build")
GIB = 1024**3
TOOL_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_PATH = "image/vmware-workstation/atlaso-photon.pkr.hcl"
_PROVISIONER_COMMAND_PREFIX = "printf '%s' '${local.ssh_password_stdin_base64}' | base64 -d | sudo -S -E "
_PROVISIONER_SCRIPT = '    script          = "${var.source_root}/image/common/scripts/provision-atlaso.sh"'
# Bash errtrace inherits the trap into functions. Report only numbers and only
# while the original, admitted guest script is on the call stack.
# Keep the trap action on one line so its own line breaks cannot offset LINENO.
_GUEST_FAILURE_PROBE = (
    r"""trap '_atlaso_probe_status=$?; if [ "${BASH_SOURCE[0]:-}" = "$0" ]; then """
    r"""printf "ATLASO_GUEST_FAILURE line=%d exit=%d\n" "$LINENO" "$_atlaso_probe_status" >&2; fi' ERR"""
    '\n. "$0"\n'
)


class WorkstationBuildError(RuntimeError):
    """A sanitized build error safe to display to a workflow operator."""


class WorkstationProcessError(WorkstationBuildError):
    """An owned process could not be proven stopped."""


def _private_directory(path: Path) -> Path:
    """Require a real, runner-owned directory under the configured build root.

    Args:
        path: Candidate builder-owned state directory.
    """
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise WorkstationBuildError("The Workstation build directory must be an absolute ordinary path.")
    meta = path.stat()
    if BUILDER_ROOT not in path.parents or meta.st_uid != os.getuid() or stat.S_IMODE(meta.st_mode) != 0o700:
        raise WorkstationBuildError("Use the runner's private directory beneath /srv/atlaso-build.")
    return path


def _hash(path: Path, algorithm: str) -> str:
    """Hash an ordinary build input.

    Args:
        path: Ordinary input file.
        algorithm: Hash algorithm used by the input contract.
    """
    if path.is_symlink() or not path.is_file():
        raise WorkstationBuildError("One required Workstation build input is unavailable.")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def _new_json(path: Path, payload: dict[str, Any]) -> None:
    """Write one invocation-owned file without following or overwriting an existing path.

    Args:
        path: New file in the invocation-owned directory.
        payload: JSON data to serialize.
    """
    with path.open("x", encoding="utf-8") as stream:
        json.dump(payload, stream)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def _group_alive(pid: int) -> bool:
    """Check whether the exact process group still exists.

    Args:
        pid: Leader ID for the owned native process group.
    """
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _terminate_group(process: subprocess.Popen[bytes]) -> None:
    """Terminate the exact process session and verify that it released its children.

    Args:
        process: Native process that owns the group to terminate.
    """
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if not _group_alive(process.pid):
            return
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            process.poll()
            if not _group_alive(process.pid):
                return
            time.sleep(0.1)
    raise WorkstationProcessError("An owned native process is still present. Preserve the owned build directory.")


def _run(
    command: list[str], stage: str, seconds: int, *, cwd: Path, env: dict[str, str] | None = None,
    monitor_packer: bool = False, powercli_modules: frozenset[bytes] = frozenset(),
) -> None:
    """Bound a native command without copying its potentially sensitive output to Actions.

    Args:
        command: Executable and arguments to run.
        stage: Fixed stage label used for progress and errors.
        seconds: Timeout for the native command.
        cwd: Invocation-owned working directory.
        env: Optional explicit child environment.
        monitor_packer: Read machine-readable Packer events to publish fixed diagnostics.
        powercli_modules: Public package identities permitted in opt-in PowerCLI diagnostics.
    """
    print(stage, flush=True)
    with subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if monitor_packer else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            deadline = time.monotonic() + seconds
            if process.stdout is not None:
                read_packer_progress(process, process.stdout, deadline, powercli_modules=powercli_modules)
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
        except (subprocess.TimeoutExpired, KeyboardInterrupt, OSError):
            _terminate_group(process)
            raise WorkstationBuildError(f"{stage} stopped before completion.") from None
        if _group_alive(process.pid):
            _terminate_group(process)
            raise WorkstationBuildError(f"{stage} left unexpected child processes.")
        if code:
            raise WorkstationBuildError(f"{stage} failed (exit {code}).")


def _kickstart(passwords: BuildPasswords) -> dict[str, Any]:
    """Render the Photon installer contract for the two canonical SCSI payload disks.

    Args:
        passwords: Disposable credentials for the template build.
    """
    login = base64.b64encode(f"atlaso-build:{passwords.root}\n".encode("ascii")).decode("ascii")
    return {
        "hostname": "atlaso",
        "password": {"crypted": False, "text": passwords.root},
        "disk": "$ATLASO_PHOTON_INSTALL_DISK",
        "partitions": [
            {"mountpoint": "/", "size": 0, "filesystem": "ext4"},
            {"mountpoint": "/boot", "size": 256, "filesystem": "ext4"},
            {"size": 1024, "filesystem": "swap"},
        ],
        "bootmode": "efi",
        "packagelist_file": "packages_minimal.json",
        "additional_packages": [
            "openssh-server", "sudo", "curl", "rsync", "tar", "gzip", "shadow",
            "python3", "python3-pip", "python3-devel", "python3-virtualenv", "systemd",
        ],
        "linux_flavor": "linux",
        "network": {"type": "dhcp"},
        "preinstall": [
            "#!/bin/sh",
            "set -eu",
            'matches="$(find /dev/disk/by-path -maxdepth 1 -type l -name \'*-scsi-0:0:0:0\' -print)"',
            'test "$(printf \'%s\\n\' "$matches" | awk \'NF { n++ } END { print n + 0 }\')" -eq 1',
            'export ATLASO_PHOTON_INSTALL_DISK="$matches"',
        ],
        "postinstall": [
            "#!/bin/sh",
            "useradd -m -G sudo -s /bin/bash atlaso-build",
            f"printf '%s' '{login}' | base64 -d | chpasswd",
            "systemctl disable sshd.socket",
            "systemctl enable sshd.service",
            "echo 'atlaso-build ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/90-atlaso-build",
            "chmod 0440 /etc/sudoers.d/90-atlaso-build",
        ],
    }


def _photon_iso_cache() -> Path:
    """Require a runner-owned directory for the shared public boot media."""
    cache = BUILDER_ROOT / ".photon-iso-cache"
    cache.mkdir(mode=0o700, exist_ok=True)
    info = cache.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise WorkstationBuildError("The Photon ISO cache must be an ordinary, runner-owned mode-0700 directory.")
    return cache


def _photon_iso(state: Path) -> Path:
    """Read the verified runner cache or atomically publish a verified download.

    Args:
        state: Invocation-owned directory on the builder filesystem for retained diagnostics.
    """
    cache = _photon_iso_cache()
    cached = cache / f"photon-{PHOTON_ISO_HASH}.iso"
    if cached.exists() or cached.is_symlink():
        print("Verify the cached Photon ISO", flush=True)
        if _hash(cached, "sha512") == PHOTON_ISO_HASH:
            return cached
        os.link(cached, state / "rejected-cached-photon.iso")
        print("The cached Photon ISO failed verification; fetch a replacement", flush=True)

    descriptor, name = tempfile.mkstemp(prefix=f".{cached.name}.", suffix=".part", dir=cache)
    os.close(descriptor)
    partial = Path(name)
    try:
        _run(
            [
                "curl", "--disable", "--silent", "--show-error", "--fail", "--location", "--proto", "=https",
                "--proto-redir", "=https", "--connect-timeout", "10", "--max-time", "1800",
                "--output", str(partial), PHOTON_ISO_URL,
            ],
            "Fetch the pinned Photon ISO", 1810, cwd=state,
        )
        if _hash(partial, "sha512") != PHOTON_ISO_HASH:
            raise WorkstationBuildError("Photon ISO digest did not match the approved boot media.")
        partial.chmod(0o400)
        # Concurrent publishers can only replace the entry with the same verified bytes.
        partial.replace(cached)
    except WorkstationProcessError:
        # A download process whose termination is uncertain still owns its partial file.
        raise
    except (OSError, WorkstationBuildError):
        os.link(partial, state / "photon.iso")
        partial.unlink()
        raise
    return cached


def _prepare_iso(state: Path, private: Path, passwords: BuildPasswords) -> Path:
    """Use the verified Photon boot ISO to build run-private kickstart media.

    Args:
        state: Invocation-owned state directory.
        private: Directory for disposable installer media.
        passwords: Disposable credentials to embed in the installer.
    """
    original = _photon_iso(state)
    kickstart = private / "photon-ks.json"
    _new_json(kickstart, _kickstart(passwords))
    prepared = private / "unattended.iso"
    with prepared.open("xb"):
        pass
    _run(
        [
            sys.executable, "-B", str(TOOL_ROOT / "scripts/interop/create_photon_kickstart_iso.py"),
            "--source-iso", str(original), "--kickstart", str(kickstart), "--output", str(prepared),
        ],
        "Prepare the unattended VMware boot media", 240, cwd=private,
    )
    kickstart.unlink()
    return prepared


def _running_vms() -> list[Path]:
    """Read the native Workstation inventory without displaying unrelated VM names."""
    result = subprocess.check_output(["vmrun", "-T", "ws", "list"], stderr=subprocess.DEVNULL, text=True, timeout=30)
    header, *entries = result.splitlines()
    if header != f"Total running VMs: {len(entries)}" or not all(Path(item).is_absolute() for item in entries):
        raise WorkstationBuildError("The VMware inventory response was incomplete.")
    return [Path(entry) for entry in entries]


def _prove_stopped(vmx: Path) -> None:
    """Prove that the exact source VM is off and has no retained VMware locks.

    Args:
        vmx: Exact source VM configuration path.
    """
    if any(path.resolve() == vmx for path in _running_vms()):
        raise WorkstationBuildError("The owned Workstation template is still running.")
    if vmx.is_symlink() or not vmx.is_file() or any(vmx.parent.glob("*.lck")):
        raise WorkstationBuildError("The Workstation template or its completion locks failed verification.")



def _inventory(root: Path) -> dict[str, str | int]:
    """Compute the canonical path, length, and hash inventory of the release snapshot.

    Args:
        root: Verified source snapshot root.
    """
    records = []
    for path in root.rglob("*"):
        if path.is_symlink():
            raise WorkstationBuildError("The selected source contains an unexpected symbolic link.")
        if not path.is_dir():
            records.append(f"{path.relative_to(root).as_posix()}\t{path.stat().st_size}\t{_hash(path, 'sha256')}\n")
    if not records:
        raise WorkstationBuildError("The release snapshot did not contain provisioning files.")
    digest = hashlib.sha256("".join(sorted(records)).encode()).hexdigest()
    return {"schema_version": 1, "file_count": len(records), "sha256": digest}


def _write_provenance(vmx: Path, software: dict, snapshot: dict, run_id: int) -> None:
    """Record the checked source and template bytes in the canonical schema.

    Args:
        vmx: Exact completed template configuration.
        software: Verified software release record.
        snapshot: Verified source snapshot inventory.
        run_id: Originating GitHub run ID.
    """
    layout = subprocess.check_output(
        [
            "pwsh", "-NoProfile", "-File", str(TOOL_ROOT / "scripts/windows/vmware/read-linux-template-payload.ps1"),
            "-VmxPath", str(vmx),
        ],
        stderr=subprocess.DEVNULL,
        text=True,
        timeout=300,
    )
    _prove_stopped(vmx)
    _new_json(vmx.with_suffix(".provenance.json"), {
        "schema_version": 3,
        "source_commit": software["source_commit"],
        "tracked_source_dirty": False,
        "source_snapshot": snapshot,
        "template_contract": {"schema_version": 1, "state": "uninitialized", "software_source": software},
        "builder_identity": {
            "schema_version": 1,
            "kind": "release",
            "name": vmx.stem,
            "repository": "",
            "pull_request_number": 0,
            "source_branch": "",
            "source_commit": software["source_commit"],
            "collision_suffix": "",
            "release_version": software["version"],
            "workflow_run_id": run_id,
        },
        "vmx": {"name": vmx.name, "bytes": vmx.stat().st_size, "sha256": _hash(vmx, "sha256")},
        "payload_disks": json.loads(layout),
    })
def _provisioner_diagnostic_template(template: str) -> str | None:
    """Add a line-only probe to the known shell provisioner invocation in a temporary template.

    Args:
        template: Source text of the verified release Packer template.

    Returns:
        A build-local template with the original guest script and a failing-line probe,
        or None when the guest provisioner invocation is unrecognized.
    """
    if template.count(_PROVISIONER_SCRIPT) != 1:
        return None
    for invocation in ("env {{ .Vars }} {{ .Path }}", "sh -c '{{ .Vars }} {{ .Path }}'"):
        old_command = json.dumps(_PROVISIONER_COMMAND_PREFIX + invocation)
        original = f"    execute_command = {old_command}\n{_PROVISIONER_SCRIPT}"
        if template.count(original) == 1:
            probe = shlex.quote(_GUEST_FAILURE_PROBE).replace("${", "$${")
            command = f"env {{{{ .Vars }}}} /bin/bash --posix -E -c {probe} {{{{ .Path }}}}"
            new_command = json.dumps(_PROVISIONER_COMMAND_PREFIX + command)
            return template.replace(original, f"    execute_command = {new_command}\n{_PROVISIONER_SCRIPT}", 1)
    return None


def build(state: Path, run_id: int, *, powercli_diagnostics: bool = False) -> Path:
    """Build a fresh, powered-off Workstation template from an admitted signed release.

    Args:
        state: Invocation-owned build state with the admitted release.
        run_id: Originating GitHub run ID.
        powercli_diagnostics: Report approved PowerCLI and guest provisioning failure fields.
    """
    state = _private_directory(state)
    if run_id <= 0 or shutil.disk_usage(state).free < 140 * GIB:
        raise WorkstationBuildError("An Actions run identity and at least 140 GiB of free build space are required.")
    admitted = json.loads((state / "admitted.json").read_text(encoding="utf-8"))
    version = admitted["version"]
    commit = admitted["source_commit"]
    if RELEASE_TAG.fullmatch(f"v{version}") is None or COMMIT.fullmatch(commit) is None:
        raise WorkstationBuildError("The staged release identity is invalid.")
    software = verify_directory(state / "software", TOOL_ROOT / TRUST_KEY, version, commit)
    if software != admitted:
        raise WorkstationBuildError("The staged software differs from the admitted signed release.")
    source = state / "source"
    snapshot = _inventory(source)
    powercli_modules: frozenset[bytes] = frozenset()
    if powercli_diagnostics:
        try:
            lock = json.loads((source / "image/common/powershell/powercli-lock.json").read_text(encoding="utf-8"))
            powercli_modules = frozenset(
                f"{name} {version}".encode("ascii") for name, version in lock["modules"].items()
            )
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            raise WorkstationBuildError("PowerCLI diagnostics require the signed release module lock.") from None
        if not powercli_modules:
            raise WorkstationBuildError("The signed release PowerCLI module lock is empty.")
    passwords = load_build_passwords()
    name = f"Atlaso-Release-v{version.replace('.', '-')}-{commit[:12]}-Photon-Builder-VMware-run-{run_id}"
    target = state / name
    if target.exists() or target.is_symlink():
        raise WorkstationBuildError("The Workstation builder target already exists.")
    vmx = target / f"{name}.vmx"
    _new_json(state / "build-intent.json", {"run_id": run_id, "vmx": str(vmx), "commit": commit})
    private = state / "private"
    private.mkdir(mode=0o700)
    private_identity = private.stat()
    termination_unproven = False
    try:
        prepared = _prepare_iso(state, private, passwords)
        variables = private / "build.pkrvars.json"
        _new_json(variables, {
            "vm_name": name,
            "output_directory": str(target),
            "virtualization_source_directory": str(state / "software"),
            "software_manifest_sha256": software["release_manifest_sha256"],
            "software_source_commit": commit,
            "source_root": str(state / "source"),
            "vmnet_name": "nat",
            "service_vmnet_name": "VMnet1",
            "headless": True,
            "iso_url": str(prepared),
            "iso_checksum": f"sha512:{_hash(prepared, 'sha512')}",
            "iso_contains_kickstart": True,
            "ssh_password": passwords.root,
            "bootstrap_admin_password": passwords.admin,
            "builder_static_ip": "",
            "builder_static_netmask": "",
            "builder_static_gateway": "",
            # DHCP supplies DNS. Older signed templates also split space-separated DNS in sh -c.
            "builder_static_dns": [],
            "dry_run_system_adapters": False,
        })
        del passwords
        for directory in ("plugins", "cache", "tmp"):
            (private / directory).mkdir(mode=0o700)
        settings = {name: value for name, value in os.environ.items() if not name.startswith(("PACKER_", "PKR_VAR_"))}
        settings.update({
            "PACKER_PLUGIN_PATH": str(private / "plugins"),
            "PACKER_CACHE_DIR": str(private / "cache"),
            "TMPDIR": str(private / "tmp"),
            "CHECKPOINT_DISABLE": "1",
        })
        release_template = source / TEMPLATE_PATH
        template = str(release_template)
        if powercli_diagnostics:
            probe_template = _provisioner_diagnostic_template(release_template.read_text(encoding="utf-8"))
            if probe_template is None:
                print("Guest failure line diagnostics are unavailable for this release template.", flush=True)
            else:
                diagnostic_template = private / "diagnostic.pkr.hcl"
                with diagnostic_template.open("x", encoding="utf-8") as output:
                    output.write(probe_template)
                template = str(diagnostic_template)
                print("Guest failure line diagnostics are active.", flush=True)
        _run(["packer", "init", template], "Initialize the pinned VMware plugin", 180, cwd=private, env=settings)
        _run(
            [sys.executable, "-B", str(TOOL_ROOT / "scripts/check_packer_plugins.py"), "--packer", "packer", template],
            "Verify the resolved VMware plugin", 45, cwd=private, env=settings,
        )
        _run(
            ["packer", "validate", f"-var-file={variables}", template], "Packer validate", 120,
            cwd=private, env=settings,
        )
        _run(
            ["packer", "build", "-machine-readable", f"-var-file={variables}", template], "Packer build", 3 * 60 * 60,
            cwd=private, env=settings, monitor_packer=True, powercli_modules=powercli_modules,
        )
        _prove_stopped(vmx)
    except WorkstationProcessError:
        termination_unproven = True
        raise
    finally:
        # Leave exact recovery state if Workstation or an owned Packer process has not released the guest.
        if not termination_unproven and all(path.resolve() != vmx for path in _running_vms()):
            observed = private.lstat()
            if (observed.st_dev, observed.st_ino) != (private_identity.st_dev, private_identity.st_ino):
                raise WorkstationBuildError("The Packer temporary directory changed identity.")
            shutil.rmtree(private)
    if _inventory(state / "source") != snapshot:
        raise WorkstationBuildError("The provisioner source changed during the Workstation build.")
    _write_provenance(vmx, software, snapshot, run_id)
    return vmx


def main() -> int:
    """Run the headless Linux image construction phase from the protected workflow."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--powercli-diagnostics", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        build(args.state, args.run_id, powercli_diagnostics=args.powercli_diagnostics)
    except (CredentialError, WorkstationBuildError) as error:
        parser.exit(1, f"{error}\n")
    print("The fresh Workstation template is powered off.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
