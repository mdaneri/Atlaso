"""Focused tests for the canonical multi-hypervisor OVA contract."""

from __future__ import annotations

import hashlib
import json
import sys
import tarfile
from io import BytesIO
from pathlib import Path

import pytest

from scripts.virtualization import validate_ova as validator
from scripts.virtualization import workstation_export as workstation

OVFTOOL_FIXTURE = Path("tests/fixtures/virtualization/ovftool-secure-boot-disabled.ovf")


def _ovf() -> bytes:
    """Return the supported OVF Tool-shaped four-disk Atlaso fixture."""

    return OVFTOOL_FIXTURE.read_bytes()


def _members(*, manifest_mismatch: bool = False, provenance_mismatch: bool = False) -> dict[str, bytes]:
    """Return one valid canonical OVA member set with optional corruption.

    Args:
        manifest_mismatch: Whether to corrupt one manifest hash.
        provenance_mismatch: Whether to corrupt one provenance payload hash.
    """

    members = {
        "atlaso.ovf": _ovf(),
        "photon.vmdk": b"photon-payload",
        "system.vmdk": b"system-payload",
    }
    provenance = {
        "schema_version": 1,
        "kind": "atlaso-vmware-ova-provenance",
        "product_version": "0.9.216",
        "source_commit": "a" * 40,
        "machine": validator.EXPECTED_MACHINE,
        "payloads": [
            {
                "role": "photon_os",
                "scsi_slot": 0,
                "file": "photon.vmdk",
                "virtual_size_bytes": 40 * 1024**3,
                "sha256": hashlib.sha256(members["photon.vmdk"]).hexdigest(),
            },
            {
                "role": "atlaso_system",
                "scsi_slot": 1,
                "file": "system.vmdk",
                "virtual_size_bytes": 20 * 1024**3,
                "sha256": "0" * 64 if provenance_mismatch else hashlib.sha256(members["system.vmdk"]).hexdigest(),
            },
        ],
    }
    members["atlaso-provenance.json"] = (json.dumps(provenance, sort_keys=True) + "\n").encode()
    lines = []
    for name in sorted(members):
        digest = hashlib.sha256(members[name]).hexdigest()
        if manifest_mismatch and name == "atlaso.ovf":
            digest = "f" * 64
        lines.append(f"SHA256({name})= {digest}\n")
    members["atlaso.mf"] = "".join(lines).encode()
    return members


def _write_ova(path: Path, members: dict[str, bytes]) -> None:
    """Write one deterministic flat OVA fixture.

    Args:
        path: OVA fixture destination.
        members: Flat archive members by name.
    """

    with tarfile.open(path, mode="w") as archive:
        for name in ("atlaso.ovf", "atlaso.mf", "atlaso-provenance.json", "photon.vmdk", "system.vmdk"):
            content = members[name]
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o600
            info.mtime = 0
            archive.addfile(info, BytesIO(content))


def test_validates_and_extracts_canonical_ova(tmp_path: Path) -> None:
    """A valid OVA returns the source, version, machine, and payload role contract.

    Args:
        tmp_path: Temporary directory provided by pytest.
    """

    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, _members())

    result = validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")

    assert result["product_version"] == "0.9.216"
    assert result["source_commit"] == "a" * 40
    assert "ssh_host_ed25519_public_key" not in result
    assert result["machine"] == validator.EXPECTED_MACHINE
    assert [payload["role"] for payload in result["payloads"]] == ["photon_os", "atlaso_system"]


@pytest.mark.parametrize(
    ("replacement", "message"),
    [
        (b'<vmw:Config ovf:required="false" vmw:key="uefi.secureBoot.enabled" vmw:value="false" />', None),
        (
            b'<vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="false" />\n'
            b'      <vmw:Config ovf:required="false" vmw:key="uefi.secureBoot.enabled" vmw:value="false" />',
            None,
        ),
        (b"", "explicitly disable Secure Boot"),
        (
            b'<vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="true" />',
            "Secure Boot must be disabled",
        ),
        (
            b'<vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="disabled" />',
            "Secure Boot must be disabled",
        ),
        (
            b'<vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="false" />\n'
            b'      <vmw:Config ovf:required="false" vmw:key="uefi.secureBoot.enabled" vmw:value="true" />',
            "Secure Boot must be disabled",
        ),
    ],
)
def test_secure_boot_declarations_fail_closed(
    tmp_path: Path,
    replacement: bytes,
    message: str | None,
) -> None:
    """OVF Tool and legacy declarations are accepted only when explicitly and consistently false.

    Args:
        tmp_path: Temporary directory provided by pytest.
        replacement: Secure Boot declaration bytes replacing the OVF Tool-shaped declaration.
        message: Expected rejection diagnostic, or ``None`` for an accepted declaration.
    """

    declaration = (
        b'<vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="false" />'
    )
    ovf_path = tmp_path / "atlaso.ovf"
    ovf_path.write_bytes(_ovf().replace(declaration, replacement, 1))

    if message is None:
        assert validator.validate_ovf(ovf_path)["machine"] == validator.EXPECTED_MACHINE
    else:
        with pytest.raises(validator.OvaValidationError, match=message):
            validator.validate_ovf(ovf_path)


@pytest.mark.parametrize(
    ("replacement", "accepted"),
    [
        (b'<vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="EFI" />', True),
        (
            b'<vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi" />\n'
            b'      <vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="EFI" />',
            False,
        ),
    ],
)
def test_firmware_requires_one_case_insensitive_efi_declaration(
    tmp_path: Path,
    replacement: bytes,
    accepted: bool,
) -> None:
    """Firmware remains case-insensitive without admitting duplicate declarations.

    Args:
        tmp_path: Temporary directory provided by pytest.
        replacement: Firmware declaration bytes replacing the canonical declaration.
        accepted: Whether the replacement retains the exact firmware contract.
    """

    declaration = b'<vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi" />'
    ovf_path = tmp_path / "atlaso.ovf"
    ovf_path.write_bytes(_ovf().replace(declaration, replacement, 1))

    if accepted:
        assert validator.validate_ovf(ovf_path)["machine"] == validator.EXPECTED_MACHINE
    else:
        with pytest.raises(validator.OvaValidationError, match="require UEFI firmware"):
            validator.validate_ovf(ovf_path)


@pytest.mark.parametrize(
    ("members", "message"),
    [
        (_members(manifest_mismatch=True), "manifest verification failed"),
        (_members(provenance_mismatch=True), "does not bind the payload"),
    ],
)
def test_rejects_checksum_or_provenance_mismatch(
    tmp_path: Path,
    members: dict[str, bytes],
    message: str,
) -> None:
    """Manifest and provenance hashes are independent fail-closed boundaries.

    Args:
        tmp_path: Temporary directory provided by pytest.
        members: Corrupted OVA member set.
        message: Expected rejection diagnostic.
    """

    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, members)

    with pytest.raises(validator.OvaValidationError, match=message):
        validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")


def test_provenance_does_not_bind_a_cloned_ssh_host_key(tmp_path: Path) -> None:
    """The canonical artifact never carries a reusable template host identity.

    Args:
        tmp_path: Temporary directory provided by pytest.
    """

    members = _members()
    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, members)

    result = validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")
    provenance = json.loads((tmp_path / "extracted/atlaso-provenance.json").read_text(encoding="utf-8"))
    assert "ssh_host_ed25519_public_key" not in result
    assert "ssh_host_ed25519_public_key" not in provenance


def test_rejects_reordered_disk_role(tmp_path: Path) -> None:
    """A payload moved away from its fixed SCSI role cannot be converted.

    Args:
        tmp_path: Temporary directory provided by pytest.
    """

    members = _members()
    members["atlaso.ovf"] = members["atlaso.ovf"].replace(
        b'<rasd:AddressOnParent>1</rasd:AddressOnParent>',
        b'<rasd:AddressOnParent>2</rasd:AddressOnParent>',
        1,
    )
    members = {**members, "atlaso.mf": _members()["atlaso.mf"]}
    # Rebuild the manifest so this test reaches the topology boundary.
    covered = {name: content for name, content in members.items() if name != "atlaso.mf"}
    members["atlaso.mf"] = "".join(
        f"SHA256({name})= {hashlib.sha256(content).hexdigest()}\n" for name, content in sorted(covered.items())
    ).encode()
    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, members)

    with pytest.raises(validator.OvaValidationError, match="duplicate or invalid role binding"):
        validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")


def test_rejects_reordered_or_ambiguous_network_roles(tmp_path: Path) -> None:
    """The two imported NICs must retain management then services identity.

    Args:
        tmp_path: Temporary directory provided by pytest.
    """

    members = _members()
    members["atlaso.ovf"] = members["atlaso.ovf"].replace(
        b"<rasd:Connection>Atlaso Services Network</rasd:Connection>",
        b"<rasd:Connection>Atlaso Management Network</rasd:Connection>",
        1,
    )
    covered = {name: content for name, content in members.items() if name != "atlaso.mf"}
    members["atlaso.mf"] = "".join(
        f"SHA256({name})= {hashlib.sha256(content).hexdigest()}\n" for name, content in sorted(covered.items())
    ).encode()
    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, members)

    with pytest.raises(validator.OvaValidationError, match="network roles"):
        validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (
            b'<File ovf:id="file1" ovf:href="system.vmdk" />',
            b'<File ovf:id="file0" ovf:href="system.vmdk" />',
            "uniquely identified flat payload files",
        ),
        (
            b'<File ovf:id="file1" ovf:href="system.vmdk" />',
            b'<File ovf:id="file1" ovf:href="../system.vmdk" />',
            "uniquely identified flat payload files",
        ),
        (
            b'<Disk ovf:diskId="atlaso-backups"',
            b'<Disk ovf:diskId="atlaso-depot"',
            "uniquely identified disk definitions",
        ),
    ],
)
def test_rejects_duplicate_or_external_ovf_identifiers(
    tmp_path: Path,
    old: bytes,
    new: bytes,
    message: str,
) -> None:
    """OVF identifiers cannot hide duplicates or refer outside the verified archive.

    Args:
        tmp_path: Temporary directory provided by pytest.
        old: Fixture bytes to replace.
        new: Unsafe replacement bytes.
        message: Expected rejection diagnostic.
    """

    members = _members()
    members["atlaso.ovf"] = members["atlaso.ovf"].replace(old, new, 1)
    covered = {name: content for name, content in members.items() if name != "atlaso.mf"}
    members["atlaso.mf"] = "".join(
        f"SHA256({name})= {hashlib.sha256(content).hexdigest()}\n" for name, content in sorted(covered.items())
    ).encode()
    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, members)

    with pytest.raises(validator.OvaValidationError, match=message):
        validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")


def test_rejects_payload_reference_not_carried_by_ova(tmp_path: Path) -> None:
    """Every payload role must resolve to one of the two manifest-verified VMDKs.

    Args:
        tmp_path: Temporary directory provided by pytest.
    """

    members = _members()
    members["atlaso.ovf"] = members["atlaso.ovf"].replace(
        b'<File ovf:id="file1" ovf:href="system.vmdk" />',
        b'<File ovf:id="file1" ovf:href="unused.vmdk" />',
        1,
    )
    covered = {name: content for name, content in members.items() if name != "atlaso.mf"}
    members["atlaso.mf"] = "".join(
        f"SHA256({name})= {hashlib.sha256(content).hexdigest()}\n" for name, content in sorted(covered.items())
    ).encode()
    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, members)

    with pytest.raises(validator.OvaValidationError, match="two VMDKs carried by the OVA"):
        validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")


def test_rejects_archive_traversal_without_writing_outside_destination(tmp_path: Path) -> None:
    """Flat-member validation rejects traversal before any escaped write occurs.

    Args:
        tmp_path: Temporary directory provided by pytest.
    """

    ova_path = tmp_path / "atlaso.ova"
    with tarfile.open(ova_path, mode="w") as archive:
        content = b"unsafe"
        info = tarfile.TarInfo("../escape")
        info.size = len(content)
        archive.addfile(info, BytesIO(content))

    with pytest.raises(validator.OvaValidationError, match="exactly five|unsafe path"):
        validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (
            b'<vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="false" />',
            b"",
            "explicitly disable Secure Boot",
        ),
        (
            b"<rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>",
            b"<rasd:AllocationUnits>byte</rasd:AllocationUnits>",
            "4096 MiB",
        ),
        (
            b"<rasd:Parent>5</rasd:Parent>",
            b"<rasd:Parent>6</rasd:Parent>",
            "invalid role binding",
        ),
    ],
)
def test_rejects_implicit_or_conflicting_machine_topology(
    tmp_path: Path,
    old: bytes,
    new: bytes,
    message: str,
) -> None:
    """Firmware, memory units, and disk controller bindings are explicit parts of the contract.

    Args:
        tmp_path: Temporary directory provided by pytest.
        old: Fixture bytes to replace.
        new: Unsafe replacement bytes.
        message: Expected rejection diagnostic.
    """

    members = _members()
    members["atlaso.ovf"] = members["atlaso.ovf"].replace(old, new, 1)
    covered = {name: content for name, content in members.items() if name != "atlaso.mf"}
    members["atlaso.mf"] = "".join(
        f"SHA256({name})= {hashlib.sha256(content).hexdigest()}\n" for name, content in sorted(covered.items())
    ).encode()
    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, members)

    with pytest.raises(validator.OvaValidationError, match=message):
        validator.validate_ova(ova_path, extraction_directory=tmp_path / "extracted")


def test_rejects_symlinked_ova_before_extraction(tmp_path: Path) -> None:
    """Consumers cannot redirect the validated OVA source through a symbolic link.

    Args:
        tmp_path: Temporary directory provided by pytest.
    """

    source = tmp_path / "source.ova"
    _write_ova(source, _members())
    link = tmp_path / "link.ova"
    try:
        link.symlink_to(source)
    except OSError:
        pytest.skip("symbolic links are unavailable")

    with pytest.raises(validator.OvaValidationError, match="not a symlink"):
        validator.validate_ova(link, extraction_directory=tmp_path / "extracted")


@pytest.mark.skipif(sys.platform != "win32", reason="Local OVA admission uses Windows file pins")
def test_local_ova_accepts_receipted_bytes_above_publication_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The local validator accepts an admitted OVA and disk above the publication cap.

    Args:
        tmp_path: Temporary directory provided by pytest.
        monkeypatch: Fixture that supplies a small publication limit.
    """
    ova_path = tmp_path / "atlaso.ova"
    members = _members()
    _write_ova(ova_path, members)
    monkeypatch.setattr(validator, "MAXIMUM_GITHUB_ASSET_BYTES", len(members["photon.vmdk"]))
    with pytest.raises(validator.OvaValidationError, match="GitHub asset limit"):
        validator.validate_ova(ova_path, extraction_directory=tmp_path / "release")

    output = tmp_path / "local"
    output.mkdir()
    result = validator.validate_local_ova(
        ova_path, extraction_directory=output, expected_size=ova_path.stat().st_size,
        expected_sha256=hashlib.sha256(ova_path.read_bytes()).hexdigest(),
    )

    assert result["kind"] == "atlaso-validated-local-ova"
    assert result["archive_bytes"] == ova_path.stat().st_size
    assert result["source_commit"] == "a" * 40
    assert {path.name: path.read_bytes() for path in output.iterdir()} == members


@pytest.mark.skipif(sys.platform != "win32", reason="Local OVA admission uses Windows file pins")
@pytest.mark.parametrize("drift", ["size", "digest"])
def test_local_ova_refuses_receipt_drift_before_extraction(tmp_path: Path, drift: str) -> None:
    """Local admission compares the original size and digest before writing any member.

    Args:
        tmp_path: Temporary directory provided by pytest.
        drift: Original receipt field to change.
    """
    ova_path = tmp_path / "atlaso.ova"
    _write_ova(ova_path, _members())
    output = tmp_path / "local"
    output.mkdir()
    expected_size = ova_path.stat().st_size + (drift == "size")
    expected_sha256 = "0" * 64 if drift == "digest" else hashlib.sha256(ova_path.read_bytes()).hexdigest()
    with pytest.raises(validator.OvaValidationError, match="bytes differ from the admitted export receipt"):
        validator.validate_local_ova(
            ova_path, extraction_directory=output, expected_size=expected_size, expected_sha256=expected_sha256,
        )
    assert not list(output.iterdir())


@pytest.mark.skipif(sys.platform != "win32", reason="Local OVA admission uses Windows file pins")
def test_local_ova_refuses_case_alias_before_extraction(tmp_path: Path) -> None:
    """A case alias cannot replace a member on the destination filesystem.

    Args:
        tmp_path: Temporary directory provided by pytest.
    """
    ova_path = tmp_path / "atlaso.ova"
    members = _members()
    with tarfile.open(ova_path, "w") as archive:
        for name, data in members.items():
            header = tarfile.TarInfo("PHOTON.VMDK" if name == "system.vmdk" else name)
            header.size = len(data)
            archive.addfile(header, BytesIO(data))
    output = tmp_path / "local"
    output.mkdir()
    with pytest.raises(validator.OvaValidationError, match="duplicate member"):
        validator.validate_local_ova(
            ova_path, extraction_directory=output, expected_size=ova_path.stat().st_size,
            expected_sha256=hashlib.sha256(ova_path.read_bytes()).hexdigest(),
        )
    assert not list(output.iterdir())

def test_flat_ovf_package_uses_the_same_manifest_and_payload_contract(tmp_path: Path) -> None:
    """Verify the five-file OVF artifact and refuse any changed payload.

    Args:
        tmp_path: Isolated directory for the synthetic flat OVF package.
    """
    for file, content in _members().items():
        (tmp_path / file).write_bytes(content)
    result = validator.validate_ovf_package(tmp_path)
    assert result["source_commit"] == "a" * 40
    assert result["manifest_sha256"] == hashlib.sha256((tmp_path / "atlaso.mf").read_bytes()).hexdigest()
    (tmp_path / "system.vmdk").write_bytes(b"corrupt")
    with pytest.raises(validator.OvaValidationError, match="manifest verification failed"):
        validator.validate_ovf_package(tmp_path)


_TOOLS_SHUTDOWN_LOG = (
    b"Tools: sending 'OS_Halt' (state = 1) state change request\n"
    b"Tools: [RunningStatus] Last heartbeat value 277 (last received 0s ago)\n"
    b"Tools: State change '1' progress: last event 0, event 1, success 1.\n"
)



@pytest.mark.parametrize(
    ("changed_disk", "tools_ready", "old_log", "shutdown_log", "error"),
    [
        pytest.param(False, True, b"", b"", "", id="ordinary-vmx-rewrite"),
        pytest.param(True, True, b"", b"", "no longer matches its imported identity", id="changed-disk"),
        pytest.param(False, False, b"", _TOOLS_SHUTDOWN_LOG, "", id="fresh-native-ack"),
        pytest.param(False, False, _TOOLS_SHUTDOWN_LOG, b"", "did not report running", id="stale-native-ack"),
        pytest.param(
            False, False, b"", _TOOLS_SHUTDOWN_LOG.replace(b"value 277", b"value 0"),
            "did not report running", id="absent-heartbeat",
        ),
        pytest.param(
            False, False, b"", _TOOLS_SHUTDOWN_LOG.replace(b"success 1", b"success 0"),
            "did not report running", id="unacknowledged-shutdown",
        ),
    ],
)
def test_linux_ovf_smoke_binds_power_on_vmx_rewrite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    changed_disk: bool,
    tools_ready: bool,
    old_log: bytes,
    shutdown_log: bytes,
    error: str,
) -> None:
    """Require the owned VM identity and positive Tools evidence.

    Args:
        tmp_path: Owned location for the synthetic Workstation import.
        monkeypatch: Fixture for the Workstation provider calls.
        changed_disk: Whether startup changes the imported disk reference.
        tools_ready: Result of the native VMware Tools status query.
        old_log: Workstation log content before requesting shutdown.
        shutdown_log: Workstation log content appended during shutdown.
        error: Expected failure message, or empty for acceptance.
    """
    running: list[Path] = []
    stopped: list[Path] = []

    def command(args: list[str], *_: object, cwd: Path) -> None:
        """Model the native OVF import and Workstation shutdown.

        Args:
            args: Expected executable and arguments.
            *_: Unused stage description and deadline.
            cwd: Exact synthetic import directory.
        """
        if args[0] == "ovftool":
            assert args[1:-2] == ["--acceptAllEulas", "--targetType=VMX", "--diskMode=monolithicSparse"]
            vmx = Path(args[-1])
            (cwd / "original.vmdk").touch()
            (cwd / "other.vmdk").touch()
            vmx.write_text('displayName = "fixture"\nscsi0:0.fileName = "original.vmdk"\n', encoding="utf-8")
        else:
            vmx = Path(args[-2])
            assert args[-1] == "soft"
            assert running == [vmx]
            with (vmx.parent / "vmware.log").open("ab") as stream:
                stream.write(shutdown_log)
            running.remove(vmx)
            stopped.append(vmx)

    def start(args: list[str], **_: object) -> None:
        """Replace the VMX at startup to model Workstation's normal atomic rewrite.

        Args:
            args: Native start command with the exact import path.
            **_: Unused subprocess options.
        """
        vmx = Path(args[-2])
        content = vmx.read_text(encoding="utf-8")
        if changed_disk:
            content = content.replace("original.vmdk", "other.vmdk")
        replacement = vmx.with_suffix(".rewrite")
        replacement.write_text(content + 'uuid.bios = "synthetic"\n', encoding="utf-8")
        replacement.replace(vmx)
        (vmx.parent / "vmware.log").write_bytes(old_log)
        running.append(vmx)

    monkeypatch.setattr(workstation, "_run", command)
    monkeypatch.setattr(workstation, "_running_vms", lambda: list(running))
    monkeypatch.setattr(workstation, "_verify_tools", lambda _: tools_ready)
    monkeypatch.setattr(workstation, "_prove_stopped", lambda _: None)
    monkeypatch.setattr(workstation.subprocess, "run", start)
    directory = tmp_path / "smoke"

    if error:
        with pytest.raises(workstation.WorkstationBuildError, match=error):
            workstation._smoke_import(directory, tmp_path / "fixture.ovf", tmp_path)
    else:
        workstation._smoke_import(directory, tmp_path / "fixture.ovf", tmp_path)
    assert stopped == ([] if changed_disk else [directory / "Atlaso-OVF-Smoke.vmx"])
