"""Verify Atlaso's enforced Python static-analysis baseline."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from scripts.check_python_static_analysis import suppression_errors

ROOT = Path(__file__).resolve().parents[1]


def test_suppressions_require_rule_codes_and_rationales(tmp_path: Path) -> None:
    """Reject analyzer suppressions that cannot be reviewed from source.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
    """
    source = tmp_path / "sample.py"
    source.write_text(
        "\n".join(
            [
                "value = object()  # noqa",
                "other = object()  # type: ignore[attr-defined]",
            ]
        ),
        encoding="utf-8",
    )

    errors = suppression_errors([source], root=tmp_path)

    assert len(errors) == 2
    assert "Ruff suppression" in errors[0]
    assert "mypy suppression" in errors[1]


def test_suppressions_accept_rule_codes_with_rationales(tmp_path: Path) -> None:
    """Accept analyzer suppressions that identify a rule and local reason.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
    """
    source = tmp_path / "sample.py"
    source.write_text(
        "\n".join(
            [
                "value = object()  # noqa: F841 - fixture documents an intentionally unused value.",
                "other = object()  # type: ignore[attr-defined]  # Protocol attribute is runtime-only.",
            ]
        ),
        encoding="utf-8",
    )

    assert suppression_errors([source], root=tmp_path) == []


def test_suppressions_reject_file_wide_ruff_directives(tmp_path: Path) -> None:
    """Reject directives that disable Ruff for an entire source file.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
    """
    for directive in ("# ruff: noqa", "# flake8: noqa"):
        source = tmp_path / "sample.py"
        source.write_text(f"{directive}\nvalue = object()\n", encoding="utf-8")

        errors = suppression_errors([source], root=tmp_path)

        assert errors == ["sample.py:1: file-wide Ruff suppressions are forbidden."]


def test_suppressions_validate_case_insensitive_ruff_directives(tmp_path: Path) -> None:
    """Apply the same rationale policy to Ruff's case-insensitive syntax.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
    """
    source = tmp_path / "sample.py"
    source.write_text("value = object()  # NOQA: F841\n", encoding="utf-8")

    errors = suppression_errors([source], root=tmp_path)

    assert errors == [
        "sample.py:1: Ruff suppression must use '# noqa: RULE123 - rationale'."
    ]
    source.write_text(
        "value = object()  # NOQA: F841 - fixture value is intentionally unused.\n",
        encoding="utf-8",
    )
    assert suppression_errors([source], root=tmp_path) == []


def test_suppressions_reject_file_wide_mypy_directives(tmp_path: Path) -> None:
    """Prevent per-file mypy configuration from weakening the strict ratchet.

    Args:
        tmp_path: Temporary directory provided by pytest for isolated filesystem state.
    """
    for directive in (
        "# mypy: ignore-errors",
        "# mypy: disable-error-code=attr-defined",
    ):
        source = tmp_path / "sample.py"
        source.write_text(f"{directive}\nvalue = object()\n", encoding="utf-8")

        errors = suppression_errors([source], root=tmp_path)

        assert errors == [
            "sample.py:1: file-wide mypy configuration directives are forbidden."
        ]


def test_static_analysis_configuration_is_pinned_and_scoped() -> None:
    """Keep analyzer versions exact and the typed ratchet explicit."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    analyzer_requirements = set(
        (ROOT / "requirements-static-analysis.in")
        .read_text(encoding="utf-8")
        .splitlines()
    )

    assert analyzer_requirements == {"ruff==0.17.6", "mypy==2.4.1"}
    assert project["tool"]["ruff"] == {
        "target-version": "py314",
        "per-file-target-version": {"atlaso/app/services/vcf_lab_remote.py": "py310"},
        "extend-exclude": ["VCFDT", "third_party", "vcfDownloadTool"],
        "lint": {
            "select": ["E4", "E7", "E9", "F", "B", "BLE", "I"],
            "ignore": ["B008"],
        },
    }
    assert project["tool"]["mypy"] == {
        "python_version": "3.14",
        "strict": True,
        "show_error_codes": True,
        "warn_unused_configs": True,
        "follow_imports": "silent",
        "files": [
            "atlaso/appliance_status_pages.py",
            "atlaso/app/services/vault_service_types.py",
            "atlaso/app/services/vcf_service_storage.py",
            "atlaso/app/services/appliance_hardware.py",
            "atlaso/app/services/guest_tools.py",
            "atlaso/local_user_password_policy.py",
            "atlaso/app/kmip/recovery.py",
            "atlaso/app/kmip/recovery_runtime.py",
            "atlaso/app/kmip/legacy.py",
            "atlaso/app/services/kmip_recovery.py",
            "atlaso/app/services/kmip_listener_admission.py",
            "atlaso/app/services/appliance_apply_admission.py",
            "atlaso/important_events.py",
            "atlaso/app/services/important_task_events.py",
            "scripts/pytest_git_fixtures.py",
            "scripts/photon_build_state_test_fixtures.py",
            "scripts/onepassword_task_configuration.py",
            "scripts/pytest_directory_probes.py",
            "scripts/zensical_cache.py",
            "atlaso/app/services/dhcp_pool_verification.py",
            "scripts/interop/dedicated_host_contract.py",
            "scripts/interop/dedicated_host_proof.py",
            "scripts/interop/certificate_dual_stack_contract.py",
            "scripts/interop/certificate_dual_stack_guest.py",
            "scripts/interop/certificate_dual_stack_ui.py",
            "scripts/interop/certificate_dual_stack_channel.py",
            "scripts/interop/certificate_dual_stack_inventory.py",
            "scripts/interop/certificate_dual_stack_retirement.py",
            "scripts/interop/certificate_dual_stack_restore.py",
            "scripts/interop/certificate_dual_stack_capture_frames.py",
            "scripts/interop/certificate_dual_stack_stop.py",
            "scripts/interop/certificate_ca_baseline.py",
            "scripts/interop/certificate_iso_deployment.py",
            "scripts/interop/certificate_iso_transport.py",
            "atlaso/app/services/routing_permissions.py",
            "atlaso/app/routers/api_v1/routing_permissions.py",
            "atlaso/app/routing_permission_schemas.py",
            "atlaso/route_domains.py",
            "atlaso/monitor_native.py",
            "atlaso/app/services/network_diagnostics.py",
            "atlaso/app/services/monitor_runtime.py",
            "atlaso/app/services/monitor_update_comparison.py",
            "scripts/interop/routing_overlap_guest.py",
            "atlaso/app/services/vcf_lab_remote.py",
            "atlaso/app/services/vcf_lab_overrides.py",
            "atlaso/app/services/vcf_certificates.py",
            "atlaso/app/services/vcf_backup_native.py",
            "atlaso/app/services/vcf_backup_receiver.py",
            "atlaso/app/services/vcf_backup_removal.py",
            "atlaso/app/services/vcf_backup_workflow.py",
            "atlaso/app/services/vcf_operations_inventory.py",
            "atlaso/app/services/vcf_operations_proxy.py",
            "atlaso/app/services/vcf_operations_backup.py",
            "atlaso/app/services/vcf_certificate_renewal.py",
            "atlaso/app/services/vcf_operations.py",
            "atlaso/app/services/vcf_certificate_remote.py",
            "atlaso/app/services/vcf_certificate_sddc.py",
            "atlaso/app/services/vcf_certificate_material.py",
            "atlaso/app/services/vcf_certificate_discovery.py",
            "atlaso/app/services/remote_ssh.py",
            "atlaso/app/services/log_viewer.py",
            "atlaso/app/services/producer_log_history.py",
            "atlaso/app/services/log_sanitization.py",
            "atlaso/app/services/app_history_cutover.py",
            "atlaso/app/services/external_log_reader.py",
            "atlaso/app/services/external_history_lifecycle.py",
            "atlaso/app/services/kmip_log_capture.py",
            "atlaso/app/services/nginx_log_capture.py",
            "atlaso/app/services/nginx_log_sealing.py",
            "atlaso/app/services/task_cancellation.py",
            "atlaso/diagnostics.py",
            "atlaso/app/services/diagnostics.py",
            "atlaso/app/routers/ui/diagnostics.py",
            "atlaso/app/factory_reset.py",
            "atlaso/app/port_forward_schemas.py",
            "atlaso/app/reverse_proxy_schemas.py",
            "atlaso/app/services/reverse_proxies.py",
            "atlaso/app/services/applied_service_dns.py",
            "atlaso/app/services/reverse_proxy_transport.py",
            "atlaso/app/services/reverse_proxy_publication.py",
            "atlaso/app/services/reverse_proxy_archive.py",
            "atlaso/app/services/reverse_proxy_observation.py",
            "atlaso/app/routers/api_v1/reverse_proxies.py",
            "atlaso/app/routers/ui/reverse_proxies.py",
            "atlaso/app/routers/api_v1/firewall.py",
            "atlaso/app/routers/api_v1/physical_vlans.py",
            "atlaso/app/routers/api_v1/port_forwards.py",
            "atlaso/app/routers/api_v1/routes_wan.py",
            "atlaso/app/routers/contracts.py",
            "atlaso/app/routers/registry.py",
            "atlaso/app/routers/ui/firewall.py",
            "atlaso/app/routers/ui/physical_vlans.py",
            "atlaso/app/routers/ui/routes_wan.py",
            "atlaso/app/routers/ui/vcf_backup_workflows.py",
            "atlaso/app/services/identity_credentials.py",
            "atlaso/app/services/interface_updates.py",
            "atlaso/app/services/management_bindings.py",
            "atlaso/app/services/network_address_status.py",
            "atlaso/app/services/dynamic_management.py",
            "atlaso/dynamic_management.py",
            "atlaso/app/services/physical_interfaces.py",
            "atlaso/app/services/port_forwarding.py",
            "atlaso/app/services/service_dns_defaults.py",
            "atlaso/app/services/generated_dns_projection.py",
            "atlaso/app/services/service_dns_readback.py",
            "atlaso/app/services/service_registry.py",
            "atlaso/app/services/vcf_sddc_upload.py",
            "atlaso/app/services/chunk_uploads.py",
            "atlaso/app/services/upload_publication.py",
        ],
    }


def test_static_analysis_uses_existing_repository_status_path() -> None:
    """Keep local and CI enforcement behind one stable command."""
    command = "python scripts/check_python_static_analysis.py"
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    pre_commit = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")

    assert command in workflow
    assert "repository-checks:" in workflow
    assert (
        "python -m pip install --require-hashes -r requirements-static-analysis.lock"
        in workflow
    )
    assert command in pre_commit


def test_static_analysis_includes_privileged_extensionless_python() -> None:
    """Keep privileged Python entry points inside lint and suppression coverage."""
    checker = (ROOT / "scripts/check_python_static_analysis.py").read_text(
        encoding="utf-8"
    )
    pre_commit = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    hook = re.search(
        r"(?ms)- id: atlaso-python-static-analysis.*?files: '([^']+)'",
        pre_commit,
    )

    assert '"scripts/appliance/atlaso-bootstrap-https"' in checker
    assert '"scripts/appliance/atlaso-helper"' in checker
    assert hook is not None
    assert re.search(hook.group(1), "scripts/appliance/atlaso-bootstrap-https")
    assert re.search(hook.group(1), "scripts/appliance/atlaso-helper")
    assert re.search(hook.group(1), "requirements-static-analysis.in")
    assert re.search(hook.group(1), "requirements-static-analysis.lock")
