"""Test the protected Linux VMware build's credential boundary."""

from __future__ import annotations

import hashlib
import os
import sys
from types import SimpleNamespace

import pytest

from scripts.virtualization import workstation_credentials as credentials

SELECTOR = "synthetic-workstation-environment"
TOKEN = "ops_" + "x" * 80


def _set_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(credentials, "ENVIRONMENT_SHA256", hashlib.sha256(SELECTOR.encode()).hexdigest())
    monkeypatch.setenv(credentials.SELECTOR_ENV, SELECTOR)
    monkeypatch.setenv(credentials.TOKEN_ENV, TOKEN)


def test_derives_fresh_credentials_without_leaking_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the authorized SDK sees its token, and both build passwords are disposable."""
    async def authenticate(**options: str) -> SimpleNamespace:
        assert options["auth"] == TOKEN
        assert credentials.TOKEN_ENV not in os.environ
        assert credentials.SELECTOR_ENV not in os.environ

        async def get_variables(selector: str) -> SimpleNamespace:
            assert selector == SELECTOR
            return SimpleNamespace(variables=[
                SimpleNamespace(name="ATLASO_VM_ROOT_PASSWORD", value="example root material", masked=True),
                SimpleNamespace(name="ATLASO_VM_ADMIN_PASSWORD", value="example admin material", masked=True),
            ])

        return SimpleNamespace(environments=SimpleNamespace(get_variables=get_variables))

    monkeypatch.setitem(sys.modules, "onepassword", SimpleNamespace(Client=SimpleNamespace(authenticate=authenticate)))
    _set_credentials(monkeypatch)
    first = credentials.load_build_passwords()
    _set_credentials(monkeypatch)
    second = credentials.load_build_passwords()
    assert len({first.root, first.admin, second.root, second.admin}) == 4
    assert first.root not in repr(first)
    assert first.admin not in repr(first)


@pytest.mark.parametrize(
    ("invalid", "expected"),
    [("selector", "pinned Atlaso Installer CI"), ("token", "intact 1Password service-account token")],
)
def test_invalid_input_stops_before_sdk(monkeypatch: pytest.MonkeyPatch, invalid: str, expected: str) -> None:
    """Refuse a different Environment or a malformed GitHub secret before authentication."""
    _set_credentials(monkeypatch)
    variable = credentials.SELECTOR_ENV if invalid == "selector" else credentials.TOKEN_ENV
    monkeypatch.setenv(variable, "invalid")
    monkeypatch.setitem(sys.modules, "onepassword", None)
    with pytest.raises(credentials.CredentialError, match=expected):
        credentials.load_build_passwords()


@pytest.mark.parametrize("failure", ["authentication", "environment"])
def test_sdk_failure_discards_sensitive_diagnostics(monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    """Preserve the failure stage without reflecting the SDK's sensitive exception text."""
    async def authenticate(**options: str) -> SimpleNamespace:
        if failure == "authentication":
            raise RuntimeError(options["auth"])

        async def get_variables(_: str) -> SimpleNamespace:
            raise RuntimeError("concealed SDK response")

        return SimpleNamespace(environments=SimpleNamespace(get_variables=get_variables))

    monkeypatch.setitem(sys.modules, "onepassword", SimpleNamespace(Client=SimpleNamespace(authenticate=authenticate)))
    _set_credentials(monkeypatch)
    expected = "rejected service-account authentication" if failure == "authentication" else "could not read"
    with pytest.raises(credentials.CredentialError, match=expected) as error:
        credentials.load_build_passwords()
    assert TOKEN not in str(error.value)
    assert "concealed SDK response" not in str(error.value)
    assert error.value.__suppress_context__
