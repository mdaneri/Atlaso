"""Admit private Linux Workstation builds against the pinned Atlaso Installer CI Environment."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import os
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

ENVIRONMENT_SHA256 = "311962b65853aa61ef211d277275e84f29bacab3666001514882e18d99d1c41b"
TIMEOUT_SECONDS = 30
TOKEN_ENV = "OP_SERVICE_ACCOUNT_TOKEN"
SELECTOR_ENV = "ATLASO_ONEPASSWORD_ENVIRONMENT_ID"
TOKEN_PATTERN = re.compile(r"ops_[A-Za-z0-9_-]{80,8188}")


class CredentialError(RuntimeError):
    """Credential admission failure safe to show in Actions logs."""


class EnvironmentVariable(Protocol):
    """The small part of the SDK Environment variable used by this build."""

    @property
    def name(self) -> str:
        """Return the variable name."""

    @property
    def masked(self) -> bool:
        """Return whether 1Password conceals the variable."""

    @property
    def value(self) -> str:
        """Return the in-memory secret value."""


@dataclass(frozen=True, slots=True)
class BuildPasswords:
    """Disposable credentials for one template build."""

    root: str = field(repr=False)
    admin: str = field(repr=False)


def _make_password(variables: Iterable[EnvironmentVariable], name: str, nonce: bytes) -> str:
    """Derive one disposable password using the selected concealed Environment value.

    Args:
        variables: Variables returned by the pinned Environment.
        name: Exact concealed variable name.
        nonce: Fresh bytes that separate one build from another.
    """
    matches = [variable for variable in variables if variable.name == name]
    if len(matches) != 1 or not matches[0].masked or not matches[0].value:
        raise CredentialError("A required 1Password build variable is missing, duplicated, or visible.")
    # The nonce is fresh for each build and never leaves the credential consumer.
    # Temporary guest credentials stay independent of the reusable Environment values.
    message = b"atlaso-linux-workstation-v1\0" + name.encode("ascii") + b"\0" + nonce
    return "Aa1!" + hmac.new(matches[0].value.encode(), message, "sha256").hexdigest()


async def _retrieve(token: str, selector: str) -> BuildPasswords:
    """Authenticate and derive credentials without displaying SDK errors or raw values.

    Args:
        token: Protected 1Password service-account token.
        selector: Opaque selector for the pinned Installer CI Environment.
    """
    try:
        from onepassword import Client
    except ImportError:
        raise CredentialError("The approved Linux 1Password SDK did not load.") from None

    try:
        client = await asyncio.wait_for(
            Client.authenticate(auth=token, integration_name="Atlaso Linux VMware Workstation", integration_version="v1"),
            timeout=TIMEOUT_SECONDS,
        )
    except TimeoutError:
        raise CredentialError("1Password service-account authentication timed out.") from None
    except Exception:  # noqa: BLE001 - never report SDK response details.
        raise CredentialError("1Password rejected service-account authentication.") from None
    del token
    try:
        response = await asyncio.wait_for(client.environments.get_variables(selector), timeout=TIMEOUT_SECONDS)
    except TimeoutError:
        raise CredentialError("Reading the pinned Atlaso Installer CI Environment timed out.") from None
    except Exception:  # noqa: BLE001 - never report SDK response details.
        raise CredentialError("The authenticated service account could not read the pinned Atlaso Installer CI Environment.") from None

    nonce = secrets.token_bytes(32)
    return BuildPasswords(
        root=_make_password(response.variables, "ATLASO_VM_ROOT_PASSWORD", nonce),
        admin=_make_password(response.variables, "ATLASO_VM_ADMIN_PASSWORD", nonce),
    )


def load_build_passwords() -> BuildPasswords:
    """Consume Actions credentials before launching any dependent process."""
    token = os.environ.pop(TOKEN_ENV, "")
    selector = os.environ.pop(SELECTOR_ENV, "")
    if hashlib.sha256(selector.encode()).hexdigest() != ENVIRONMENT_SHA256:
        raise CredentialError("The workflow selector must identify the pinned Atlaso Installer CI Environment.")
    if not token:
        raise CredentialError("The protected workflow requires the OP_SERVICE_ACCOUNT_TOKEN environment secret.")
    if TOKEN_PATTERN.fullmatch(token) is None:
        raise CredentialError("OP_SERVICE_ACCOUNT_TOKEN must contain an intact 1Password service-account token.")
    return asyncio.run(_retrieve(token, selector))


def main() -> int:
    """Verify live credential admission without exporting passwords or starting a VM."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        load_build_passwords()
    except CredentialError as exc:
        parser.exit(1, f"{exc}\n")
    print("The Atlaso Installer CI Environment authorized the VMware build.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
