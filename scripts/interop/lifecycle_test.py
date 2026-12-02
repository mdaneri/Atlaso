#!/usr/bin/env python3
"""Atlaso virtualization lifecycle interop runner.

The host-side lifecycle script owns VM topology. This runner owns appliance and
guest assertions so failures produce reusable evidence instead of console fog.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import http.cookiejar
import importlib.util
import json
import random
import re
import secrets
import shlex
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_interface
from pathlib import Path
from typing import Any, TextIO

import paramiko

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:  # pragma: no cover - Photon image should include cryptography
    x509 = None  # type: ignore[assignment]  # Optional cryptography import keeps the lifecycle runner usable without extras.


try:
    from scripts.interop.time_source_guest import (
        FormParser as NtpFormParser,
    )
    from scripts.interop.time_source_guest import (
        apply_review_fields,
        apply_review_path,
    )
except ModuleNotFoundError:  # Isolated execution admits only this exact checked-in sibling.
    _time_spec = importlib.util.spec_from_file_location("atlaso_lifecycle_time_guest", Path(__file__).with_name("time_source_guest.py"))
    if _time_spec is None or _time_spec.loader is None:
        raise RuntimeError("Lifecycle Apply support is unavailable.") from None
    _time_module = importlib.util.module_from_spec(_time_spec)
    _time_spec.loader.exec_module(_time_module)
    NtpFormParser = _time_module.FormParser
    apply_review_fields = _time_module.apply_review_fields
    apply_review_path = _time_module.apply_review_path

try:
    from scripts.interop.routing_overlap_transport import pinned_client
except ModuleNotFoundError:  # The standalone lifecycle runner uses its admitted source snapshot.
    _ssh_spec = importlib.util.spec_from_file_location(
        "atlaso_lifecycle_pinned_ssh", Path(__file__).with_name("routing_overlap_transport.py")
    )
    if _ssh_spec is None or _ssh_spec.loader is None:
        raise RuntimeError("Lifecycle pinned SSH support is unavailable.") from None
    _ssh_module = importlib.util.module_from_spec(_ssh_spec)
    _ssh_spec.loader.exec_module(_ssh_module)
    pinned_client = _ssh_module.pinned_client


ALL_SCOPES = [
    "read:dashboard",
    "read:interfaces",
    "write:interfaces",
    "read:vlans",
    "write:vlans",
    "read:routes",
    "write:routes",
    "read:wan",
    "write:wan",
    "read:firewall",
    "write:firewall",
    "read:dns",
    "write:dns",
    "read:dhcp",
    "write:dhcp",
    "read:ca",
    "write:ca",
    "read:kms",
    "write:kms",
    "read:repository",
    "write:repository",
    "read:esxi-pxe",
    "write:esxi-pxe",
    "read:esx-storage",
    "write:esx-storage",
    "read:vcf-registry",
    "write:vcf-registry",
    "read:vcf-backups",
    "write:vcf-backups",
    "read:services",
    "write:services",
    "read:logs",
    "read:audit",
    "write:backup",
    "admin:all",
]
LIFECYCLE_LDAP_PASSWORD = "LifecycleLdap1!Strong"


@dataclass
class StepResult:
    """Represent step result.

    Attributes:
        name: Operator-facing name of the resource.
        status: Current lifecycle or operation status.
        evidence: Evidence maintained by this stepresult.
        started_at: UTC timestamp associated with started.
        finished_at: UTC timestamp associated with finished.
        error: Failure detail recorded for the latest unsuccessful operation.
    """
    name: str
    status: str
    evidence: dict[str, Any] = field(default_factory=dict)
    started_at: str = field(default_factory=lambda: utc_now())
    finished_at: str | None = None
    error: str | None = None

    def finish(self, status: str = "passed", error: str | None = None) -> None:
        """Handle finish.

        Args:
            status: Lifecycle or operation status to record or evaluate.
            error: Failure being recorded, propagated, or reported.
        """
        self.status = status
        self.error = error
        self.finished_at = utc_now()


class LifecycleError(RuntimeError):
    """Report a lifecycle error."""
    pass


def utc_now() -> str:
    """Return utc now."""
    return datetime.now(timezone.utc).isoformat()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse args.

    Args:
        argv: Command-line arguments to parse, or ``None`` to use the process arguments.


    Returns:
        The parsed args.
    """
    parser = argparse.ArgumentParser(description="Run Atlaso appliance lifecycle interop checks.")
    parser.add_argument("--appliance-url", default="https://192.168.49.1")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default="")
    parser.add_argument("--result-dir", default="test-results/virtualization-lifecycle/latest")
    parser.add_argument("--site-interface", default="eth1")
    parser.add_argument("--trunk-interface", default="eth2")
    parser.add_argument("--wan-interface", default="eth3")
    parser.add_argument("--vlan-id", type=int, default=50)
    parser.add_argument("--site-cidr", default="192.168.50.1/24")
    parser.add_argument("--site-ipv6-cidr", default="fd00:50::1/64")
    parser.add_argument("--vlan-cidr", default="192.168.60.1/24")
    parser.add_argument("--wan-cidr", default="172.31.50.1/24")
    parser.add_argument("--domain", default="atlaso.internal")
    parser.add_argument("--client-a-host", default="")
    parser.add_argument("--client-b-host", default="")
    parser.add_argument("--client-ca-request-interface", default="eth3")
    parser.add_argument("--client-ca-request-cidr", default="192.168.49.20/24")
    parser.add_argument("--client-ca-request-url", default="")
    parser.add_argument("--pxe-test-mode", choices=["linux", "esxi"], default="linux")
    parser.add_argument("--pxe-client-mac", default="")
    parser.add_argument("--pxe-client-ip", default="")
    parser.add_argument("--pxe-installer-iso-path", default="")
    parser.add_argument(
        "--secret-stdin",
        action="store_true",
        help="Read the lifecycle password envelope from standard input instead of argv.",
    )
    parser.set_defaults(esxi_password="")
    parser.add_argument("--esx-storage-test", action="store_true", help="Configure and apply one dual-stack ESX NFS datastore.")
    parser.add_argument("--esx-storage-device-id", default="", help="Exact eligible /dev/disk/by-id identity; required when inventory has multiple blank disks.")
    parser.add_argument("--esx-storage-ipv4-client", default="192.168.50.210/32")
    parser.add_argument("--esx-storage-ipv6-client", default="fd00:50::210/128")
    parser.add_argument("--confirm-esx-storage-format", action="store_true", help="Authorize the selected lifecycle blank disk to be formatted as ext4.")
    parser.add_argument("--ssh-user", default="", help="Compatibility override for both appliance and client SSH users.")
    parser.add_argument("--appliance-ssh-user", default="admin")
    parser.add_argument("--client-ssh-user", default=None)
    parser.add_argument("--ssh-key", default="")
    parser.add_argument("--ssh-password", default="")
    parser.add_argument("--appliance-ssh-password", default="")
    parser.add_argument("--appliance-ssh-host", default="192.168.49.1")
    parser.add_argument("--appliance-ssh-hostkey", default="")
    parser.add_argument("--client-a-hostkey", default="")
    parser.add_argument("--client-b-hostkey", default="")
    parser.add_argument("--vcf-backup-password", default="")
    parser.add_argument("--vcf-depot-password", default="VMware01!Depot")
    parser.add_argument("--vcf-depot-new-password", default="VMware02!Depot")
    parser.add_argument("--allow-dry-run", action="store_true", help="Allow apply units to report dry-run instead of failing.")
    parser.add_argument(
        "--signed-release-repository-url",
        default="",
        help="Run signed release success/rollback coverage against an HTTPS fixture whose preview channel succeeds and development channel fails after database startup.",
    )
    parser.add_argument("--skip-client-checks", action="store_true")
    parser.add_argument("--export-settings-backup", default="", help="Write a settings backup archive after the full lifecycle run passes.")
    parser.add_argument("--restore-settings-backup", default="", help="Restore a settings backup archive before running restored-state checks.")
    parser.add_argument("--certificate-baseline-result", default="", help="Compare restored CA certificate evidence with a previous lifecycle result.json.")
    parser.add_argument("--restored-state-run", action="store_true", help="Run restored-state checks instead of configuring desired state from scratch.")
    parser.add_argument("--routing-wan-only", action="store_true", help="Run only network, routing, NAT, WAN, and client forwarding checks.")
    parser.add_argument("--routing-wan-ca-file", type=Path, help="Public CA copied from the owned routing appliance.")
    parser.add_argument("--same-interface-gateway-only", action="store_true", help="Verify two receipt-bound Atlaso VMs on the same existing NAT network; the controller owns creation and address/SSH identity admission.")
    parser.add_argument("--gateway-client-host", default="")
    parser.add_argument("--gateway-client-hostkey", default="")
    parser.add_argument("--gateway-upstream", default="")
    parser.add_argument("--gateway-probe-ip", default="1.1.1.1")
    parser.add_argument("--gateway-expected-commit", default="")
    parser.add_argument("--time-source-only", action="store_true", help="Verify all clock sources, ingress behavior, controller conflicts, and reboot persistence on one owned VMware appliance.")
    parser.add_argument("--time-source-site-network", default="", help="Host VMware adapter used by the owned time-source fixture.")
    parser.add_argument(
        "--oidc-only",
        action="store_true",
        help="Run only appliance readiness and the deployed OIDC Authorization Code acceptance check.",
    )
    parser.add_argument("--plan-only", action="store_true", help="Write the intended lifecycle plan without changing the appliance.")
    parser.add_argument("--reverse-proxy-only", action="store_true", help="Verify managed proxies on one owned appliance and a host-bound upstream.")
    parser.add_argument("--reverse-proxy-upstream-host", default="")
    parser.add_argument("--reverse-proxy-tls-fixture-directory", default="")
    for option in ("dir", "node", "packages", "browser"):
        parser.add_argument(f"--reverse-proxy-screenshot-{option}", default="")
    args = parser.parse_args(argv)
    if args.client_ssh_user is None:
        args.client_ssh_user = "admin" if args.same_interface_gateway_only else "alpine"
    if args.same_interface_gateway_only and (args.reverse_proxy_only or args.time_source_only or args.oidc_only or args.routing_wan_only or args.restored_state_run or args.restore_settings_backup or args.export_settings_backup or args.signed_release_repository_url):
        parser.error("--same-interface-gateway-only cannot be combined with other lifecycle modes.")
    if args.same_interface_gateway_only and (not args.gateway_client_host or not args.gateway_client_hostkey or not args.appliance_ssh_hostkey or not args.gateway_upstream or re.fullmatch(r"[0-9a-f]{40}", args.gateway_expected_commit) is None):
        parser.error("Same-interface acceptance requires both guest identities, upstream, and the exact source commit.")
    if args.reverse_proxy_only and (args.time_source_only or args.oidc_only or args.routing_wan_only or args.restored_state_run or args.restore_settings_backup or args.export_settings_backup or args.signed_release_repository_url):
        parser.error("--reverse-proxy-only cannot be combined with another lifecycle mode, backup, or signed release scenario.")
    if args.time_source_only and (args.oidc_only or args.routing_wan_only or args.restored_state_run or args.restore_settings_backup or args.export_settings_backup or args.signed_release_repository_url):
        parser.error("--time-source-only cannot be combined with another lifecycle mode, backup, or signed release scenario.")
    if args.oidc_only and (args.routing_wan_only or args.restored_state_run):
        parser.error("--oidc-only cannot be combined with --routing-wan-only or --restored-state-run.")
    if args.routing_wan_only and not args.plan_only:
        if (not args.routing_wan_ca_file or not args.secret_stdin or args.appliance_ssh_user != "root"
                or args.ssh_user or args.allow_dry_run or args.skip_client_checks
                or not all((args.appliance_ssh_host, args.client_a_host, args.client_b_host))
                or len({args.appliance_ssh_host, args.client_a_host, args.client_b_host}) != 3
                or not all(key.startswith("ssh-ed25519 ") for key in (
                    args.appliance_ssh_hostkey, args.client_a_hostkey, args.client_b_hostkey
                ))):
            parser.error("Live Routing/WAN requires the owned CA, three distinct SSH identities, protected credentials, and real Apply.")
    return args


def load_lifecycle_secrets(args: argparse.Namespace, stream: TextIO) -> None:
    """Load the validated lifecycle password envelope from a text stream.

    Args:
        args: Parsed lifecycle arguments to populate.
        stream: Standard-input-compatible text stream containing one JSON object.

    Raises:
        LifecycleError: If the envelope is missing, malformed, or has an invalid schema.
    """
    payload_text = stream.readline(65537)
    if not payload_text or len(payload_text) > 65536:
        raise LifecycleError("Lifecycle secret input is missing or exceeds the size limit.")
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise LifecycleError("Lifecycle secret input is not valid JSON.") from exc

    required_keys = {"password", "appliance_ssh_password", "ssh_password"}
    allowed_keys = required_keys | {"vcf_backup_password", "esxi_password"}
    if (
        not isinstance(payload, dict)
        or not required_keys.issubset(payload)
        or not set(payload).issubset(allowed_keys)
    ):
        raise LifecycleError("Lifecycle secret input does not match the required schema.")
    if any(not isinstance(payload[key], str) or not payload[key] for key in required_keys):
        raise LifecycleError("Lifecycle secret input contains an invalid required password.")
    vcf_backup_password = payload.get("vcf_backup_password", "")
    esxi_password = payload.get("esxi_password", "")
    if not isinstance(vcf_backup_password, str):
        raise LifecycleError("Lifecycle secret input contains an invalid VCF Backup password.")
    if not (args.oidc_only or args.routing_wan_only or args.time_source_only or args.reverse_proxy_only or args.same_interface_gateway_only) and not vcf_backup_password:
        raise LifecycleError("Lifecycle secret input requires a VCF Backup password for the full lifecycle.")
    if not isinstance(esxi_password, str):
        raise LifecycleError("Lifecycle secret input contains an invalid ESXi password.")

    args.password = payload["password"]
    args.appliance_ssh_password = payload["appliance_ssh_password"]
    args.ssh_password = payload["ssh_password"]
    args.vcf_backup_password = vcf_backup_password
    args.esxi_password = esxi_password


class HttpClient:
    """Represent http client.

    Attributes:
        base_url: URL used for base.
        cookie_jar: Cookie jar maintained by this httpclient.
        https_context: Https context maintained by this httpclient.
        opener: Opener maintained by this httpclient.
        bearer_token: Bearer token maintained by this httpclient.
        trusted_ca_pem: Optional CA used to verify HTTPS and preserve trust across sessions.
        strict_origin: Keep every request within the admitted routing appliance origin.
    """
    def __init__(self, base_url: str, *, trusted_ca_pem: str | None = None, strict_origin: bool = False) -> None:
        """Initialize the http client.

        Args:
            base_url: URL used for base.
            trusted_ca_pem: Optional root CA for strict public-listener verification.
            strict_origin: Refuse redirects to another origin and ignore ambient proxies.
        """
        self.base_url = base_url.rstrip("/")
        self.trusted_ca_pem = trusted_ca_pem
        self.strict_origin = strict_origin
        self.cookie_jar = http.cookiejar.CookieJar()
        self.https_context = ssl.create_default_context(cadata=trusted_ca_pem)
        if trusted_ca_pem is None:
            self.https_context.check_hostname = False
            self.https_context.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
            urllib.request.HTTPSHandler(context=self.https_context),
        )
        self.bearer_token = ""

    def remember_base_url(self, url: str) -> None:
        """Handle remember base url.

        Args:
            url: URL contacted or emitted by the operation.
        """
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme and parsed.netloc:
            self.base_url = f"{parsed.scheme}://{parsed.netloc}"

    def request_bytes(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        form: dict[str, Any] | list[tuple[str, Any]] | None = None,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
        timeout: int = 30,
    ) -> tuple[int, bytes, dict[str, str]]:
        """Return request bytes.

        Args:
            method: HTTP or protocol method to invoke.
            path: Filesystem or URL path to read, validate, or update.
            json_body: Json body supplied by the caller.
            form: Form supplied by the caller.
            body: Request or document body to process.
            headers: Headers supplied by the caller.
            follow_redirects: Follow redirects supplied by the caller.
            timeout: Maximum time to wait for completion.

        Raises:
            LifecycleError: If the operation encounters an invalid state.
        """
        url = f"{self.base_url}{path}"
        request_headers = dict(headers or {})
        if self.bearer_token:
            request_headers.setdefault("Authorization", f"Bearer {self.bearer_token}")
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        elif form is not None:
            body = urllib.parse.urlencode(form, doseq=True).encode("utf-8")
            request_headers["Content-Type"] = "application/x-www-form-urlencoded"
        current_method = method
        current_body = body
        current_headers = dict(request_headers)
        opener = no_redirect_opener(self.cookie_jar, self.https_context, direct=self.strict_origin)
        for _attempt in range(6):
            request = urllib.request.Request(url, data=current_body, headers=current_headers, method=current_method)
            try:
                with opener.open(request, timeout=timeout) as response:
                    status = response.status
                    response_body = response.read()
                    response_headers = dict(response.headers.items())
                    final_url = response.geturl()
            except urllib.error.HTTPError as exc:
                status = exc.code
                response_body = exc.read()
                response_headers = dict(exc.headers.items())
                final_url = exc.geturl()
            self.remember_base_url(final_url)
            location = next((value for key, value in response_headers.items() if key.lower() == "location"), "")
            if follow_redirects and status in {301, 302, 303, 307, 308} and location:
                url = urllib.parse.urljoin(final_url, location)
                if self.strict_origin and urllib.parse.urlsplit(url)[:2] != urllib.parse.urlsplit(final_url)[:2]:
                    raise LifecycleError("Routing/WAN HTTPS redirected outside the admitted appliance origin.")
                self.remember_base_url(url)
                if status in {301, 302, 303} and current_method.upper() not in {"GET", "HEAD"}:
                    current_method = "GET"
                    current_body = None
                    current_headers = {
                        key: value
                        for key, value in current_headers.items()
                        if key.lower() not in {"content-type", "content-length"}
                    }
                continue
            return status, response_body, response_headers
        raise LifecycleError(f"{method} {path} exceeded redirect limit")
    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        form: dict[str, Any] | list[tuple[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
        timeout: int = 30,
    ) -> tuple[int, str, dict[str, str]]:
        """Return request.

        Args:
            method: HTTP or protocol method to invoke.
            path: Filesystem or URL path to read, validate, or update.
            json_body: Json body supplied by the caller.
            form: Form supplied by the caller.
            headers: Headers supplied by the caller.
            follow_redirects: Follow redirects supplied by the caller.
            timeout: Maximum time to wait for completion.
        """
        status, body, response_headers = self.request_bytes(
            method,
            path,
            json_body=json_body,
            form=form,
            headers=headers,
            follow_redirects=follow_redirects,
            timeout=timeout,
        )
        return status, body.decode("utf-8", errors="replace"), response_headers

    def multipart_request(
        self,
        method: str,
        path: str,
        *,
        fields: dict[str, str],
        files: dict[str, tuple[str, bytes, str]],
    ) -> tuple[int, str, dict[str, str]]:
        """Return multipart request.

        Args:
            method: HTTP or protocol method to invoke.
            path: Filesystem or URL path to read, validate, or update.
            fields: Fields supplied by the caller.
            files: Files supplied by the caller.
        """
        boundary = f"----AtlasoLifecycle{random.randrange(0, 1_000_000_000):09d}"
        chunks: list[bytes] = []
        for name, value in fields.items():
            chunks.extend(
                [
                    f"--{boundary}\r\n".encode("utf-8"),
                    f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"),
                    value.encode("utf-8"),
                    b"\r\n",
                ]
            )
        for name, (filename, content, content_type) in files.items():
            chunks.extend(
                [
                    f"--{boundary}\r\n".encode("utf-8"),
                    f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode("utf-8"),
                    f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"),
                    content,
                    b"\r\n",
                ]
            )
        chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
        status, body, headers = self.request_bytes(
            method,
            path,
            body=b"".join(chunks),
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        return status, body.decode("utf-8", errors="replace"), headers

    def json_request(self, method: str, path: str, *, json_body: dict[str, Any] | None = None) -> Any:
        """Return json request.

        Args:
            method: HTTP or protocol method to invoke.
            path: Filesystem or URL path to read, validate, or update.
            json_body: Json body supplied by the caller.

        Raises:
            LifecycleError: If the operation encounters an invalid state.
        """
        status, body, _headers = self.request(method, path, json_body=json_body)
        if status >= 400:
            raise LifecycleError(f"{method} {path} failed with HTTP {status}: {body[:500]}")
        return json.loads(body) if body else None


def header_value(headers: dict[str, str], name: str) -> str:
    """Return header value.

    Args:
        headers: Headers consumed by header value.
        name: Stable name identifying the resource or operation.
    """
    return next((value for key, value in headers.items() if key.lower() == name.lower()), "")


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Represent no redirect handler."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]  # urllib's handler override lacks a typed callback protocol.
        """Return redirect request.

        Args:
            req: Req supplied by the caller.
            fp: Fp supplied by the caller.
            code: Code supplied by the caller.
            msg: Msg supplied by the caller.
            headers: Headers supplied by the caller.
            newurl: Newurl supplied by the caller.
        """
        return None


def no_redirect_opener(
    cookie_jar: http.cookiejar.CookieJar, https_context: ssl.SSLContext | None = None, *, direct: bool = False
) -> urllib.request.OpenerDirector:
    """Return no redirect opener.

    Args:
        cookie_jar: Cookie jar consumed by no redirect opener.
        https_context: Https context consumed by no redirect opener.
        direct: Connect directly without inheriting proxy configuration.
    """
    handlers: list[Any] = [urllib.request.HTTPCookieProcessor(cookie_jar), NoRedirectHandler]
    if direct:
        handlers.append(urllib.request.ProxyHandler({}))
    if https_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=https_context))
    return urllib.request.build_opener(*handlers)


def extract_csrf(body: str) -> str:
    """Return extract csrf.

    Args:
        body: Document or response body processed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    patterns = [
        r'name="csrf"\s+value="([^"]+)"',
        r"data-csrf=\"([^\"]+)\"",
    ]
    for pattern in patterns:
        match = re.search(pattern, body)
        if match:
            return html.unescape(match.group(1))
    raise LifecycleError("CSRF token not found in HTML response.")


def summarize_html_response(body: str, *, limit: int = 1200) -> str:
    """Return summarize html response.

    Args:
        body: Document or response body processed by the operation.
        limit: Limit consumed by summarize html response.
    """
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", body)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    anchors = [
        "Resolve validation errors before submitting appliance changes.",
        "Select at least one appliance change to submit.",
        "Appliance apply task failed",
    ]
    for anchor in anchors:
        index = text.find(anchor)
        if index >= 0:
            return text[index : index + limit]
    return text[:limit]


def ssh_username(args: argparse.Namespace, role: str) -> str:
    """Return ssh username.

    Args:
        args: Parsed command-line options consumed by the operation.
        role: Role consumed by SSH username.
    """
    if args.ssh_user:
        return args.ssh_user
    if role == "appliance":
        return args.appliance_ssh_user
    return args.client_ssh_user


def ssh_hostkey(host: str, args: argparse.Namespace, role: str) -> str:
    """Return ssh hostkey.

    Args:
        host: Host consumed by SSH hostkey.
        args: Parsed command-line options consumed by the operation.
        role: Role consumed by SSH hostkey.
    """
    if role == "appliance":
        return args.appliance_ssh_hostkey
    if host == args.client_a_host:
        return args.client_a_hostkey
    if host == args.client_b_host:
        return args.client_b_hostkey
    return ""


def ssh_password(args: argparse.Namespace, role: str) -> str:
    """Return the role-specific SSH password.

    Args:
        args: Parsed command-line options consumed by the operation.
        role: Atlaso role used for authentication.
    """
    if role == "appliance":
        return args.appliance_ssh_password or args.ssh_password
    return args.ssh_password


def appliance_ssh_command(args: argparse.Namespace, command: str) -> str:
    """Return appliance ssh command.

    Args:
        args: Parsed command-line options consumed by the operation.
        command: Command and arguments to execute.
    """
    if ssh_username(args, "appliance") == "root":
        return command
    quoted_command = shell_single_quote(command)
    appliance_password = ssh_password(args, "appliance")
    if appliance_password:
        quoted_password = shell_single_quote(appliance_password)
        return f"printf '%s\\n' {quoted_password} | sudo -S -p '' sh -lc {quoted_command}"
    return f"sudo -n sh -lc {quoted_command}"


def redact_text(value: str, secrets: list[str] | None = None) -> str:
    """Return redact text.

    Args:
        value: Candidate value consumed by redact text.
        secrets: Secrets consumed by redact text.
    """
    redacted = value
    for secret in secrets or []:
        if secret:
            redacted = redacted.replace(secret, "[redacted]")
    return redacted


def redact_sequence(values: list[str], secrets: list[str] | None = None) -> list[str]:
    """Return redact sequence.

    Args:
        values: Candidate values consumed by redact sequence.
        secrets: Secrets consumed by redact sequence.
    """
    return [redact_text(value, secrets) for value in values]


def routing_wan_ssh(
    host: str, args: argparse.Namespace, command: str, *, role: str, secrets: list[str]
) -> dict[str, Any]:
    """Run a bounded routing lab command over the provider-observed SSH key.

    Args:
        host: Owned management address for the selected VM.
        args: Lifecycle identity pins and protected credentials.
        command: Shell command issued by the routing scenario.
        role: Appliance or client credentials and key to select.
        secrets: Values to redact from command evidence and guest output.
    """
    key = ssh_hostkey(host, args, role)
    password = ssh_password(args, role)
    if not key.startswith("ssh-ed25519 ") or not password:
        raise LifecycleError("Routing/WAN SSH admission requires an owned Ed25519 key and protected credential.")
    evidence = {
        "command": redact_sequence(["pinned SSH", host, command], secrets),
        "returncode": 1,
        "stdout": "",
        "stderr": "",
    }
    stdout = bytearray()
    stderr = bytearray()
    deadline = time.monotonic() + 120
    try:
        with pinned_client(host, key) as connection:
            connection.connect(
                host, username=ssh_username(args, role), password=password,
                look_for_keys=False, allow_agent=False, timeout=10, banner_timeout=10, auth_timeout=10,
            )
            transport = connection.get_transport()
            if transport is None:
                raise LifecycleError("Routing/WAN SSH transport was not established.")
            with transport.open_session(timeout=10) as channel:
                channel.settimeout(10)
                channel.exec_command(command)
                channel.shutdown_write()
                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    if channel.recv_ready():
                        stdout.extend(channel.recv(4096))
                    if channel.recv_stderr_ready():
                        stderr.extend(channel.recv_stderr(4096))
                    if len(stdout) + len(stderr) > 1_048_576:
                        raise LifecycleError("Routing/WAN SSH output exceeded the evidence limit.")
                    if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                        evidence["returncode"] = channel.recv_exit_status()
                        break
                    time.sleep(0.02)
    except TimeoutError:
        evidence.update(returncode=124, stderr="Routing/WAN SSH command timed out.")
    except paramiko.BadHostKeyException:
        evidence["stderr"] = "Routing/WAN SSH host key did not match the owned VM."
    except paramiko.AuthenticationException:
        evidence["stderr"] = "Routing/WAN SSH rejected the protected credential after host verification."
    except (OSError, ValueError, paramiko.SSHException):
        evidence["stderr"] = "Routing/WAN SSH failed before a verified command result."
    evidence["stdout"] = redact_text(stdout.decode("utf-8", errors="replace"), secrets)
    if stderr and not evidence["stderr"]:
        evidence["stderr"] = redact_text(stderr.decode("utf-8", errors="replace"), secrets)
    return evidence


def ssh_command(
    host: str,
    args: argparse.Namespace,
    command: str,
    *,
    role: str,
    appliance_as_root: bool = True,
    redact_values: list[str] | None = None,
) -> dict[str, Any]:
    """Return ssh command.

    Args:
        host: Host targeted by the operation.
        args: Parsed command-line arguments.
        command: Command and arguments to execute or validate.
        role: Atlaso role used for authorization.
        appliance_as_root: Appliance as root supplied by the caller.
        redact_values: Redact values supplied by the caller.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if not host:
        raise LifecycleError("SSH host was not provided.")
    user = ssh_username(args, role)
    password = ssh_password(args, role)
    remote_command = appliance_ssh_command(args, command) if role == "appliance" and appliance_as_root else command
    secrets = [password, *(redact_values or [])]
    if getattr(args, "routing_wan_only", False):
        return routing_wan_ssh(host, args, remote_command, role=role, secrets=secrets)
    if password:
        plink_args = ["plink", "-batch", "-ssh", "-pw", password, f"{user}@{host}", remote_command]
        hostkey = ssh_hostkey(host, args, role)
        if hostkey:
            plink_args[3:3] = ["-hostkey", hostkey]
        redacted = ["plink", "-batch", "-ssh"]
        if hostkey:
            redacted.extend(["-hostkey", hostkey])
        redacted.extend(["-pw", "[redacted]", f"{user}@{host}", redact_text(remote_command, secrets)])
        try:
            completed = subprocess.run(plink_args, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=120)
        except subprocess.TimeoutExpired as exc:
            return {
                "command": redacted,
                "returncode": 124,
                "stdout": redact_text(exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""), secrets),
                "stderr": "SSH command timed out after 120 seconds.",
            }
        return {
            "command": redacted,
            "returncode": completed.returncode,
            "stdout": redact_text(completed.stdout, secrets),
            "stderr": redact_text(completed.stderr, secrets),
        }
    ssh_args = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=15"]
    if args.ssh_key:
        ssh_args.extend(["-i", args.ssh_key])
    target = f"{user}@{host}"
    redacted_command = redact_sequence([*ssh_args, target, remote_command], secrets)
    try:
        completed = subprocess.run([*ssh_args, target, remote_command], text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=120)
    except subprocess.TimeoutExpired as exc:
        return {
            "command": redacted_command,
            "returncode": 124,
            "stdout": redact_text(exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""), secrets),
            "stderr": "SSH command timed out after 120 seconds.",
        }
    return {
        "command": redacted_command,
        "returncode": completed.returncode,
        "stdout": redact_text(completed.stdout, secrets),
        "stderr": redact_text(completed.stderr, secrets),
    }


def require_success(result: dict[str, Any], label: str) -> None:
    """Handle require success.

    Args:
        result: Operation result being inspected or returned.
        label: Human-readable label used to identify the result.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if result["returncode"] != 0:
        details = []
        if result.get("stderr"):
            details.append(f"stderr: {result['stderr']}")
        if result.get("stdout"):
            details.append(f"stdout: {result['stdout']}")
        raise LifecycleError(f"{label} failed with exit {result['returncode']}: {' '.join(details) or 'no output'}")


def ssh_until_success(
    host: str,
    args: argparse.Namespace,
    command: str,
    *,
    role: str,
    label: str,
    timeout_seconds: int = 60,
    interval_seconds: int = 5,
) -> dict[str, Any]:
    """Return ssh until success.

    Args:
        host: Host targeted by the operation.
        args: Parsed command-line arguments.
        command: Command and arguments to execute or validate.
        role: Atlaso role used for authorization.
        label: Human-readable label used in validation output.
        timeout_seconds: Maximum time to wait, in seconds.
        interval_seconds: Interval seconds supplied by the caller.
    """
    deadline = time.monotonic() + timeout_seconds
    attempts = 0
    last_result: dict[str, Any] | None = None
    while True:
        attempts += 1
        last_result = ssh_command(host, args, command, role=role)
        if last_result["returncode"] == 0:
            last_result["attempts"] = attempts
            return last_result
        if time.monotonic() >= deadline:
            last_result["attempts"] = attempts
            require_success(last_result, label)
        time.sleep(interval_seconds)


def lifecycle_plan(args: argparse.Namespace) -> dict[str, Any]:
    """Return lifecycle plan.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    if args.same_interface_gateway_only:
        return {"appliance_url": args.appliance_url, "same_interface_gateway_only": True,
                "client_host": args.gateway_client_host, "upstream": args.gateway_upstream,
                "source_commit": args.gateway_expected_commit, "apply_units": ["ntpd", "network", "wan", "firewall"],
                "checks": ["two Atlaso guests with only their NAT interface active", "exclusive fixture clock authority", "client redirect bypass prevention", "same-tuple ingress/egress MAC and TTL evidence", "negative permission control with router internet preserved", "recovery and reboot persistence", "external IP separate from DNS"]}
    if args.reverse_proxy_only:
        return {
            "appliance_url": args.appliance_url,
            "reverse_proxy_only": True,
            "interfaces": {"site": {"name": args.site_interface, "ip_cidr": args.site_cidr, "mode": "access"}},
            "upstream_host": args.reverse_proxy_upstream_host,
            "apply_units": ["network", "firewall", "ca", "appliance_settings", "dnsmasq", "public_services"],
            "checks": ["standard and custom HTTP and HTTPS publication", "trusted listener certificate", "preserve and strip mappings", "normalized forwarding headers", "upstream authentication challenge", "WebSocket upgrade and frame exchange", "HTTPS upstream CA and exact-leaf trust", "rejected leaf and insecure degradation", "reserved paths and exact Host", "standard and custom HTTPS redirects", "duplicate hostname rejection", "cached health response", "safe Apply during upstream outage and recovery", "audited reboot and runtime persistence"],
            "client_checks_enabled": False,
        }
    if args.time_source_only:
        return {
            "appliance_url": args.appliance_url,
            "time_source_only": True,
            "interfaces": {"site": {"name": args.site_interface, "ip_cidr": args.site_cidr, "mode": "access"}},
            "apply_units": ["network", "firewall", "ntpd"],
            "checks": ["NTP client synchronization and verified ingress refusal", "exclusive VMware host clock synchronization", "NTP server replies and remembered clock source", "controller conflict diagnostics", "VMware Tools restart and reboot persistence"],
            "client_checks_enabled": False,
        }
    vlan_name = f"{args.trunk_interface}.{args.vlan_id}"
    oidc_check = (
        "OIDC Authorization Code, explicit Local selection, client-specific "
        "local-role group mapping, scope-filtered claims, PKCE S256, signed "
        "browser session, five-minute RS256 tokens, UserInfo revalidation, "
        "replay rejection, and exact logout redirect"
    )
    checks = (
        ["appliance health", "addressed OIDC access listener and applied managed certificate", oidc_check]
        if args.oidc_only
        else [
            "appliance health",
            "1280x800 framebuffer and 50-row by 160-column tty1 console geometry",
            "interface and VLAN desired state",
            "DNS and DHCP desired state",
            "firewall, routing, NAT, and WAN desired state with explicit route-role deny override and restoration",
            "CA desired state, root certificate download, atomic generated certificate request with explicit SAN verification, client CSR request, issued certificate download, and client-side verification",
            "NTPsec desired state, NTS upstream and server mode, ntpq health, UDP/123 compatibility, and Alpine chrony-nts authenticated synchronization",
            "vSphere Key Provider desired state, DNS/firewall apply, KMIP service, and TLS client-certificate probe",
            "Managed LDAP desired state, two isolated organization suffixes, duplicate uid support, nested groups, configurable LDAP/LDAPS listeners, management-interface exclusion, and CA hostname verification",
            "VCF Backup desired state, local user sync, SFTP listener, and client probe",
            "VCF Offline Depot browser login, curl/wget Basic auth, and Local Users password rotation",
            "ESXi PXE desired state, DHCP boot options, TFTP artifacts, and PXE VM smoke",
            "ESX NFS 3 and 4.1 desired state, blank-disk initialization, equal IPv4/IPv6 DNS targets, exports, sockets, firewall rules, and persistence evidence",
            "passwordless admin web terminal on management and one selected extra interface",
            oidc_check,
            "client DNS/DHCP/routing probes",
            "optional signed release preview upgrade plus deliberately broken development rollback with database identity verification",
        ]
    )
    return {
        "appliance_url": args.appliance_url,
        "interfaces": {
            "site": {"name": args.site_interface, "ip_cidr": args.site_cidr, "ipv6_cidr": args.site_ipv6_cidr, "mode": "access"},
            "trunk": {"name": args.trunk_interface, "mode": "trunk"},
            "vlan": {"name": vlan_name, "parent": args.trunk_interface, "vlan_id": args.vlan_id, "ip_cidr": args.vlan_cidr},
            "wan": {"name": args.wan_interface, "ip_cidr": args.wan_cidr, "mode": "access"},
            "client_ca_request": {
                "name": args.client_ca_request_interface,
                "ip_cidr": args.client_ca_request_cidr,
                "url": args.client_ca_request_url or args.appliance_url,
            },
        },
        "apply_units": (["network", "firewall", "ca", "public_services"] if args.oidc_only else ["local_users", "network", "firewall", "wan", "dnsmasq", "esxi_pxe", "esx_storage", "ca", "ntpd", "kms", "ldap", "appliance_settings", "vcf_backups", "vcf_offline_depot", "public_services"]),
        "esx_storage": {
            "enabled": bool(args.esx_storage_test),
            "device_id": args.esx_storage_device_id,
            "ipv4_client": args.esx_storage_ipv4_client,
            "ipv6_client": args.esx_storage_ipv6_client,
            "format_authorized": bool(args.confirm_esx_storage_format),
        },
        "pxe_boot": {
            "enabled": bool(args.pxe_client_mac),
            "mode": args.pxe_test_mode,
            "client_mac": args.pxe_client_mac,
            "client_ip": pxe_client_ip(args) if args.pxe_client_mac else "",
            "installer_iso_path": args.pxe_installer_iso_path if args.pxe_test_mode == "esxi" else "",
        },
        "checks": checks,
        "client_checks_enabled": not args.skip_client_checks,
        "routing_wan_only": bool(args.routing_wan_only),
        "oidc_only": bool(args.oidc_only),
        "settings_backup_export": bool(args.export_settings_backup),
        "settings_backup_restore": bool(args.restore_settings_backup),
        "certificate_baseline_check": bool(args.certificate_baseline_result),
        "signed_release_update_check": bool(args.signed_release_repository_url),
    }


def api_login(client: HttpClient, args: argparse.Namespace) -> str:
    """Return api login.

    Args:
        client: Client consumed by API login.
        args: Parsed command-line options consumed by the operation.
    """
    path = f"/api/v1/auth/login?{urllib.parse.urlencode({'username': args.username, 'password': args.password})}"
    payload = {"name": "virtualization lifecycle interop", "scopes": ALL_SCOPES}
    token = client.json_request("POST", path, json_body=payload)["raw_token"]
    client.bearer_token = token
    return token


def ui_login(client: HttpClient, args: argparse.Namespace) -> str:
    """Return ui login.

    Args:
        client: Client consumed by UI login.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/login")
    if status >= 400:
        raise LifecycleError(f"GET /login failed with HTTP {status}")
    csrf = extract_csrf(body)
    status, body, _headers = client.request(
        "POST",
        "/login",
        form={"username": args.username, "password": args.password, "csrf": csrf},
        follow_redirects=False,
    )
    if status not in {303, 302}:
        raise LifecycleError(f"UI login failed with HTTP {status}: {body[:500]}")
    return csrf


def authenticated_ui_client(client: HttpClient, args: argparse.Namespace) -> HttpClient:
    """Return authenticated ui client.

    Args:
        client: Client consumed by authenticated UI client.
        args: Parsed command-line options consumed by the operation.
    """
    fresh_client = (
        HttpClient(client.base_url, trusted_ca_pem=client.trusted_ca_pem, strict_origin=True)
        if getattr(args, "routing_wan_only", False)
        else HttpClient(client.base_url)
    )
    api_login(fresh_client, args)
    ui_login(fresh_client, args)
    return fresh_client


def reauthenticate_after_restore(client: HttpClient, args: argparse.Namespace) -> dict[str, str]:
    """Replace browser and API credentials invalidated by settings restore.

    Args:
        client: Active lifecycle HTTP client.
        args: Lifecycle command arguments.
    """
    client.cookie_jar.clear()
    client.bearer_token = ""
    api_login(client, args)
    ui_login(client, args)
    return {"api": "authenticated", "browser": "authenticated"}


def authentication_lifetime_policy_check(
    client: HttpClient, args: argparse.Namespace
) -> dict[str, Any]:
    """Verify immediate authentication policy and token issuance on the deployed appliance.

    Args:
        client: Lifecycle client used to reach the appliance.
        args: Parsed lifecycle credentials and endpoint options.

    Returns:
        Sanitized policy and expiration evidence without bearer-token material.

    Raises:
        LifecycleError: If the deployed policy or issuance boundary disagrees with the contract.
    """
    policy_client = authenticated_ui_client(client, args)
    original = policy_client.json_request("GET", "/api/v1/settings")
    status, settings_page, _headers = policy_client.request("GET", "/settings")
    if status >= 400:
        raise LifecycleError(f"Authentication lifetime settings page failed with HTTP {status}.")
    csrf = extract_csrf(settings_page)

    def save_policy(idle_minutes: int, token_days: int) -> None:
        """Persist the requested authentication-lifetime policy.

        Args:
            idle_minutes: Browser inactivity timeout in minutes.
            token_days: Maximum API-token lifetime in days.
        """
        save_status, save_body, _save_headers = policy_client.request(
            "POST",
            "/settings/authentication-lifetimes",
            form={
                "browser_session_idle_timeout_minutes": idle_minutes,
                "api_token_max_lifetime_days": token_days,
                "csrf": csrf,
            },
            headers={"X-Atlaso-Autosave": "1"},
        )
        if save_status >= 400:
            raise LifecycleError(
                f"Authentication lifetime policy save failed with HTTP {save_status}: {save_body[:500]}"
            )

    try:
        save_policy(5, 7)
        persisted = policy_client.json_request("GET", "/api/v1/settings")
        if persisted.get("browser_session_idle_timeout_minutes") != 5:
            raise LifecycleError("Deployed browser inactivity policy did not persist immediately.")
        if persisted.get("api_token_max_lifetime_days") != 7:
            raise LifecycleError("Deployed API-token lifetime policy did not persist immediately.")

        issuance_client = HttpClient(client.base_url)
        login_path = (
            "/api/v1/auth/login?"
            + urllib.parse.urlencode(
                {"username": args.username, "password": args.password}
            )
        )
        created = issuance_client.json_request(
            "POST",
            login_path,
            json_body={
                "name": "authentication lifetime lifecycle",
                "scopes": ["read:dashboard"],
            },
        )
        issued_at = datetime.fromisoformat(created["token"]["created_at"])
        expires_at = datetime.fromisoformat(created["token"]["expires_at"])
        if issued_at.tzinfo is None:
            issued_at = issued_at.replace(tzinfo=timezone.utc)
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        lifetime = expires_at - issued_at
        if not timedelta(days=7) <= lifetime <= timedelta(days=7, seconds=1):
            raise LifecycleError("Omitted API-token expiry did not use the deployed seven-day policy.")

        too_late = (issued_at + timedelta(days=8)).isoformat()
        rejected_status, rejected_body, _rejected_headers = issuance_client.request(
            "POST",
            login_path,
            json_body={
                "name": "authentication lifetime rejection lifecycle",
                "scopes": ["read:dashboard"],
                "expires_at": too_late,
            },
        )
        if rejected_status != 422 or "configured maximum lifetime of 7 days" not in rejected_body:
            raise LifecycleError("Deployed token issuance did not reject an expiry beyond policy.")
        return {
            "browser_session_idle_timeout_minutes": 5,
            "api_token_max_lifetime_days": 7,
            "issued_lifetime_seconds": round(lifetime.total_seconds()),
            "excess_expiry_status": rejected_status,
        }
    finally:
        save_policy(
            int(original["browser_session_idle_timeout_minutes"]),
            int(original["api_token_max_lifetime_days"]),
        )


def configure_network(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update network.

    Args:
        client: Client consumed by configure network.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure network result.
    """
    evidence: dict[str, Any] = {}
    evidence["refresh"] = client.json_request("POST", "/api/v1/interfaces/refresh")
    if "." in args.site_interface:
        site_parent, site_vlan_raw = args.site_interface.split(".", 1)
        client.json_request(
            "PATCH",
            f"/api/v1/interfaces/physical/{site_parent}",
            json_body={"admin_state": "up", "mode": "trunk", "role": "unused", "ip_cidr": "", "ipv6_enabled": False, "ipv6_cidr": ""},
        )
        ensure_vlan(
            client,
            parent_interface=site_parent,
            vlan_id=int(site_vlan_raw),
            ip_cidr=args.site_cidr,
            ipv6_cidr=args.site_ipv6_cidr,
            role="access",
        )
        evidence["site_vlan"] = args.site_interface
    else:
        client.json_request(
            "PATCH",
            f"/api/v1/interfaces/physical/{args.site_interface}",
            json_body={"admin_state": "up", "mode": "access", "role": "access", "ip_cidr": args.site_cidr, "ipv6_enabled": True, "ipv6_cidr": args.site_ipv6_cidr},
        )
    client.json_request(
        "PATCH",
        f"/api/v1/interfaces/physical/{args.trunk_interface}",
        json_body={"admin_state": "up", "mode": "trunk", "role": "unused", "ip_cidr": ""},
    )
    client.json_request(
        "PATCH",
        f"/api/v1/interfaces/physical/{args.wan_interface}",
        json_body={"admin_state": "up", "mode": "access", "role": "route", "ip_cidr": args.wan_cidr},
    )
    evidence["vlan"] = ensure_vlan(
        client,
        parent_interface=args.trunk_interface,
        vlan_id=args.vlan_id,
        ip_cidr=args.vlan_cidr,
        role="route",
    )
    return evidence


def ensure_vlan(client: HttpClient, *, parent_interface: str, vlan_id: int, ip_cidr: str, role: str, ipv6_cidr: str = "") -> dict[str, Any]:
    """Ensure vlan.

    Args:
        client: Client used to invoke the external or application interface.
        parent_interface: Parent interface supplied by the caller.
        vlan_id: Identifier of the vlan.
        ip_cidr: Ip cidr supplied by the caller.
        role: Atlaso role used for authorization.
        ipv6_cidr: IPv6 network or address in CIDR notation.

    Returns:
        The ensure vlan result.
    """
    existing_vlans = client.json_request("GET", "/api/v1/vlans")
    vlan_name = f"{parent_interface}.{vlan_id}"
    existing = next((row for row in existing_vlans if row.get("name") == vlan_name), None)
    payload = {
        "parent_interface": parent_interface,
        "vlan_id": vlan_id,
        "ip_cidr": ip_cidr,
        "ipv6_cidr": ipv6_cidr,
        "mtu": 1500,
        "role": role,
        "enabled": True,
    }
    if existing:
        return client.json_request("PATCH", f"/api/v1/vlans/{existing['id']}", json_body=payload)
    return client.json_request("POST", "/api/v1/vlans", json_body=payload)


def configure_dns_dhcp(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update dns dhcp.

    Args:
        client: Client consumed by configure DNS dhcp.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure dns dhcp result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    site = ip_interface(args.site_cidr)
    site_ip = str(site.ip)
    site_ipv6 = str(ip_interface(args.site_ipv6_cidr).ip)
    site_network = site.network
    hosts = list(site_network.hosts())
    if len(hosts) < 181:
        raise LifecycleError(f"Site network {site_network} is too small for the default lifecycle DHCP pool.")
    range_start = str(hosts[99])
    range_end = str(hosts[179])
    client.json_request(
        "PATCH",
        "/api/v1/dns/settings",
        json_body={
            "enabled": True,
            "listen_interface": args.site_interface,
            "listen_address": f"{site_ip}\n{site_ipv6}",
            "domain": args.domain,
            "upstream_servers": ["1.1.1.1", "9.9.9.9"],
            "conditional_forwarders": [],
            "cache_size": 1000,
            "expand_hosts": True,
            "authoritative": True,
            "authoritative_server": f"ns1.{args.domain}",
            "authoritative_contact": f"hostmaster.{args.domain}",
            "authoritative_ttl": 3600,
            "authoritative_refresh": 1200,
            "authoritative_retry": 180,
            "authoritative_expire": 1209600,
        },
    )
    records = client.json_request("GET", "/api/v1/dns/records")
    record_payload = {
        "hostname": f"interop-appliance.{args.domain}",
        "record_type": "A",
        "address": site_ip,
        "description": "Virtualization lifecycle interop record",
        "enabled": True,
    }
    existing_record = next((row for row in records if row.get("hostname") == record_payload["hostname"]), None)
    if existing_record:
        record = client.json_request("PATCH", f"/api/v1/dns/records/{existing_record['id']}", json_body=record_payload)
    else:
        record = client.json_request("POST", "/api/v1/dns/records", json_body=record_payload)

    client.json_request(
        "PATCH",
        "/api/v1/dhcp/settings",
        json_body={
            "enabled": True,
            "interface_name": args.site_interface,
            "site_address": site_ip,
            "prefix_length": site.network.prefixlen,
            "range_start": range_start,
            "range_end": range_end,
            "lease_time": "1h",
            "domain_name": args.domain,
            "dns_server": site_ip,
            "authoritative": True,
        },
    )
    scopes = client.json_request("GET", "/api/v1/dhcp/scopes")
    scope_payload = {
        "name": "Lifecycle SiteA",
        "address_family": "ipv4",
        "interface_name": args.site_interface,
        "site_address": site_ip,
        "prefix_length": site.network.prefixlen,
        "range_expression": f"{range_start}-{range_end}",
        "lease_time": "1h",
        "domain_name": args.domain,
        "dns_server": site_ip,
        "ntp_server": "",
        "enabled": True,
        "description": "Virtualization lifecycle interop scope",
    }
    existing_scope = next((row for row in scopes if row.get("name") == scope_payload["name"]), None)
    if existing_scope:
        scope = client.json_request("PATCH", f"/api/v1/dhcp/scopes/{existing_scope['id']}", json_body=scope_payload)
    else:
        scope = client.json_request("POST", "/api/v1/dhcp/scopes", json_body=scope_payload)
    return {"record": record, "scope": scope}


def configure_esxi_pxe(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update esxi pxe.

    Args:
        client: Client consumed by configure ESXi PXE.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure esxi pxe result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if not args.pxe_client_mac:
        return {"enabled": False, "reason": "No PXE client MAC was supplied."}

    site_ip = str(ip_interface(args.site_cidr).ip)
    hostname = f"esxi-pxe.{args.domain}".strip(".").lower()
    scopes = client.json_request("GET", "/api/v1/dhcp/scopes")
    site_scope = next(
        (
            row
            for row in scopes
            if row.get("name") == "Lifecycle SiteA"
            or (row.get("interface_name") == args.site_interface and row.get("site_address") == site_ip)
        ),
        None,
    )
    if not site_scope or not site_scope.get("id"):
        raise LifecycleError("ESXi PXE setup requires the Lifecycle SiteA DHCP scope to exist before PXE boot settings are saved.")
    status, body, _headers = client.request("GET", "/esxi-pxe")
    if status >= 400:
        raise LifecycleError(f"GET /esxi-pxe failed with HTTP {status}")
    csrf = extract_csrf(body)
    form: list[tuple[str, Any]] = [
        ("enabled", "on"),
        ("hostname", hostname),
        ("dhcp_scope_id", str(site_scope["id"])),
        ("dhcp_scope_ids", str(site_scope["id"])),
        ("listen_interfaces_present", "1"),
        ("listen_interfaces", args.site_interface),
        ("listen_addresses_present", "1"),
        ("listen_addresses", site_ip),
        ("tftp_root", "/var/lib/atlaso/pxe/tftp"),
        ("http_port", "8080"),
        ("bios_bootfile", "undionly.kpxe"),
        ("uefi_bootfile", "snponly.efi"),
        ("native_uefi_http_enabled", "on"),
        ("native_uefi_http_url", f"http://{site_ip}:8080/pxe/esxi/mboot.efi"),
        ("csrf", csrf),
    ]
    status, response_body, _headers = client.request(
        "POST",
        "/esxi-pxe/boot-settings",
        form=form,
        headers={"X-Atlaso-Autosave": "1"},
    )
    if status >= 400:
        raise LifecycleError(f"ESXi PXE boot settings update failed with HTTP {status}: {response_body[:500]}")
    settings_payload = json.loads(response_body)
    if settings_payload.get("validation_errors"):
        raise LifecycleError(f"ESXi PXE desired state is invalid: {settings_payload.get('validation_errors')}")

    kickstart_id = None
    if args.pxe_test_mode == "esxi":
        if not args.pxe_installer_iso_path:
            raise LifecycleError("--pxe-installer-iso-path is required when --pxe-test-mode esxi is used.")
        vault_marker = ensure_lifecycle_esxi_vault_secret(client, args.esxi_password)
        kickstart = ensure_lifecycle_esxi_kickstart(client, vault_marker)
        kickstart_id = kickstart["id"]

    host_payload = {
        "hostname": f"pxe-client.{args.domain}",
        "mac_address": args.pxe_client_mac.strip().lower(),
        "ip_address": pxe_client_ip(args) if args.pxe_test_mode == "esxi" else "",
        "kickstart_id": kickstart_id,
        "installer_iso_path": args.pxe_installer_iso_path if args.pxe_test_mode == "esxi" else "",
        "variables": {},
        "enabled": True,
    }
    existing_hosts = client.json_request("GET", "/api/v1/esxi-pxe/hosts")
    existing_host = next((row for row in existing_hosts if row.get("mac_address", "").lower() == host_payload["mac_address"]), None)
    if existing_host:
        host = client.json_request("PUT", f"/api/v1/esxi-pxe/hosts/{existing_host['id']}", json_body=host_payload)
    else:
        host = client.json_request("POST", "/api/v1/esxi-pxe/hosts", json_body=host_payload)

    reservations = client.json_request("GET", "/api/v1/dhcp/reservations")
    reservation = next(
        (
            row
            for row in reservations
            if str(row.get("mac_address", "")).lower() == host_payload["mac_address"]
            and str(row.get("ip_address", "")) == host_payload["ip_address"]
            and row.get("enabled") is True
        ),
        None,
    )
    if args.pxe_test_mode == "esxi" and not reservation:
        raise LifecycleError(
            f"ESXi PXE host {host_payload['mac_address']} did not create an enabled DHCP reservation for {host_payload['ip_address']}."
        )
    menu_status, menu_body, menu_headers = client.request(
        "GET",
        f"/pxe/boot.ipxe?{urllib.parse.urlencode({'mac': args.pxe_client_mac, 'firmware': 'efi'})}",
    )
    if menu_status >= 400:
        raise LifecycleError(f"Network Boot menu failed with HTTP {menu_status}.")
    expected_default = "esxi_assigned" if args.pxe_test_mode == "esxi" else "inventory"
    if f"choose --timeout 10000 --default {expected_default}" not in menu_body:
        raise LifecycleError(
            f"Network Boot menu did not select expected {expected_default} timed default."
        )
    if "no-store" not in str(menu_headers.get("Cache-Control") or "").lower():
        raise LifecycleError("Network Boot menu response is cacheable.")

    return {
        "enabled": True,
        "mode": args.pxe_test_mode,
        "hostname": hostname,
        "dhcp_scope_id": site_scope["id"],
        "dhcp_scope_name": site_scope.get("name"),
        "listen_interface": args.site_interface,
        "listen_address": site_ip,
        "client_mac": host_payload["mac_address"],
        "client_ip": host_payload["ip_address"],
        "kickstart_id": kickstart_id,
        "installer_iso_path": host_payload["installer_iso_path"],
        "host_id": host.get("id"),
        "menu_default": expected_default,
        "dhcp_reservation_id": reservation.get("id") if reservation else None,
        "dns_record_action": settings_payload.get("dns_record_action"),
    }


LIFECYCLE_ESXI_VAULT_NAME = "Lifecycle ESXi"
LIFECYCLE_ESXI_VAULT_KEY = "esx.lifecycle.root"
LIFECYCLE_ESXI_VAULT_MARKER = "vault.lifecycle_esxi.esx.lifecycle.root.password"


def _lifecycle_vault_marker_name(value: str) -> str:
    """Return the canonical marker segment for a lifecycle vault display name.

    Args:
        value: Vault display name from the canonical inventory.

    Returns:
        Normalized marker segment using the appliance vault contract.
    """
    marker = re.sub(r"[^a-z0-9_]+", "_", value.strip().lower()).strip("_")
    if marker and marker[0].isdigit():
        marker = f"vault_{marker}"
    return marker


def lifecycle_esxi_kickstart_content(vault_marker: str = LIFECYCLE_ESXI_VAULT_MARKER) -> str:
    """Return lifecycle ESXi kickstart content using a protected vault marker.

    Args:
        vault_marker: Dynamic vault marker resolved only for the requested PXE boot.

    Returns:
        Rendered ESXi kickstart content.

    Raises:
        LifecycleError: If the marker is not the dedicated lifecycle ESXi vault marker.
    """
    if vault_marker != LIFECYCLE_ESXI_VAULT_MARKER:
        raise LifecycleError("The lifecycle ESXi vault marker is invalid.")
    return f"""#
# Atlaso lifecycle ESXi scripted install.
vmaccepteula
rootpw {{{{{vault_marker}}}}}
install --firstdisk --overwritevmfs
network --bootproto=dhcp --device=vmnic0 --hostname=pxe-client.atlaso.internal
reboot

%firstboot --interpreter=busybox
vim-cmd hostsvc/enable_ssh
vim-cmd hostsvc/start_ssh
esxcli network firewall ruleset set -e true -r sshServer
"""


def _lifecycle_esxi_vault_inventory(body: str) -> tuple[int | None, list[dict[str, Any]]]:
    """Return the dedicated lifecycle vault identifier and redacted entry metadata.

    Args:
        body: Canonical Vaults page HTML.

    Returns:
        Vault identifier and its redacted entry metadata, when present.
    """
    matching_vault_ids = []
    for identifier, name in re.findall(
        r'data-vault-id="(\d+)"\s+data-vault-name="([^"]+)"', body
    ):
        if _lifecycle_vault_marker_name(html.unescape(name)) == "lifecycle_esxi":
            matching_vault_ids.append(int(identifier))
    if len(matching_vault_ids) > 1:
        raise LifecycleError("Lifecycle ESXi vault marker name is ambiguous.")
    if not matching_vault_ids:
        return None, []
    vault_id = matching_vault_ids[0]
    match = re.search(
        rf'<script type="application/json" id="vault-entries-data-{vault_id}">(.*?)</script>',
        body,
        flags=re.DOTALL,
    )
    if match is None:
        return vault_id, []
    entries = json.loads(html.unescape(match.group(1)))
    return vault_id, entries if isinstance(entries, list) else []


def ensure_lifecycle_esxi_vault_secret(client: HttpClient, esxi_password: str) -> str:
    """Encrypt the lifecycle ESXi password in Atlaso's existing vault.

    Args:
        client: Authenticated lifecycle client with an administrator session.
        esxi_password: ESXi root password received through standard input.

    Returns:
        Non-secret dynamic Kickstart vault marker.

    Raises:
        LifecycleError: If the password or vault operation is invalid.
    """
    if not esxi_password or any(character.isspace() for character in esxi_password):
        raise LifecycleError("The ESXi password must be non-empty and contain no whitespace.")
    status, body, _headers = client.request("GET", "/ui/management/vaults")
    if status >= 400:
        raise LifecycleError(f"Vault inventory failed with HTTP {status}.")
    csrf = extract_csrf(body)
    vault_id, entries = _lifecycle_esxi_vault_inventory(body)
    if vault_id is None:
        status, _response_body, headers = client.request(
            "POST",
            "/ui/management/vaults",
            form={
                "csrf": csrf,
                "name": LIFECYCLE_ESXI_VAULT_NAME,
                "description": "Encrypted credential for the VMware lifecycle ESXi PXE probe.",
            },
            follow_redirects=False,
        )
        if status != 303:
            raise LifecycleError(f"Lifecycle ESXi vault creation failed with HTTP {status}.")
        location = header_value(headers, "Location")
        match = re.search(r"vault-panel-(\d+)", location)
        if match is None:
            raise LifecycleError("Lifecycle ESXi vault creation returned no vault identity.")
        vault_id = int(match.group(1))
        status, body, _headers = client.request("GET", "/ui/management/vaults")
        if status >= 400:
            raise LifecycleError(f"Vault inventory refresh failed with HTTP {status}.")
        csrf = extract_csrf(body)
        _resolved_vault_id, entries = _lifecycle_esxi_vault_inventory(body)

    existing = next(
        (entry for entry in entries if entry.get("key") == LIFECYCLE_ESXI_VAULT_KEY),
        None,
    )
    path = f"/ui/management/vaults/{vault_id}/entries"
    if existing is not None:
        path += f"/{int(existing['id'])}/edit"
    status, _response_body, _headers = client.request(
        "POST",
        path,
        form={
            "csrf": csrf,
            "key": LIFECYCLE_ESXI_VAULT_KEY,
            "value": esxi_password,
            "description": "VMware lifecycle ESXi PXE root password.",
            "username": "root",
            "resource_name": "lifecycle-esxi",
            "uris_json": "[]",
        },
        follow_redirects=False,
    )
    if status != 303:
        raise LifecycleError(f"Lifecycle ESXi vault update failed with HTTP {status}.")
    return LIFECYCLE_ESXI_VAULT_MARKER


def ensure_lifecycle_esxi_kickstart(client: HttpClient, vault_marker: str) -> dict[str, Any]:
    """Ensure lifecycle esxi kickstart.

    Args:
        client: Client consumed by ensure lifecycle ESXi kickstart.
        vault_marker: Protected marker resolved dynamically during the PXE request.


    Returns:
        The ensure lifecycle esxi kickstart result.
    """
    name = "Lifecycle ESXi install"
    payload = {
        "name": name,
        "description": "Created by the Atlaso lifecycle ESXi PXE install check.",
        "content": lifecycle_esxi_kickstart_content(vault_marker),
        "enabled": True,
    }
    kickstarts = client.json_request("GET", "/api/v1/esxi-pxe/kickstarts")
    existing = next((row for row in kickstarts if row.get("name") == name), None)
    if existing:
        return client.json_request("PUT", f"/api/v1/esxi-pxe/kickstarts/{existing['id']}", json_body=payload)
    return client.json_request("POST", "/api/v1/esxi-pxe/kickstarts", json_body=payload)


def configure_firewall(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update firewall.

    Args:
        client: Client consumed by configure firewall.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure firewall result.
    """
    return client.json_request(
        "PATCH",
        "/api/v1/firewall/settings",
        json_body={
            "enabled": True,
            "default_input_policy": "drop",
            "default_forward_policy": "drop",
            "default_output_policy": "accept",
            "allow_established": True,
            "allow_loopback": True,
            "allow_icmp": True,
            "log_dropped": False,
        },
    )


def configure_wan_policy(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update wan policy.

    Args:
        client: Client consumed by configure WAN policy.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure wan policy result.
    """
    policies = client.json_request("GET", "/api/v1/wan/policies")
    policy_payload = wan_policy_payload(packet_loss_percent=0.0)
    existing_policy = next((row for row in policies if row.get("name") == policy_payload["name"]), None)
    if existing_policy:
        return client.json_request("PATCH", f"/api/v1/wan/policies/{existing_policy['id']}", json_body=policy_payload)
    return client.json_request("POST", "/api/v1/wan/policies", json_body=policy_payload)


def configure_routes_nat(client: HttpClient, args: argparse.Namespace, policy: dict[str, Any] | None = None) -> dict[str, Any]:
    """Update routes nat.

    Args:
        client: Client consumed by configure routes nat.
        args: Parsed command-line options consumed by the operation.
        policy: Policy consumed by configure routes nat.


    Returns:
        The configure routes nat result.
    """
    site_source = str(ip_interface(args.site_cidr).network)
    wan_network = str(ip_interface(args.wan_cidr).network)
    policy = policy or configure_wan_policy(client, args)
    route_payload = {
        "destination_cidr": wan_network,
        "gateway": None,
        "interface_name": args.wan_interface,
        "metric": 100,
        "enabled": True,
        "wan_policy_id": policy["id"],
        "wan_mode": "interface",
    }
    routes = client.json_request("GET", "/api/v1/routes")
    existing_route = next(
        (
            row
            for row in routes
            if row.get("destination_cidr") == route_payload["destination_cidr"]
            and row.get("interface_name") == route_payload["interface_name"]
        ),
        None,
    )
    if existing_route:
        route = client.json_request("PATCH", f"/api/v1/routes/{existing_route['id']}", json_body=route_payload)
    else:
        route = client.json_request("POST", "/api/v1/routes", json_body=route_payload)
    nat_payload = {
        "name": "Lifecycle SiteA outbound WAN",
        "inbound_interfaces": [args.site_interface],
        "enabled": True,
        "source": site_source,
        "outbound_interface": args.wan_interface,
        "masquerade": True,
        "priority": 100,
        "description": "Virtualization lifecycle interop NAT",
    }
    nat_rules = client.json_request("GET", "/api/v1/nat/rules")
    existing_nat = next((row for row in nat_rules if row.get("name") == nat_payload["name"]), None)
    if existing_nat:
        nat = client.json_request("PATCH", f"/api/v1/nat/rules/{existing_nat['id']}", json_body=nat_payload)
    else:
        nat = client.json_request("POST", "/api/v1/nat/rules", json_body=nat_payload)
    return {"route": route, "nat": nat}


def routing_rule_form_payload(args: argparse.Namespace) -> dict[str, str]:
    """Return routing rule form payload.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    return {
        "name": "Lifecycle SiteA to WAN",
        "source_interface": args.site_interface,
        "destination_interface": args.wan_interface,
        "priority": "100",
        "description": "Lifecycle explicit access-network routing permission.",
        "enabled": "on",
    }


def configure_routing_permissions(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update routing permissions.

    Args:
        client: Client consumed by configure routing permissions.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure routing permissions result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/routes-wan")
    if status >= 400:
        raise LifecycleError(f"GET /routes-wan failed with HTTP {status}")
    csrf = extract_csrf(body)
    forward = routing_rule_form_payload(args)
    reverse = {
        **forward,
        "name": "Lifecycle WAN to SiteA",
        "source_interface": args.wan_interface,
        "destination_interface": args.site_interface,
        "description": "Lifecycle explicit return-path routing permission.",
    }
    # Permissions are directed: automatic Access isolation also covers replies.
    # Review both directions explicitly rather than bypassing the reverse deny.
    results = []
    for payload in (forward, reverse):
        status, response_body, headers = client.request(
            "POST",
            "/routes-wan/routing-rules",
            form={**payload, "csrf": csrf},
            follow_redirects=False,
        )
        exists = status == 409 or "already exists" in response_body.lower()
        if status >= 400 and not exists:
            raise LifecycleError(f"Routing permission setup failed with HTTP {status}: {response_body[:500]}")
        results.append({
            "created_or_updated": not exists,
            "routing_rule": payload,
            "location": header_value(headers, "Location"),
        })
    return {**results[0], "return_permission": results[1]}


def configure_routing_wan_settings(client: HttpClient) -> dict[str, Any]:
    """Enable global routing and WAN features required by the lifecycle.

    Args:
        client: Client consumed by the settings update.

    Returns:
        The enabled Routes/WAN settings.
    """
    return client.json_request(
        "PUT", "/api/v1/routes-wan/settings",
        json_body={"routing_enabled": True, "nat_enabled": True, "wan_simulation_enabled": True},
    )


def configure_firewall_wan(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update firewall wan.

    Args:
        client: Client consumed by configure firewall WAN.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure firewall wan result.
    """
    settings = configure_routing_wan_settings(client)
    firewall = configure_firewall(client, args)
    policy = configure_wan_policy(client, args)
    routes_nat = configure_routes_nat(client, args, policy)
    routing = configure_routing_permissions(client, args)
    return {"settings": settings, "firewall": firewall, "wan_policy": policy, **routes_nat, "routing": routing}


def wan_policy_payload(*, packet_loss_percent: float) -> dict[str, Any]:
    """Return wan policy payload.

    Args:
        packet_loss_percent: Packet loss expressed as a percentage.
    """
    return {
        "name": "Lifecycle WAN",
        "description": "Virtualization lifecycle interop WAN policy",
        "enabled": True,
        "latency_ms": 25,
        "jitter_ms": 5,
        "packet_loss_percent": packet_loss_percent,
        "bandwidth_mbit": 100,
        "corrupt_percent": 0.0,
        "duplicate_percent": 0.0,
        "reorder_percent": 0.0,
    }


def set_lifecycle_wan_policy(client: HttpClient, *, packet_loss_percent: float) -> dict[str, Any]:
    """Update lifecycle wan policy.

    Args:
        client: Client consumed by set lifecycle WAN policy.
        packet_loss_percent: Packet loss expressed as a percentage.


    Returns:
        The set lifecycle wan policy result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    policies = client.json_request("GET", "/api/v1/wan/policies")
    payload = wan_policy_payload(packet_loss_percent=packet_loss_percent)
    matching_policies = [row for row in policies if row.get("name") == payload["name"]]
    if not matching_policies:
        raise LifecycleError("Lifecycle WAN policy was not found; configure-firewall-wan must run before WAN loss checks.")
    updated = [
        client.json_request("PATCH", f"/api/v1/wan/policies/{policy['id']}", json_body=payload)
        for policy in matching_policies
    ]
    return {"packet_loss_percent": packet_loss_percent, "updated_count": len(updated), "policies": updated}


def certificate_summary(pem: str) -> dict[str, Any]:
    """Return certificate summary.

    Args:
        pem: Pem consumed by certificate summary.
    """
    summary: dict[str, Any] = {"pem_bytes": len(pem.encode("utf-8"))}
    if x509 is None:
        return summary
    certificate = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    summary.update(
        {
            "subject": certificate.subject.rfc4514_string(),
            "issuer": certificate.issuer.rfc4514_string(),
            "serial_number": format(certificate.serial_number, "x"),
            "sha256_fingerprint": certificate.fingerprint(hashes.SHA256()).hex(),
            "not_before": certificate.not_valid_before_utc.isoformat(),
            "not_after": certificate.not_valid_after_utc.isoformat(),
        }
    )
    return summary


def configure_ca(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update ca.

    Args:
        client: Client consumed by configure CA.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure ca result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/certificate-authority")
    if status >= 400:
        raise LifecycleError(f"GET /certificate-authority failed with HTTP {status}")
    csrf = extract_csrf(body)
    form = {
        "enabled": "on",
        "listen_interfaces_present": "1",
        "listen_interfaces": [args.site_interface],
        "root_common_name": "Atlaso Lifecycle Root CA",
        "organization": "Atlaso",
        "organizational_unit": "Interop",
        "country": "US",
        "state": "California",
        "locality": "Lifecycle Lab",
        "key_algorithm": "RSA",
        "key_size": "2048",
        "digest_algorithm": "sha256",
        "root_valid_days": "3650",
        "intermediate_valid_days": "1825",
        "csrf": csrf,
    }
    status, response_body, _headers = client.request("POST", "/certificate-authority/settings", form=form, follow_redirects=False)
    if status not in {200, 302, 303}:
        raise LifecycleError(f"CA settings update failed with HTTP {status}: {response_body[:500]}")
    status, root_ca, _headers = client.request("GET", "/certificate-authority/downloads/root-ca.pem")
    if status >= 400 or "BEGIN CERTIFICATE" not in root_ca:
        raise LifecycleError(f"CA root download failed with HTTP {status}")
    return {"root_ca": certificate_summary(root_ca)}


def prepare_vmware_ntp_clock(args: argparse.Namespace) -> dict[str, Any]:
    """Give NTPsec sole control of the lifecycle appliance clock.

    Args:
        args: Lifecycle command arguments.
    """
    result = ssh_command(
        args.appliance_ssh_host,
        args,
        "sudo -n vmware-toolbox-cmd timesync disable",
        role="appliance",
    )
    require_success(result, "disable VMware Tools guest time synchronization")
    if result.get("stdout", "").strip() != "Disabled":
        raise LifecycleError("VMware Tools did not confirm guest time synchronization is disabled")
    return {"vmware_tools_time_sync": "disabled"}


def configure_ntp(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update ntp.

    Args:
        client: Client consumed by configure NTP.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure ntp result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/ntp")
    if status >= 400:
        raise LifecycleError(f"GET /ntp failed with HTTP {status}")
    csrf = extract_csrf(body)
    hostname = f"ntp.{args.domain}"
    sources = json.dumps(
        [
            {"id": "cloudflare-nts", "source": "time.cloudflare.com", "enabled": True, "use_nts": True, "description": "Cloudflare public NTS"},
            {"id": "netnod-nts", "source": "nts.netnod.se", "enabled": True, "use_nts": True, "description": "Netnod public NTS"},
        ]
    )
    form = {
        "enabled": "on",
        "hostname": hostname,
        "listen_interfaces_present": "1",
        "listen_interfaces": [args.site_interface],
        "port": "123",
        "upstream_sources_json": sources,
        "allow_clients": str(ip_interface(args.site_cidr).network),
        "nts_server_enabled": "on",
        "minsources": "1",
        "csrf": csrf,
    }
    status, response_body, _headers = client.request(
        "POST",
        "/ntp/settings",
        form=form,
        headers={"X-Atlaso-Autosave": "1"},
    )
    if status >= 400:
        raise LifecycleError(f"NTP settings update failed with HTTP {status}: {response_body[:500]}")
    payload = json.loads(response_body)
    if not payload.get("valid") or not payload.get("nts_server_enabled"):
        raise LifecycleError(f"NTP/NTS desired state is not ready: {payload.get('validation_errors')}")
    return {
        "hostname": payload.get("hostname"),
        "listen_interfaces": payload.get("listen_interfaces"),
        "listen_addresses": payload.get("listen_addresses"),
        "upstream_sources": payload.get("upstream_sources"),
        "nts_server_enabled": payload.get("nts_server_enabled"),
    }


def configure_management_https(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update management https.

    Args:
        client: Client consumed by configure management HTTPS.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure management https result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/settings")
    if status >= 400:
        raise LifecycleError(f"GET /settings failed with HTTP {status}")
    csrf = extract_csrf(body)
    settings_payload = client.json_request("GET", "/api/v1/settings")
    management_interface = str(settings_payload.get("management_interface") or "eth0")
    form = {
        "fqdn": "core.atlaso.internal",
        "management_https_enabled": "on",
        "web_terminal_enabled": "on",
        "web_terminal_interfaces_present": "1",
        "web_terminal_interfaces": [management_interface, args.site_interface],
        "external_dns_servers": "1.1.1.1\n9.9.9.9",
        "csrf": csrf,
    }
    status, response_body, _headers = client.request(
        "POST",
        "/settings",
        form=form,
        headers={"X-Atlaso-Autosave": "1"},
    )
    if status >= 400:
        raise LifecycleError(f"Management HTTPS settings update failed with HTTP {status}: {response_body[:500]}")
    payload = json.loads(response_body)
    if not payload.get("valid"):
        raise LifecycleError(f"Management HTTPS desired state is invalid: {payload.get('validation_errors')}")
    if not payload.get("management_https_enabled") or not payload.get("management_https_cert_available"):
        raise LifecycleError("Management HTTPS desired state did not report an available CA-managed certificate.")
    if not payload.get("web_terminal_enabled") or payload.get("web_terminal_interfaces") != [management_interface, args.site_interface]:
        raise LifecycleError(f"Web terminal desired state did not retain the selected interfaces: {payload.get('web_terminal_interfaces')}")
    ceip_status, ceip_body, _headers = client.request(
        "POST",
        "/settings/vmware-ceip",
        form={"csrf": csrf},
        headers={"X-Atlaso-Autosave": "1"},
    )
    if ceip_status >= 400:
        raise LifecycleError(f"VMware CEIP settings update failed with HTTP {ceip_status}: {ceip_body[:500]}")
    ceip_payload = json.loads(ceip_body)
    if ceip_payload.get("vmware_ceip_enabled") is not False:
        raise LifecycleError("VMware CEIP desired state did not remain disabled.")
    return {
        "fqdn": payload.get("fqdn"),
        "management_https_enabled": payload.get("management_https_enabled"),
        "management_https_cert_available": payload.get("management_https_cert_available"),
        "web_terminal_enabled": payload.get("web_terminal_enabled"),
        "web_terminal_interfaces": payload.get("web_terminal_interfaces"),
        "web_terminal_addresses": payload.get("web_terminal_addresses"),
        "vmware_ceip_enabled": ceip_payload.get("vmware_ceip_enabled"),
        "config_path": payload.get("config_path"),
    }


def https_request_unverified(url: str) -> tuple[int, str, dict[str, str]]:
    """Return https request unverified.

    Args:
        url: URL contacted or emitted by the operation.
    """
    request = urllib.request.Request(url, method="GET")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, timeout=30, context=context) as response:
            return response.status, response.read().decode("utf-8", errors="replace"), dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace"), dict(exc.headers.items())


def management_https_check(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return management https check.

    Args:
        client: Client consumed by management HTTPS check.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    parsed = urllib.parse.urlparse(args.appliance_url)
    host = parsed.hostname or args.appliance_ssh_host
    http_client = HttpClient(f"http://{host}")
    http_status, _http_body, http_headers = http_client.request("GET", "/openapi.json", follow_redirects=False)
    if http_status not in {301, 302, 307, 308}:
        raise LifecycleError(f"HTTP management endpoint should redirect after HTTPS apply, got HTTP {http_status}")
    location = header_value(http_headers, "Location")
    if not location.lower().startswith("https://"):
        raise LifecycleError(f"HTTP management redirect did not point at HTTPS: {location}")
    https_url = f"https://{host}/openapi.json"
    https_status, https_body, _https_headers = https_request_unverified(https_url)
    if https_status >= 400 or '"openapi"' not in https_body:
        raise LifecycleError(f"HTTPS management endpoint failed with HTTP {https_status}")
    client.base_url = f"https://{host}"
    return {"http_status": http_status, "redirect_location": location, "https_status": https_status, "https_url": https_url}


def configure_oidc_listener(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Address the focused lab's access listener without changing management reachability.

    Args:
        client: Authenticated appliance client.
        args: Focused lifecycle network selection.
    """
    client.json_request("POST", "/api/v1/interfaces/refresh")
    if "." in args.site_interface:
        raise LifecycleError("Focused OIDC requires an untagged physical site interface.")
    return client.json_request(
        "PATCH",
        f"/api/v1/interfaces/physical/{args.site_interface}",
        json_body={
            "admin_state": "up",
            "mode": "access",
            "role": "access",
            "ip_cidr": args.site_cidr,
            "ipv6_enabled": False,
            "ipv6_cidr": "",
        },
    )


def configure_oidc_provider(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Issue the managed OIDC certificate through the supported provider settings flow.

    Args:
        client: Authenticated appliance client.
        args: Focused lifecycle network selection.

    Raises:
        LifecycleError: If the provider or its certificate is not ready.
    """
    signing_keys = client.json_request("GET", "/api/v1/oidc/signing-keys")
    if not any(row.get("status") == "active" for row in signing_keys):
        client.json_request("POST", "/api/v1/oidc/signing-keys")
    status, body, _headers = client.request("GET", "/openid-connect")
    if status >= 400:
        raise LifecycleError(f"GET /openid-connect failed with HTTP {status}")
    provider = client.json_request("GET", "/api/v1/oidc/provider")
    hostname = "core.atlaso.internal" if args.oidc_only else "oidc.atlaso.internal"
    status, response_body, _headers = client.request(
        "POST",
        "/authentication/oidc/provider",
        form={
            "enabled": "on",
            "hostname": hostname,
            "listen_interfaces_present": "1",
            "listen_interfaces": [args.site_interface],
            "port": str(provider["port"]),
            "csrf": extract_csrf(body),
        },
        headers={"X-Atlaso-Autosave": "1"},
    )
    if status >= 400:
        raise LifecycleError(f"OIDC provider setup failed with HTTP {status}: {summarize_html_response(response_body)}")
    payload = json.loads(response_body)
    if not payload.get("enabled") or not payload.get("valid"):
        raise LifecycleError(f"OIDC provider prerequisites did not become ready: {payload.get('validation_errors')}")
    return {
        "enabled": True,
        "hostname": payload.get("hostname"),
        "listen_addresses": payload.get("listen_addresses"),
        "port": provider["port"],
    }


def verified_oidc_public_client(client: HttpClient, args: argparse.Namespace, provider: dict[str, Any]) -> HttpClient:
    """Bind OIDC browser traffic to the selected site listener and applied CA.

    Args:
        client: Active lifecycle HTTP client.
        args: Lifecycle command arguments.
        provider: Configured OIDC provider state.
    """
    site_address = str(ip_interface(args.site_cidr).ip)
    if site_address not in (provider.get("listen_addresses") or []):
        raise LifecycleError("The OIDC provider did not publish the selected site listener.")
    status, root_ca_pem, _headers = client.request("GET", "/certificate-authority/downloads/root-ca.pem")
    if status != 200 or "BEGIN CERTIFICATE" not in root_ca_pem:
        raise LifecycleError("The applied CA root was unavailable for OIDC listener verification.")
    return HttpClient(f"https://{site_address}:{provider['port']}", trusted_ca_pem=root_ca_pem)


def oidc_site_listener_check(args: argparse.Namespace, provider: dict[str, Any]) -> dict[str, Any]:
    """Verify the full lab's site-only OIDC listener from its site client.

    Args:
        args: Lifecycle command arguments.
        provider: Configured OIDC provider state.
    """
    hostname = str(provider["hostname"])
    port = int(provider["port"])
    site_address = str(ip_interface(args.site_cidr).ip)
    if site_address not in (provider.get("listen_addresses") or []):
        raise LifecycleError("The OIDC provider did not publish the selected site listener.")
    url = f"https://{hostname}:{port}/identity/.well-known/openid-configuration"
    command = (
        "test -s /tmp/atlaso-root-ca.pem && "
        f"dig +short A {shlex.quote(hostname)} @{site_address} | grep -qFx {shlex.quote(site_address)} && "
        "curl --silent --show-error --fail --connect-timeout 10 --max-time 30 "
        "--cacert /tmp/atlaso-root-ca.pem "
        f"--output /dev/null --write-out '%{{http_code}}' {shlex.quote(url)}"
    )
    result = ssh_command(args.client_a_host, args, command, role="client")
    require_success(result, "OIDC site listener")
    if result["stdout"].strip() != "200":
        raise LifecycleError("OIDC site listener did not return a successful discovery response.")
    return {"site_address": site_address, "http_status": 200, "tls_verified": True}


def oidc_authorization_code_check(
    client: HttpClient, args: argparse.Namespace, public_client: HttpClient | None = None
) -> dict[str, Any]:
    """Return oidc authorization code check.

    Args:
        client: Client consumed by OIDC authorization code check.
        args: Parsed command-line options consumed by the operation.
        public_client: Optional verified OIDC public-listener client.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    signing_keys = client.json_request("GET", "/api/v1/oidc/signing-keys")
    if not any(row.get("status") == "active" for row in signing_keys):
        client.json_request("POST", "/api/v1/oidc/signing-keys")
    redirect_uri = "https://rp.lifecycle.invalid/callback"
    logout_uri = "https://rp.lifecycle.invalid/logout"
    created = client.json_request(
        "POST",
        "/api/v1/oidc/clients",
        json_body={
            "name": "Lifecycle OIDC client",
            "redirect_uris": [redirect_uri],
            "post_logout_redirect_uris": [logout_uri],
            "allowed_scopes": ["openid", "profile", "email", "groups"],
            "allow_loopback_redirects": False,
            "access_token_lifetime_seconds": 300,
            "id_token_lifetime_seconds": 300,
            "authorization_code_lifetime_seconds": 60,
            "enabled": True,
        },
    )
    oidc_client = created["client"]
    client_secret = created["client_secret"]
    mapped_group_name = "Lifecycle Administrators"
    client.json_request(
        "POST",
        "/api/v1/oidc/group-mappings",
        json_body={
            "source_type": "local_role",
            "local_role": "admin",
            "oidc_client_id": oidc_client["id"],
            "external_group_name": mapped_group_name,
        },
    )
    provider = client.json_request("GET", "/api/v1/oidc/provider")
    provider["enabled"] = True
    provider["issuer_url"] = f"https://{provider['hostname']}/identity"
    for read_only in (
        "authorization_flow_available",
        "valid",
        "validation_errors",
        "discovery_url",
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
        "jwks_uri",
        "end_session_endpoint",
    ):
        provider.pop(read_only, None)
    enabled = client.json_request("PUT", "/api/v1/oidc/provider", json_body=provider)
    if not enabled.get("enabled") or not enabled.get("valid"):
        raise LifecycleError(f"OIDC provider did not become ready: {enabled.get('validation_errors')}")

    verifier = "lifecycle-pkce-verifier-" + ("x" * 48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    query = urllib.parse.urlencode(
        {
            "response_type": "code",
            "response_mode": "query",
            "client_id": oidc_client["client_id"],
            "redirect_uri": redirect_uri,
            "scope": "openid profile email groups",
            "state": "lifecycle-state",
            "nonce": "lifecycle-nonce",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "login",
            "login_hint": args.username,
        }
    )
    browser_client = public_client if public_client is not None else client
    status, body, headers = browser_client.request(
        "GET", f"/identity/authorize?{query}", follow_redirects=False
    )
    if status != 200:
        raise LifecycleError(f"OIDC authorization page failed with HTTP {status}: {body[:300]}")
    if '<select name="source" required>' not in body or '<option value="local">Local</option>' not in body:
        raise LifecycleError("OIDC unbound client did not require an explicit Local or organization selection.")
    transaction_match = re.search(r'name="transaction" value="([^"]+)"', body)
    csrf_match = re.search(r'name="csrf" value="([^"]+)"', body)
    cookie = header_value(headers, "Set-Cookie")
    if not transaction_match or not csrf_match:
        raise LifecycleError("OIDC authorization page did not include the bound transaction and CSRF fields.")
    cookie_lower = cookie.lower()
    if not all(flag in cookie_lower for flag in ("secure", "httponly", "samesite=lax")):
        raise LifecycleError("OIDC browser cookie did not retain Secure, HttpOnly, and SameSite=Lax.")
    login_status, _login_body, login_headers = browser_client.request(
        "POST",
        "/identity/authorize",
        form={
            "transaction": transaction_match.group(1),
            "csrf": csrf_match.group(1),
            "source": "local",
            "username": args.username,
            "password": args.password,
        },
        follow_redirects=False,
    )
    callback = header_value(login_headers, "Location")
    if login_status != 303 or not callback.startswith(redirect_uri):
        raise LifecycleError(f"OIDC browser authentication did not return the exact callback: {callback}")
    callback_query = urllib.parse.parse_qs(urllib.parse.urlparse(callback).query)
    if callback_query.get("state") != ["lifecycle-state"] or not callback_query.get("code"):
        raise LifecycleError("OIDC callback did not preserve state and return a code.")
    code = callback_query["code"][0]
    basic = base64.b64encode(
        f"{oidc_client['client_id']}:{client_secret}".encode("utf-8")
    ).decode("ascii")
    token_form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }
    token_status, token_body, _token_headers = browser_client.request(
        "POST",
        "/identity/token",
        form=token_form,
        headers={"Authorization": f"Basic {basic}"},
        follow_redirects=False,
    )
    if token_status != 200:
        raise LifecycleError(f"OIDC token exchange failed with HTTP {token_status}: {token_body[:300]}")
    tokens = json.loads(token_body)
    if tokens.get("expires_in") != 300 or not tokens.get("id_token") or not tokens.get("access_token"):
        raise LifecycleError("OIDC token response did not contain five-minute ID and access tokens.")
    try:
        payload_segment = tokens["id_token"].split(".")[1]
        id_claims = json.loads(
            base64.urlsafe_b64decode(payload_segment + ("=" * (-len(payload_segment) % 4)))
        )
    except (IndexError, ValueError, json.JSONDecodeError) as exc:
        raise LifecycleError("OIDC ID token payload was not a valid JWT JSON object.") from exc
    expected_claims = {
        "preferred_username": args.username,
        "organization": "Local",
        "email_verified": False,
        "groups": [mapped_group_name],
    }
    for claim_name, expected_value in expected_claims.items():
        if id_claims.get(claim_name) != expected_value:
            raise LifecycleError(
                f"OIDC ID token claim {claim_name} was {id_claims.get(claim_name)!r}, expected {expected_value!r}."
            )
    userinfo_status, userinfo_body, _userinfo_headers = browser_client.request(
        "GET",
        "/identity/userinfo",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        follow_redirects=False,
    )
    userinfo = json.loads(userinfo_body)
    if userinfo_status != 200 or not userinfo.get("sub"):
        raise LifecycleError(f"OIDC UserInfo failed with HTTP {userinfo_status}: {userinfo_body[:300]}")
    for claim_name, expected_value in expected_claims.items():
        if userinfo.get(claim_name) != expected_value:
            raise LifecycleError(
                f"OIDC UserInfo claim {claim_name} was {userinfo.get(claim_name)!r}, expected {expected_value!r}."
            )
    replay_status, _replay_body, _replay_headers = browser_client.request(
        "POST",
        "/identity/token",
        form=token_form,
        headers={"Authorization": f"Basic {basic}"},
        follow_redirects=False,
    )
    if replay_status != 400:
        raise LifecycleError(f"OIDC authorization-code replay returned HTTP {replay_status}, expected 400.")
    logout_query = urllib.parse.urlencode(
        {
            "id_token_hint": tokens["id_token"],
            "post_logout_redirect_uri": logout_uri,
            "state": "lifecycle-logout-state",
        }
    )
    logout_status, _logout_body, logout_headers = browser_client.request(
        "GET", f"/identity/logout?{logout_query}", follow_redirects=False
    )
    expected_logout = f"{logout_uri}?state=lifecycle-logout-state"
    logout_location = header_value(logout_headers, "Location")
    if logout_status != 303 or logout_location != expected_logout:
        raise LifecycleError(
            f"OIDC logout did not return the exact registered redirect and state: {logout_location}"
        )
    return {
        "client_id": oidc_client["client_id"],
        "issuer": enabled.get("issuer_url"),
        "token_lifetime_seconds": tokens.get("expires_in"),
        "userinfo_subject_present": True,
        "explicit_source": "local",
        "mapped_groups": id_claims.get("groups"),
        "scope_filtered_claims": sorted(expected_claims),
        "replay_status": replay_status,
        "logout_redirect": expected_logout,
    }


def web_terminal_check(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return web terminal check.

    Args:
        client: Client consumed by web terminal check.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    management_status, management_body, _headers = client.request("GET", "/ui/management/terminal")
    if management_status != 200 or 'data-terminal-available="true"' not in management_body:
        raise LifecycleError(f"Management web terminal was not ready after apply: HTTP {management_status}")

    host_evidence = ssh_command(
        args.appliance_ssh_host,
        args,
        "/opt/atlaso/bin/atlaso-helper web-terminal status --real && sshd -T | grep -i trustedusercakeys",
        role="appliance",
    )
    require_success(host_evidence, "web terminal OpenSSH CA state")
    if '"enabled": true' not in host_evidence.get("stdout", "") or "web-terminal-ca.pub" not in host_evidence.get("stdout", ""):
        raise LifecycleError(f"OpenSSH did not report the applied web terminal CA state: {host_evidence.get('stdout', '')}")

    site_address = str(ip_interface(args.site_cidr).ip)
    isolated_site = bool(getattr(args, "client_a_host", ""))
    site_client = client if isolated_site else HttpClient(f"https://{site_address}")
    if isolated_site:
        # The full lab's Site A segment has no Windows host route. Check the
        # actual public listener from its client, then exercise the same
        # terminal page and ticket contract on the reachable management plane.
        def probe_site(path: str) -> int:
            """Probe site.

            Args:
                path: Site route to probe.
            """
            command = (
                "curl -ksS --connect-timeout 10 --max-time 30 "
                f"--output /dev/null --write-out %{{http_code}} https://{site_address}{path}"
            )
            result = ssh_command(args.client_a_host, args, command, role="client")
            require_success(result, f"site web terminal {path}")
            try:
                return int(result["stdout"].strip())
            except ValueError as exc:
                raise LifecycleError("Site web terminal probe did not return an HTTP status.") from exc

        site_probe_status = probe_site("/ui/public/terminal")
        site_dashboard_status = probe_site("/ui/management/dashboard")
        if site_probe_status not in {200, 302, 303} or site_dashboard_status != 404:
            raise LifecycleError(
                "The site web terminal listener did not preserve its public route and management isolation."
            )
    else:
        ui_login(site_client, args)
    if isolated_site:
        # The public path is intentionally absent on the management listener.
        # The client-side probe above proves the selected site path exists;
        # use the authenticated management page for the shared ticket API.
        site_status, site_body = site_probe_status, management_body
    else:
        site_status, site_body, _site_headers = site_client.request("GET", "/ui/public/terminal")
        if site_status != 200 or 'data-terminal-available="true"' not in site_body:
            raise LifecycleError(f"Selected extra-interface terminal route was not ready: HTTP {site_status}")
    csrf_match = re.search(r'data-csrf="([^"]+)"', site_body)
    if not csrf_match:
        raise LifecycleError("Selected extra-interface terminal page did not include a session CSRF token.")
    ticket_status, ticket_body, _ticket_headers = site_client.request(
        "POST",
        "/terminal/tickets",
        form={
            "csrf": html.unescape(csrf_match.group(1)),
            "browser_session_id": secrets.token_urlsafe(24),
        },
    )
    if ticket_status != 200:
        raise LifecycleError(f"Selected extra-interface terminal ticket failed with HTTP {ticket_status}: {ticket_body[:300]}")
    ticket_payload = json.loads(ticket_body)
    if ticket_payload.get("websocket_path") != "/terminal/ws" or not ticket_payload.get("ticket"):
        raise LifecycleError("Web terminal ticket response was incomplete.")
    if isolated_site:
        dashboard_status = site_dashboard_status
    else:
        dashboard_status, _dashboard_body, _dashboard_headers = site_client.request(
            "GET",
            "/ui/management/dashboard",
            follow_redirects=False,
        )
        if dashboard_status != 404:
            raise LifecycleError(
                "Extra-interface terminal listener exposed /ui/management/dashboard "
                f"with HTTP {dashboard_status}"
            )
    return {
        "management_status": management_status,
        "extra_interface": args.site_interface,
        "extra_address": site_address,
        "extra_terminal_status": site_status,
        "ticket_status": ticket_status,
        "dashboard_status": dashboard_status,
        "site_probe_status": site_probe_status if isolated_site else site_status,
        "site_dashboard_status": site_dashboard_status if isolated_site else dashboard_status,
        "host_status": host_evidence.get("stdout", ""),
    }


def extract_ca_profile_id(body: str, profile_name: str) -> str:
    """Return extract ca profile id.

    Args:
        body: Document or response body processed by the operation.
        profile_name: Profile name consumed by extract CA profile identifier.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    for match in re.finditer(r'<option value="(\d+)">([^<]+)</option>', body):
        if html.unescape(match.group(2)).strip() == profile_name:
            return match.group(1)
    raise LifecycleError(f"Could not find enabled CA profile {profile_name!r}.")


def extract_ca_certificate_id(body: str, common_name: str) -> str:
    """Return extract ca certificate id.

    Args:
        body: Document or response body processed by the operation.
        common_name: Common name consumed by extract CA certificate identifier.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    row_pattern = re.compile(
        rf"<tr>\s*<td>{re.escape(html.escape(common_name))}</td>.*?/certificate-authority/certificates/(\d+)/downloads/certificate\.pem",
        flags=re.DOTALL,
    )
    match = row_pattern.search(body)
    if match:
        return match.group(1)
    loose = re.search(r"/certificate-authority/certificates/(\d+)/downloads/certificate\.pem", body)
    if loose and common_name in body:
        return loose.group(1)
    raise LifecycleError(f"Could not find issued CA certificate download link for {common_name}.")


def create_client_csr(common_name: str) -> str:
    """Create client csr.

    Args:
        common_name: Common name consumed by create client csr.


    Returns:
        The created client csr.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if x509 is None:
        raise LifecycleError("cryptography is required to generate the lifecycle client CSR.")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Atlaso"),
                    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Lifecycle Client"),
                ]
            )
        )
        .sign(private_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def client_ca_probe_setup(interface_name: str, address_cidr: str, request_host: str) -> str:
    """Return client ca probe setup.

    Args:
        interface_name: Host network-interface name affected by the operation.
        address_cidr: Address cidr consumed by client CA probe setup.
        request_host: Request host consumed by client CA probe setup.
    """
    ca_request = ip_interface(address_cidr)
    ca_interface = shell_single_quote(interface_name)
    neigh_flush = ""
    if request_host:
        neigh_flush = f"$ELEV ip neigh flush {shell_single_quote(request_host)} dev \"$CA_IF\" 2>/dev/null || true; "
    return (
        f"CA_IF={ca_interface}; "
        'if ip link show dev "$CA_IF" >/dev/null 2>&1; then '
        '$ELEV ip link set "$CA_IF" up; '
        f'$ELEV ip addr replace {ca_request.ip}/{ca_request.network.prefixlen} dev "$CA_IF"; '
        f"{neigh_flush}"
        'else echo "optional CA probe interface $CA_IF not present; using existing route" >&2; fi; '
    )


def session_cookie_header(client: HttpClient) -> str:
    """Return session cookie header.

    Args:
        client: Client consumed by session cookie header.
    """
    return "; ".join(f"{cookie.name}={cookie.value}" for cookie in client.cookie_jar)


def ca_client_certificate_request(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return ca client certificate request.

    Args:
        client: Client consumed by CA client certificate request.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    if not args.client_a_host:
        return {"skipped": "client A host not provided"}
    common_name = f"client-a.{args.domain}"
    csr_text = create_client_csr(common_name)

    status, body, _headers = client.request("GET", "/certificate-authority")
    if status >= 400:
        raise LifecycleError(f"GET /certificate-authority failed with HTTP {status}")
    csrf = extract_csrf(body)
    profile_id = extract_ca_profile_id(body, "VCF KMIP client")
    cookie_header = session_cookie_header(client)
    if not cookie_header:
        raise LifecycleError("No authenticated session cookie is available for the client CA request.")
    ca_request = ip_interface(args.client_ca_request_cidr)
    ca_request_url = (args.client_ca_request_url or client.base_url).rstrip("/")
    ca_probe_setup = client_ca_probe_setup(args.client_ca_request_interface, args.client_ca_request_cidr, urllib.parse.urlparse(ca_request_url).hostname or "")
    elevate = elevation_probe()
    command = (
        f"ELEV=\"$({elevate})\"; "
        "test -n \"$ELEV\"; "
        f"{ca_probe_setup}"
        "http_code=$(curl -k -sS --connect-timeout 10 --max-time 30 -o /dev/null -w '%{http_code}' "
        f"-X POST -H {shell_single_quote('Cookie: ' + cookie_header)} "
        f"--data-urlencode csrf={shell_single_quote(csrf)} "
        f"--data-urlencode common_name={shell_single_quote(common_name)} "
        f"--data-urlencode profile_id={shell_single_quote(profile_id)} "
        "--data-urlencode subject_alt_names= "
        "--data-urlencode ip_addresses= "
        "--data-urlencode status=csr-staged "
        "--data-urlencode serial_number= "
        "--data-urlencode description='Virtualization lifecycle client CSR request' "
        f"--data-urlencode csr_text={shell_single_quote(csr_text.strip())} "
        "--data-urlencode enabled=on "
        f"{ca_request_url}/certificate-authority/certificates); "
        "echo \"$http_code\"; test \"$http_code\" = \"302\" -o \"$http_code\" = \"303\""
    )
    request_result = ssh_command(args.client_a_host, args, command, role="client", redact_values=[cookie_header])
    require_success(request_result, "client A CA certificate request")
    return {
        "common_name": common_name,
        "profile": "VCF KMIP client",
        "csr_bytes": len(csr_text.encode("utf-8")),
        "request": request_result,
        "requested_via": f"{ca_request_url}/certificate-authority/certificates",
        "client_probe_ip": str(ca_request.ip),
        "client_probe_interface": args.client_ca_request_interface,
    }


def client_package_readiness(args: argparse.Namespace) -> dict[str, Any]:
    """Wait for client cloud-init packages and repair an incomplete install.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    results: dict[str, Any] = {}
    for label, host in (("client_a", args.client_a_host), ("client_b", args.client_b_host)):
        if not host:
            continue
        required = "command -v curl && command -v dig && command -v chronyd && command -v openssl"
        try:
            results[label] = ssh_until_success(
                host, args, required, role="client", label=f"{label} package readiness", timeout_seconds=60
            )
            continue
        except LifecycleError:
            pass
        elevate = elevation_probe()
        repair = ssh_command(
            host,
            args,
            f'ELEV="$({elevate})"; test -n "$ELEV"; $ELEV apk add --no-cache bind-tools chrony-nts curl iproute2 iputils openssl openssh-client sshpass',
            role="client",
        )
        require_success(repair, f"{label} package installation")
        results[label] = ssh_until_success(
            host, args, required, role="client", label=f"{label} package readiness", timeout_seconds=30
        )
    return results


def ca_generated_certificate_request_check(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return ca generated certificate request check.

    Args:
        client: Client consumed by CA generated certificate request check.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if x509 is None:
        raise LifecycleError("cryptography is required to verify the generated lifecycle certificate.")
    common_name = f"generated-client-a.{args.domain}"
    alternate_name = f"generated-alias.{args.domain}"
    ip_san = str(ip_interface(args.client_ca_request_cidr).ip)
    status, body, _headers = client.request("GET", "/certificate-authority")
    if status >= 400:
        raise LifecycleError(f"GET /certificate-authority failed with HTTP {status}")
    csrf = extract_csrf(body)
    profile_id = extract_ca_profile_id(body, "VCF service TLS")
    form = {
        "csrf": csrf,
        "common_name": common_name,
        "profile_id": profile_id,
        "subject_alt_names": f"{common_name}\n{alternate_name}",
        "ip_addresses": ip_san,
        "description": "Virtualization lifecycle generated certificate request",
        "enabled": "on",
    }
    status, response_body, _headers = client.request(
        "POST",
        "/certificate-authority/certificates",
        form=form,
        follow_redirects=False,
    )
    if status not in {302, 303}:
        raise LifecycleError(f"Generated CA certificate request failed with HTTP {status}: {response_body[:500]}")
    status, body, _headers = client.request("GET", "/certificate-authority")
    if status >= 400:
        raise LifecycleError(f"GET /certificate-authority after generated request failed with HTTP {status}")
    certificate_id = extract_ca_certificate_id(body, common_name)
    status, certificate_pem, _headers = client.request(
        "GET",
        f"/certificate-authority/certificates/{certificate_id}/downloads/certificate.pem",
    )
    if status >= 400 or "BEGIN CERTIFICATE" not in certificate_pem:
        raise LifecycleError(f"Generated CA certificate download failed with HTTP {status}")
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("utf-8"))
    subject_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = subject_names[0].value if subject_names else ""
    if subject_cn != common_name:
        raise LifecycleError(f"Generated certificate CN {subject_cn!r} does not match {common_name!r}.")
    sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns_sans = sans.get_values_for_type(x509.DNSName)
    ip_sans = [str(value) for value in sans.get_values_for_type(x509.IPAddress)]
    if dns_sans != [common_name, alternate_name]:
        raise LifecycleError(f"Generated certificate DNS SANs {dns_sans!r} do not match the submitted request.")
    if ip_sans != [ip_san]:
        raise LifecycleError(f"Generated certificate IP SANs {ip_sans!r} do not match the submitted request.")
    eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
        raise LifecycleError("Generated certificate is missing the serverAuth extended key usage.")
    return {
        "common_name": common_name,
        "certificate_id": certificate_id,
        "dns_sans": dns_sans,
        "ip_sans": ip_sans,
        "profile": "VCF service TLS",
        "certificate": certificate_summary(certificate_pem),
    }


def extract_vcf_backup_user_id(body: str) -> str:
    """Return extract vcf backup user id.

    Args:
        body: Document or response body processed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    for match in re.finditer(r'<option value="(\d+)"[^>]*>(.*?)</option>', body, flags=re.DOTALL):
        label = re.sub(r"\s+", " ", html.unescape(match.group(2))).strip()
        if label in {"vcf-backup", "vcf-backup (disabled)"}:
            return match.group(1)
    raise LifecycleError("Could not find the default vcf-backup local user in /vcf-backups.")


def extract_user_id_from_users_page(body: str, username: str) -> str:
    """Return extract user id from users page.

    Args:
        body: Document or response body processed by the operation.
        username: Atlaso account name associated with the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    for match in re.finditer(r"<button[^>]*data-reset-user-button[^>]*>", body):
        tag = match.group(0)
        id_match = re.search(r'data-user-id="(\d+)"', tag)
        username_match = re.search(r'data-username="([^"]+)"', tag)
        if id_match and username_match and html.unescape(username_match.group(1)).strip() == username:
            return id_match.group(1)
    raise LifecycleError(f"Could not find local user {username!r} in /users.")


def ensure_vcf_backup_user_id(client: HttpClient, args: argparse.Namespace) -> tuple[str, str]:
    """Ensure vcf backup user id.

    Args:
        client: Client consumed by ensure VCF backup user identifier.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The ensure vcf backup user id result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/users")
    if status >= 400:
        raise LifecycleError(f"GET /users failed with HTTP {status}")
    csrf = extract_csrf(body)
    try:
        return extract_user_id_from_users_page(body, "vcf-backup"), csrf
    except LifecycleError:
        pass
    status, create_body, _headers = client.request(
        "POST",
        "/users",
        form={"username": "vcf-backup", "role": "viewer", "roles": "viewer", "shell": "/sbin/nologin", "csrf": csrf},
        follow_redirects=False,
    )
    if status not in {200, 302, 303, 409}:
        raise LifecycleError(f"VCF backup user creation failed with HTTP {status}: {create_body[:500]}")
    status, body, _headers = client.request("GET", "/users")
    if status >= 400:
        raise LifecycleError(f"GET /users failed with HTTP {status}")
    return extract_user_id_from_users_page(body, "vcf-backup"), extract_csrf(body)


def stage_vcf_backup_password_via_appliance(args: argparse.Namespace) -> dict[str, Any]:
    """Return stage vcf backup password via appliance.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    password_literal = repr(args.vcf_backup_password)
    python_script = f"""
from sqlalchemy import select

from atlaso.app.database import SessionLocal
from atlaso.app.models import User, VcfBackupSettings
from atlaso.app.services.local_users import stage_user_os_password

password = {password_literal}
with SessionLocal() as db:
    user = db.execute(select(User).where(User.username == "vcf-backup")).scalar_one_or_none()
    if user is None:
        user = User(username="vcf-backup", role="viewer", roles_json='["viewer"]', shell="/sbin/nologin", enabled=True)
        db.add(user)
        db.flush()
    stage_user_os_password(user, password)
    user.enabled = True
    db.add(user)
    settings = db.execute(select(VcfBackupSettings)).scalar_one_or_none()
    if settings is not None:
        settings.sftp_user_id = user.id
        db.add(settings)
    db.commit()
    print(f"staged:user_id={{user.id}}")
"""
    encoded_script = base64.b64encode(python_script.encode("utf-8")).decode("ascii")
    script = (
        "set -a; . /etc/atlaso/atlaso.env; set +a; "
        f"printf %s {shell_single_quote(encoded_script)} | base64 -d | /opt/atlaso/.venv/bin/python -"
    )
    result = ssh_command(args.appliance_ssh_host, args, script, role="appliance", redact_values=[args.vcf_backup_password])
    require_success(result, "appliance VCF backup password staging")
    return {"username": "vcf-backup", "password_staged": True, "method": "appliance-python", "ssh": result}


def stage_vcf_backup_password(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return stage vcf backup password.

    Args:
        client: Client consumed by stage VCF backup password.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/vcf-backups")
    if status >= 400:
        raise LifecycleError(f"GET /vcf-backups failed with HTTP {status}")
    csrf = extract_csrf(body)
    try:
        user_id = extract_vcf_backup_user_id(body)
    except LifecycleError:
        try:
            user_id, csrf = ensure_vcf_backup_user_id(client, args)
        except LifecycleError:
            return stage_vcf_backup_password_via_appliance(args)
    status, reset_body, _headers = client.request(
        "POST",
        f"/users/{user_id}/password",
        form={"password": args.vcf_backup_password, "confirm_password": args.vcf_backup_password, "csrf": csrf},
        follow_redirects=False,
    )
    if status not in {200, 302, 303}:
        raise LifecycleError(f"VCF backup user password staging failed with HTTP {status}: {reset_body[:500]}")
    return {"username": "vcf-backup", "password_staged": True, "method": "ui"}


def stage_vcf_depot_password_via_appliance(args: argparse.Namespace, password: str) -> dict[str, Any]:
    """Return stage vcf depot password via appliance.

    Args:
        args: Parsed command-line arguments.
        password: Password supplied for the immediate authenticated operation.
    """
    password_literal = repr(password)
    python_script = f"""
from sqlalchemy import select

from atlaso.app.database import SessionLocal
from atlaso.app.models import User, VcfOfflineDepotSettings
from atlaso.app.services.local_users import stage_user_os_password

password = {password_literal}
with SessionLocal() as db:
    user = db.execute(select(User).where(User.username == "vcf-depot")).scalar_one_or_none()
    if user is None:
        user = User(username="vcf-depot", role="viewer", roles_json='["viewer"]', shell="/sbin/nologin", enabled=True)
        db.add(user)
        db.flush()
    stage_user_os_password(user, password)
    user.enabled = True
    db.add(user)
    settings = db.execute(select(VcfOfflineDepotSettings)).scalar_one_or_none()
    if settings is not None:
        settings.http_user_id = user.id
        db.add(settings)
    db.commit()
    print(f"staged:user_id={{user.id}}")
"""
    encoded_script = base64.b64encode(python_script.encode("utf-8")).decode("ascii")
    script = (
        "set -a; . /etc/atlaso/atlaso.env; set +a; "
        f"printf %s {shell_single_quote(encoded_script)} | base64 -d | /opt/atlaso/.venv/bin/python -"
    )
    result = ssh_command(args.appliance_ssh_host, args, script, role="appliance", redact_values=[password])
    require_success(result, "appliance VCF depot password staging")
    return {"username": "vcf-depot", "password_staged": True, "method": "appliance-python", "ssh": result}


def stage_vcf_depot_password(client: HttpClient, args: argparse.Namespace, password: str | None = None) -> dict[str, Any]:
    """Return stage vcf depot password.

    Args:
        client: Client used to invoke the external or application interface.
        args: Parsed command-line arguments.
        password: Password supplied for the immediate authenticated operation.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    password = password or args.vcf_depot_password
    status, body, _headers = client.request("GET", "/users")
    if status >= 400:
        raise LifecycleError(f"GET /users failed with HTTP {status}")
    csrf = extract_csrf(body)
    try:
        user_id = extract_user_id_from_users_page(body, "vcf-depot")
    except LifecycleError:
        status, create_body, _headers = client.request(
            "POST",
            "/users",
            form={"username": "vcf-depot", "role": "viewer", "roles": "viewer", "shell": "/sbin/nologin", "csrf": csrf},
            follow_redirects=False,
        )
        if status not in {200, 302, 303, 409}:
            raise LifecycleError(
                f"VCF depot user creation failed with HTTP {status}: {create_body[:500]}"
            ) from None
        status, body, _headers = client.request("GET", "/users")
        if status >= 400:
            raise LifecycleError(f"GET /users failed with HTTP {status}") from None
        csrf = extract_csrf(body)
        try:
            user_id = extract_user_id_from_users_page(body, "vcf-depot")
        except LifecycleError:
            return stage_vcf_depot_password_via_appliance(args, password)
    status, reset_body, _headers = client.request(
        "POST",
        f"/users/{user_id}/password",
        form={"password": password, "confirm_password": password, "csrf": csrf},
        follow_redirects=False,
    )
    if status not in {200, 302, 303}:
        raise LifecycleError(f"VCF depot user password staging failed with HTTP {status}: {reset_body[:500]}")
    return {"username": "vcf-depot", "password_staged": True, "method": "ui"}


def configure_vcf_offline_depot(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update vcf offline depot.

    Args:
        client: Client consumed by configure VCF offline depot.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure vcf offline depot result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    stage_vcf_depot_password(client, args)
    status, body, _headers = client.request("GET", "/vcf-offline-depot")
    if status >= 400:
        raise LifecycleError(f"GET /vcf-offline-depot failed with HTTP {status}")
    csrf = extract_csrf(body)
    user_id = extract_user_id_from_users_page(client.request("GET", "/users")[1], "vcf-depot")
    hostname = f"depot.{args.domain}"
    status, response_body, _headers = client.request(
        "POST",
        "/vcf-offline-depot/settings",
        form={
            "enabled": "on",
            "hostname": hostname,
            "listen_interface": args.site_interface,
            "port": "443",
            "http_user_id": user_id,
            "csrf": csrf,
        },
        headers={"X-Atlaso-Autosave": "1"},
    )
    if status >= 400:
        raise LifecycleError(f"VCF Offline Depot settings update failed with HTTP {status}: {response_body[:500]}")
    payload = json.loads(response_body)
    non_certificate_errors = [
        error for error in payload.get("validation_errors", [])
        if "CA-managed HTTPS certificate" not in str(error)
    ]
    if non_certificate_errors:
        raise LifecycleError(f"VCF Offline Depot desired state is invalid: {non_certificate_errors}")
    return {
        "hostname": payload.get("endpoint") or hostname,
        "listen_address": payload.get("listen_address"),
        "http_username": payload.get("http_username"),
        "config_path": payload.get("config_path"),
    }


def configure_vcf_backups(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update vcf backups.

    Args:
        client: Client consumed by configure VCF backups.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure vcf backups result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/vcf-backups")
    if status >= 400:
        raise LifecycleError(f"GET /vcf-backups failed with HTTP {status}")
    csrf = extract_csrf(body)
    user_id = extract_vcf_backup_user_id(body)
    stage_vcf_backup_password(client, args)
    status, response_body, _headers = client.request(
        "POST",
        "/vcf-backups/settings",
        form={
            "enabled": "on",
            "listen_interface": args.site_interface,
            "port": "22",
            "sftp_user_id": user_id,
            "chroot_enabled": "on",
            "allow_password_auth": "on",
            "allow_public_key_auth": "on",
            "max_sessions": "4",
            "csrf": csrf,
        },
        headers={"X-Atlaso-Autosave": "1"},
    )
    if status >= 400:
        raise LifecycleError(f"VCF Backup settings update failed with HTTP {status}: {response_body[:500]}")
    payload = json.loads(response_body)
    if not payload.get("valid"):
        raise LifecycleError(f"VCF Backup desired state is invalid: {payload.get('validation_errors')}")
    return {
        "listen_interface": payload.get("listen_interface"),
        "listen_address": payload.get("listen_address"),
        "sftp_username": payload.get("sftp_username"),
        "remote_directory": payload.get("remote_directory"),
        "config_path": payload.get("config_path"),
        "valid": payload.get("valid"),
    }


def configure_kms(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Inspect vSphere Key Provider management without creating client secrets.

    Args:
        client: Client consumed by configure KMS.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure kms result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/vsphere-key-providers")
    if status >= 400:
        raise LifecycleError(f"GET /vsphere-key-providers failed with HTTP {status}")
    csrf = extract_csrf(body)
    hostname = f"kms.{args.domain}"
    status, response_body, _headers = client.request(
        "POST",
        "/vsphere-key-providers/settings",
        form={
            "listen_interface": args.site_interface,
            "port": "5696",
            "hostname": hostname,
            "csrf": csrf,
        },
        headers={"X-Atlaso-Autosave": "1"},
    )
    if status >= 400:
        raise LifecycleError(f"vSphere Key Provider settings update failed with HTTP {status}: {response_body[:500]}")
    payload = json.loads(response_body)
    if not payload.get("valid"):
        raise LifecycleError(f"Disabled vSphere Key Provider desired state is invalid: {payload.get('validation_errors')}")
    return {
        "hostname": payload.get("hostname"),
        "listen_interface": payload.get("listen_interface"),
        "listen_address": payload.get("listen_address"),
        "port": payload.get("port"),
        "config_path": payload.get("config_path"),
        "client_trust": "not-configured-without-external-public-certificate",
        "valid": payload.get("valid"),
    }


def configure_ldap(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Update ldap.

    Args:
        client: Client consumed by configure LDAP.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The configure ldap result.
    """
    organizations = client.json_request("GET", "/api/v1/ldap/organizations")
    organizations_by_slug = {organization["slug"]: organization for organization in organizations}
    desired_organizations = [
        ("lifecycle-org-a", "Lifecycle Org A"),
        ("lifecycle-org-b", "Lifecycle Org B"),
    ]
    created: list[dict[str, Any]] = []
    for slug, name in desired_organizations:
        organization = organizations_by_slug.get(slug)
        if organization is None:
            organization = client.json_request(
                "POST",
                "/api/v1/ldap/organizations",
                json_body={"name": name, "slug": slug, "enabled": True},
            )
        created.append(organization)

    password = LIFECYCLE_LDAP_PASSWORD
    users: list[dict[str, Any]] = []
    for organization in created:
        organization_users = client.json_request("GET", f"/api/v1/ldap/organizations/{organization['id']}/users")
        user = next((row for row in organization_users if row["uid"] == "operator"), None)
        if user is None:
            user = client.json_request(
                "POST",
                f"/api/v1/ldap/organizations/{organization['id']}/users",
                json_body={
                    "uid": "operator",
                    "given_name": "Lifecycle",
                    "surname": "Operator",
                    "display_name": f"{organization['name']} Operator",
                    "email": f"operator@{organization['slug']}.invalid",
                    "enabled": True,
                    "password": password,
                },
            )
        else:
            client.json_request(
                "POST",
                f"/api/v1/ldap/users/{user['id']}/password",
                json_body={"password": password},
            )
        users.append(user)

    org_a = created[0]
    org_a_groups = client.json_request("GET", f"/api/v1/ldap/organizations/{org_a['id']}/groups")
    leaf = next((row for row in org_a_groups if row["name"] == "Lifecycle Operators"), None)
    if leaf is None:
        leaf = client.json_request(
            "POST",
            f"/api/v1/ldap/organizations/{org_a['id']}/groups",
            json_body={
                "name": "Lifecycle Operators",
                "description": "Direct lifecycle LDAP membership",
                "enabled": True,
                "members": [{"type": "user", "id": users[0]["id"]}],
            },
        )
    parent = next((row for row in org_a_groups if row["name"] == "Lifecycle Nested Administrators"), None)
    if parent is None:
        client.json_request(
            "POST",
            f"/api/v1/ldap/organizations/{org_a['id']}/groups",
            json_body={
                "name": "Lifecycle Nested Administrators",
                "description": "Nested lifecycle LDAP membership",
                "enabled": True,
                "members": [{"type": "group", "id": leaf["id"]}],
            },
        )
    org_b = created[1]
    org_b_groups = client.json_request("GET", f"/api/v1/ldap/organizations/{org_b['id']}/groups")
    if not any(row["name"] == "Lifecycle Operators" for row in org_b_groups):
        client.json_request(
            "POST",
            f"/api/v1/ldap/organizations/{org_b['id']}/groups",
            json_body={
                "name": "Lifecycle Operators",
                "description": "Independent organization-local group",
                "enabled": True,
                "members": [{"type": "user", "id": users[1]["id"]}],
            },
        )

    site_ip = str(ip_interface(args.site_cidr).ip)
    settings = client.json_request(
        "PATCH",
        "/api/v1/ldap/settings",
        json_body={
            "enabled": True,
            "hostname": f"ldap.{args.domain}",
            "listen_interfaces": [args.site_interface],
            "listen_addresses": [site_ip],
            "port": 636,
            "password_policy": {
                "min_length": 14,
                "require_uppercase": True,
                "require_lowercase": True,
                "require_number": True,
                "require_special": True,
                "disallow_username": True,
                "max_failures": 5,
                "lockout_minutes": 15,
                "failure_window_minutes": 15,
                "history": 5,
                "max_age_days": 0,
            },
        },
    )
    return {
        "hostname": settings["hostname"],
        "listen_interfaces": settings["listen_interfaces"],
        "listen_addresses": settings["listen_addresses"],
        "organization_suffixes": [organization["suffix_dn"] for organization in created],
        "duplicate_uid": "operator",
        "nested_group": "Lifecycle Nested Administrators",
        "service_account_mapping": "employeeType",
    }


def apply_units(client: HttpClient, units: list[str], args: argparse.Namespace) -> dict[str, Any]:
    """Update units.

    Args:
        client: Client consumed by apply units.
        units: Units consumed by apply units.
        args: Parsed command-line options consumed by the operation.


    Returns:
        The apply units result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    task: dict[str, Any] = {}
    status = 0
    job_id = ""
    attempts = 0
    for attempt in range(2):
        attempts = attempt + 1
        status, body, _headers = client.request("GET", "/ui/management/appliance-apply")
        if status >= 400:
            raise LifecycleError(f"GET /ui/management/appliance-apply failed with HTTP {status}")
        csrf = extract_csrf(body)
        form: list[tuple[str, Any]] = [("csrf", csrf)]
        review = client.json_request("GET", apply_review_path("/ui/management/appliance-apply/review", units))
        try:
            form.extend(apply_review_fields(review))
        except ValueError:
            raise LifecycleError("Appliance Apply review unavailable or invalid.") from None
        if set(units) != set(review["requested_units"]):
            raise LifecycleError("Appliance Apply review omitted an explicitly requested unit.")
        if any(key == "selected_units" and value == "esx_storage" for key, value in form):
            esx_unit = next((item for item in review.get("units", []) if item.get("id") == "esx_storage"), None)
            format_volumes = list((esx_unit or {}).get("format_volumes") or [])
            if format_volumes and not args.confirm_esx_storage_format:
                raise LifecycleError(
                    "ESX Storage apply requires --confirm-esx-storage-format after reviewing the complete disk fingerprint."
                )
            for volume in format_volumes:
                form.append(
                    (
                        "format_confirmations",
                        json.dumps({"volume_id": volume["id"], "confirmation": volume["confirmation"]}, separators=(",", ":")),
                    )
                )
        status, response_body, _headers = client.request(
            "POST",
            "/ui/management/appliance-apply",
            form=form,
            headers={"Accept": "application/json"},
            follow_redirects=False,
            timeout=30,
        )
        if status != 202:
            raise LifecycleError(f"Appliance apply submission failed with HTTP {status}: {summarize_html_response(response_body)}")
        try:
            submission = json.loads(response_body)
        except json.JSONDecodeError as exc:
            raise LifecycleError("Appliance apply submission did not return a JSON master task.") from exc
        job_id = str(submission.get("job_id") or "")
        status_url = str(submission.get("status_url") or (f"/tasks/{job_id}/status" if job_id else ""))
        if not job_id or not status_url:
            raise LifecycleError("Appliance apply submission did not identify the master task.")

        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            task_payload = client.json_request("GET", status_url)
            task = dict(task_payload.get("task") or {})
            if str(task.get("status") or "") not in {"pending", "running"}:
                break
            time.sleep(1)
        else:
            raise LifecycleError(f"Appliance apply task {job_id} did not finish within 180 seconds.")

        if task.get("status") == "succeeded":
            break
        task_error = str(task.get("error") or "")
        if attempt == 0 and task_error.startswith("Desired state changed after task submission:"):
            time.sleep(1)
            continue
        failed_steps = [
            f"{step.get('label')}: {step.get('status')} {step.get('error') or ''}".strip()
            for step in task.get("_children", [])
            if step.get("status") in {"failed", "skipped"}
        ]
        detail = task_error or "; ".join(failed_steps) or "unknown failure"
        raise LifecycleError(f"Appliance apply task {job_id} ended {task.get('status')}: {detail}")

    if task.get("status") != "succeeded":
        raise LifecycleError(f"Appliance apply task {job_id} did not succeed after {attempts} attempts.")
    if not args.allow_dry_run and bool((task.get("result") or {}).get("dry_run")):
        raise LifecycleError("Appliance apply reported dry-run; rerun with --allow-dry-run or enable real adapters for lifecycle validation.")
    return {
        "http_status": status,
        "job_id": job_id,
        "attempts": attempts,
        "selected_units": units,
        "status": task.get("status"),
        "components": [
            {"component": step.get("component_key"), "status": step.get("status")}
            for step in task.get("_children", [])
        ],
    }


def _configure_signed_release_source(
    client: HttpClient,
    args: argparse.Namespace,
    *,
    channel: str,
) -> dict[str, Any]:
    """Update signed release source.

    Args:
        client: Client consumed by configure signed release source.
        args: Parsed command-line options consumed by the operation.
        channel: Channel consumed by configure signed release source.


    Returns:
        The configure signed release source result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    status, body, _headers = client.request("GET", "/appliance-update")
    if status >= 400:
        raise LifecycleError(f"GET /appliance-update failed with HTTP {status}")
    section_match = re.search(
        r'<details\b[^>]*data-update-source-group="atlaso"[^>]*>(.*?)</details>',
        body,
        flags=re.DOTALL,
    )
    if not section_match:
        raise LifecycleError("Atlaso release source group was not found in Appliance Update.")
    section = section_match.group(1)
    source_payload = None
    for button_match in re.finditer(r"<button\b[^>]*>", section, flags=re.DOTALL):
        button = button_match.group(0)
        if 'data-update-source-mode="edit"' not in button or 'data-update-source-kind="atlaso"' not in button:
            continue
        payload_match = re.search(r"data-update-source='([^']*)'", button)
        if not payload_match:
            raise LifecycleError("Atlaso release source edit data was not found.")
        try:
            source_payload = json.loads(html.unescape(payload_match.group(1)))
        except json.JSONDecodeError as exc:
            raise LifecycleError("Atlaso release source edit data was invalid.") from exc
        break
    if source_payload is None:
        raise LifecycleError("No configured Atlaso release source was found.")
    if not isinstance(source_payload, dict):
        raise LifecycleError("Atlaso release source edit data was invalid.")
    source_id = source_payload.get("id")
    source_name = source_payload.get("name")
    priority = source_payload.get("priority")
    if (
        type(source_id) is not int or source_id < 1
        or source_payload.get("kind") != "atlaso"
        or not isinstance(source_name, str) or not source_name.strip()
        or type(priority) is not int
    ):
        raise LifecycleError("Atlaso release source edit data was incomplete.")
    csrf = extract_csrf(body)
    status, response_body, _headers = client.request(
        "POST",
        f"/appliance-update/sources/{source_id}",
        form={
            "csrf": csrf,
            "name": source_name,
            "url": args.signed_release_repository_url.rstrip("/"),
            "priority": str(priority),
            "enabled_present": "1",
            "enabled": "on",
            "channel": channel,
        },
        headers={"X-Atlaso-Autosave": "1", "Accept": "application/json"},
        follow_redirects=False,
    )
    if status != 200:
        raise LifecycleError(
            f"Signed release source update failed with HTTP {status}: {summarize_html_response(response_body)}"
        )
    return {
        "source_id": source_id,
        "source_name": source_name,
        "base_url": args.signed_release_repository_url.rstrip("/"),
        "channel": channel,
    }


def _submit_signed_release_update(
    client: HttpClient,
    *,
    expected_status: str,
    timeout_seconds: int = 360,
) -> dict[str, Any]:
    """Return submit signed release update.

    Args:
        client: Client used to invoke the external or application interface.
        expected_status: Expected status supplied by the caller.
        timeout_seconds: Maximum time to wait, in seconds.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    before = client.json_request("GET", "/tasks/status?size=100")
    before_ids = {str(row.get("id") or "") for row in before.get("tasks", [])}
    status, body, _headers = client.request("GET", "/appliance-update")
    if status >= 400:
        raise LifecycleError(f"GET /appliance-update failed with HTTP {status}")
    csrf = extract_csrf(body)
    status, response_body, _headers = client.request(
        "POST",
        "/appliance-update/run",
        form=[("csrf", csrf), ("selected_streams", "atlaso_release")],
        follow_redirects=False,
        timeout=30,
    )
    if status != 200:
        raise LifecycleError(
            f"Signed release submission failed with HTTP {status}: {summarize_html_response(response_body)}"
        )

    deadline = time.monotonic() + timeout_seconds
    task: dict[str, Any] = {}
    job_id = ""
    while time.monotonic() < deadline:
        if not job_id:
            rows = client.json_request("GET", "/tasks/status?size=100").get("tasks", [])
            created = [
                row
                for row in rows
                if str(row.get("id") or "") not in before_ids and row.get("type") == "appliance-update"
            ]
            if created:
                job_id = str(created[0]["id"])
        if job_id:
            task = dict(client.json_request("GET", f"/tasks/{job_id}/status").get("task") or {})
            if str(task.get("status") or "") not in {"pending", "running"}:
                break
        time.sleep(2)
    else:
        raise LifecycleError("Signed release update did not finish within the lifecycle timeout.")
    if task.get("status") != expected_status:
        detail = task.get("error") or "; ".join(str(value) for value in task.get("error_messages", []))
        raise LifecycleError(
            f"Signed release task {job_id} ended {task.get('status')}; expected {expected_status}: {detail}"
        )
    children = list(task.get("_children") or [])
    if len(children) != 1 or children[0].get("component_key") != "atlaso_release":
        raise LifecycleError(
            f"Signed release task {job_id} did not expose exactly one Atlaso Release child step."
        )
    if children[0].get("status") != expected_status:
        raise LifecycleError(
            f"Signed release child step for {job_id} ended {children[0].get('status')}; "
            f"expected {expected_status}."
        )
    return task


def _check_signed_release_availability(client: HttpClient, *, timeout_seconds: int = 360) -> str:
    """Confirm the configured signed release has an available update before installation.

    Args:
        client: Authenticated appliance client.
        timeout_seconds: Maximum time to wait for the check task.

    Returns:
        The completed check task ID.

    Raises:
        LifecycleError: If the check cannot confirm an available release.
    """
    status, page, _headers = client.request("GET", "/appliance-update")
    if status >= 400:
        raise LifecycleError(f"GET /appliance-update failed with HTTP {status}")
    csrf = extract_csrf(page)
    status, body, _headers = client.request(
        "POST",
        "/appliance-update/check",
        form=[("csrf", csrf), ("selected_streams", "atlaso_release")],
        headers={"Accept": "application/json"},
        follow_redirects=False,
        timeout=30,
    )
    if status != 202:
        raise LifecycleError(f"Signed release check submission failed with HTTP {status}.")
    try:
        submitted = json.loads(body)
    except json.JSONDecodeError as exc:
        raise LifecycleError("Signed release check did not return a valid task identity.") from exc
    job_id = submitted.get("job_id") if isinstance(submitted, dict) else None
    if not isinstance(job_id, str) or re.fullmatch(r"job_[0-9a-f]{12}", job_id) is None:
        raise LifecycleError("Signed release check did not return a valid task identity.")

    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        task = dict(client.json_request("GET", f"/tasks/{job_id}/status").get("task") or {})
        if str(task.get("status") or "") not in {"pending", "running"}:
            break
        time.sleep(2)
    else:
        raise LifecycleError("Signed release availability check did not finish within the lifecycle timeout.")
    if task.get("status") != "succeeded":
        raise LifecycleError(f"Signed release availability check {job_id} did not succeed.")
    children = list(task.get("_children") or [])
    if len(children) != 1 or children[0].get("component_key") != "atlaso_release" or children[0].get("status") != "succeeded":
        raise LifecycleError(f"Signed release availability check {job_id} did not complete its Atlaso Release step.")
    result = task.get("result") or {}
    stream_results = result.get("stream_results") if isinstance(result, dict) else None
    release_result = stream_results.get("atlaso_release") if isinstance(stream_results, dict) else None
    availability = release_result.get("availability") if isinstance(release_result, dict) else None
    if not isinstance(availability, dict) or availability.get("update_available") is not True:
        raise LifecycleError(f"Signed release availability check {job_id} did not confirm an available update.")
    return job_id


def _release_database_identity(args: argparse.Namespace) -> dict[str, Any]:
    """Return release database identity.

    Args:
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    script = """
import hashlib
import json
import os
import sqlite3

database = "/var/lib/atlaso/atlaso.db"
connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
try:
    schema = connection.execute(
        "select type, name, coalesce(sql, '') from sqlite_master "
        "where name not like 'sqlite_%' order by type, name"
    ).fetchall()
    users = connection.execute("select id, username from users order by id").fetchall()
finally:
    connection.close()
canonical_schema = json.dumps(schema, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
print(json.dumps({
    "current_release": os.path.realpath("/opt/atlaso/current"),
    "compatibility_venv": os.path.realpath("/opt/atlaso/.venv"),
    "schema_sha256": hashlib.sha256(canonical_schema).hexdigest(),
    "users": users,
}, sort_keys=True))
"""
    encoded = base64.b64encode(script.strip().encode("utf-8")).decode("ascii")
    result = ssh_command(
        args.appliance_ssh_host,
        args,
        appliance_ssh_command(args, f"printf %s {encoded} | base64 -d | python3 -"),
        role="appliance",
    )
    require_success(result, "release database identity probe")
    try:
        payload = json.loads(result["stdout"])
    except json.JSONDecodeError as exc:
        raise LifecycleError("Release database identity probe did not return JSON.") from exc
    payload["ssh_command"] = result["command"]
    return payload


def _appliance_boot_id(args: argparse.Namespace) -> str:
    """Return the current appliance kernel boot identifier.

    Args:
        args: Lifecycle arguments containing appliance SSH connection details.
    """
    result = ssh_command(
        args.appliance_ssh_host,
        args,
        "cat /proc/sys/kernel/random/boot_id",
        role="appliance",
        appliance_as_root=False,
    )
    require_success(result, "appliance boot identifier probe")
    boot_id = result["stdout"].strip()
    if re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_id) is None:
        raise LifecycleError("Appliance boot identifier probe returned an invalid value.")
    return boot_id


def _reboot_appliance_and_wait(
    client: HttpClient,
    args: argparse.Namespace,
    *,
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Schedule an audited appliance reboot and prove a new ready kernel boot.

    Args:
        client: Authenticated management client used to schedule the reboot.
        args: Lifecycle arguments containing appliance SSH connection details.
        timeout_seconds: Maximum time to prove a new boot and restored front door.
    """
    before_boot_id = _appliance_boot_id(args)
    status, body, _headers = client.request("GET", "/dashboard")
    if status >= 400:
        raise LifecycleError(f"GET /dashboard failed with HTTP {status} before lifecycle reboot.")
    csrf = extract_csrf(body)
    status, response_body, _headers = client.request(
        "POST",
        "/appliance/power/reboot",
        form={"csrf": csrf},
        follow_redirects=False,
    )
    if status != 303:
        raise LifecycleError(
            f"Appliance reboot submission failed with HTTP {status}: {summarize_html_response(response_body)}"
        )

    deadline = time.monotonic() + timeout_seconds
    started = time.monotonic()
    observed_unavailable = False
    while time.monotonic() < deadline:
        try:
            probe = HttpClient(client.base_url).request("GET", "/openapi.json", timeout=5)
            if probe[0] >= 400:
                observed_unavailable = True
        except Exception:  # noqa: BLE001 - reboot intentionally interrupts the management endpoint.
            observed_unavailable = True
        if observed_unavailable or time.monotonic() - started >= 8:
            try:
                after_boot_id = _appliance_boot_id(args)
            except LifecycleError:
                after_boot_id = ""
            if after_boot_id and after_boot_id != before_boot_id:
                try:
                    ready = HttpClient(client.base_url).request("GET", "/openapi.json", timeout=5)
                except Exception:  # noqa: BLE001 - nginx may still be recovering after SSH returns.
                    observed_unavailable = True
                else:
                    if ready[0] == 200:
                        return {
                            "scheduled": True,
                            "endpoint_interrupted": observed_unavailable,
                            "boot_id_changed": True,
                            "openapi_status": ready[0],
                        }
                    observed_unavailable = True
        time.sleep(3)
    raise LifecycleError("Appliance reboot did not produce a new nginx-ready kernel boot within the lifecycle timeout.")


def _signed_release_console_check(args: argparse.Namespace) -> dict[str, Any]:
    """Verify the same local-console service and launcher contract after a release reboot.

    Args:
        args: Lifecycle arguments containing appliance SSH connection details.
    """
    return run_host_checks(args, {"local_console": _local_console_check_command()})


def signed_release_update_check(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return signed release update check.

    Args:
        client: Client consumed by signed release update check.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    parsed_url = urllib.parse.urlparse(args.signed_release_repository_url)
    if parsed_url.scheme != "https" or not parsed_url.netloc:
        raise LifecycleError("--signed-release-repository-url must be an absolute HTTPS base URL.")

    before = _release_database_identity(args)
    preview_source = _configure_signed_release_source(client, args, channel="preview")
    preview_check_task_id = _check_signed_release_availability(client)
    successful_task = _submit_signed_release_update(client, expected_status="succeeded")
    time.sleep(8)
    after_success = _release_database_identity(args)
    if after_success["current_release"] == before["current_release"]:
        raise LifecycleError("The preview lifecycle release did not switch /opt/atlaso/current.")
    successful_transaction = (successful_task.get("result") or {}).get("release_transaction") or {}
    successful_version = str(successful_transaction.get("candidate_version") or successful_transaction.get("release") or "")
    success_health = appliance_health(client, args)
    if success_health["version"]["base_version"] != successful_version:
        raise LifecycleError("The successful release task does not match the host-facing candidate version.")
    success_reboot = _reboot_appliance_and_wait(client, args)
    success_post_reboot_health = appliance_health(client, args)
    if success_post_reboot_health["version"]["base_version"] != successful_version:
        raise LifecycleError("The successful candidate release did not remain active after reboot.")
    success_post_reboot_console = _signed_release_console_check(args)
    after_success_reboot = _release_database_identity(args)
    if after_success_reboot["current_release"] != after_success["current_release"]:
        raise LifecycleError("The successful candidate release link changed after reboot.")

    broken_source = _configure_signed_release_source(client, args, channel="development")
    broken_baseline = _release_database_identity(args)
    development_check_task_id = _check_signed_release_availability(client)
    failed_task = _submit_signed_release_update(client, expected_status="failed")
    time.sleep(4)
    after_rollback = _release_database_identity(args)
    for key in ("current_release", "compatibility_venv", "schema_sha256", "users"):
        if after_rollback[key] != broken_baseline[key]:
            raise LifecycleError(f"Broken release rollback did not restore database/release identity field {key}.")
    transaction = (failed_task.get("result") or {}).get("release_transaction") or {}
    if transaction.get("rolled_back") is not True or transaction.get("rollback_health") is not True:
        raise LifecycleError("Broken release task did not record a healthy automatic rollback.")
    if transaction.get("failure_layer") not in {"nginx_configuration", "management_front_door"}:
        raise LifecycleError("Broken release fixture did not fail at the final nginx/front-door readiness boundary.")
    rollback_health = appliance_health(client, args)
    if rollback_health["version"]["base_version"] != successful_version:
        raise LifecycleError("Automatic rollback did not restore the previous host-facing Atlaso version.")
    rollback_reboot = _reboot_appliance_and_wait(client, args)
    rollback_post_reboot_health = appliance_health(client, args)
    if rollback_post_reboot_health["version"]["base_version"] != successful_version:
        raise LifecycleError("The rolled-back Atlaso version did not remain active after reboot.")
    rollback_post_reboot_console = _signed_release_console_check(args)
    after_rollback_reboot = _release_database_identity(args)
    for key in ("current_release", "compatibility_venv", "schema_sha256", "users"):
        if after_rollback_reboot[key] != after_rollback[key]:
            raise LifecycleError(f"Broken release rollback field {key} changed after reboot.")
    return {
        "preview_source": preview_source,
        "preview_check_task_id": preview_check_task_id,
        "successful_task_id": successful_task.get("id"),
        "installed_release": after_success["current_release"],
        "broken_source": broken_source,
        "development_check_task_id": development_check_task_id,
        "failed_task_id": failed_task.get("id"),
        "verified_key_id": transaction.get("verified_key_id"),
        "bundle_sha256": transaction.get("bundle_sha256"),
        "rolled_back": transaction.get("rolled_back"),
        "failure_layer": transaction.get("failure_layer"),
        "database_identity_restored": True,
        "successful_version": successful_version,
        "successful_reboot": success_reboot,
        "successful_post_reboot_health": success_post_reboot_health,
        "successful_post_reboot_console": success_post_reboot_console,
        "rollback_health": rollback_health,
        "rollback_reboot": rollback_reboot,
        "rollback_post_reboot_health": rollback_post_reboot_health,
        "rollback_post_reboot_console": rollback_post_reboot_console,
    }


def appliance_console_geometry(args: argparse.Namespace) -> dict[str, Any]:
    """Verify the booted appliance framebuffer and tty1 console geometry.

    Args:
        args: Parsed lifecycle arguments containing appliance SSH connection details.

    Returns:
        The observed framebuffer and tty1 geometry with redacted SSH evidence.
    """
    result = ssh_command(
        args.appliance_ssh_host,
        args,
        "cat /sys/class/graphics/fb0/virtual_size && stty -F /dev/tty1 size",
        role="appliance",
    )
    require_success(result, "appliance console geometry")
    observed = [line.strip() for line in result["stdout"].splitlines() if line.strip()]
    if observed != ["1280,800", "50 160"]:
        raise LifecycleError("appliance console geometry did not match the required 1280x800 framebuffer and 50x160 tty1")
    return {
        "framebuffer_virtual_size": observed[0],
        "tty1_rows_columns": observed[1],
        "ssh": result,
    }


def appliance_health(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return appliance health.

    Args:
        client: Client consumed by appliance health.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    openapi = client.request("GET", "/openapi.json")
    if openapi[0] >= 400:
        raise LifecycleError(f"/openapi.json failed with HTTP {openapi[0]}")
    if getattr(args, "routing_wan_only", False):
        version = client.json_request("GET", "/api/v1/version")
    else:
        version = HttpClient(client.base_url).json_request("GET", "/api/v1/version")
    expected_version_fields = {"version", "base_version", "git_commit", "built_at"}
    if set(version) != expected_version_fields:
        raise LifecycleError("/api/v1/version returned an unexpected response shape.")
    if not str(version["version"]).strip() or not str(version["base_version"]).strip():
        raise LifecycleError("/api/v1/version returned an empty appliance version.")
    api_login(client, args)
    dashboard = client.json_request("GET", "/api/v1/dashboard")
    ui_login(client, args)
    ssh = ssh_command(
        args.appliance_ssh_host,
        args,
        "systemctl is-active atlaso && "
        "systemctl is-active atlaso-worker && "
        "systemctl is-enabled atlaso-worker && "
        "curl -fsS http://127.0.0.1:8000/openapi.json >/dev/null",
        role="appliance",
    )
    require_success(ssh, "appliance health SSH probe")
    return {
        "openapi_status": openapi[0],
        "version": version,
        "dashboard_keys": sorted(dashboard.keys()),
        "ssh": ssh,
    }


def direct_dns_a_query_command(name: str, server: str, expected_ip: str) -> str:
    """Return direct dns a query command.

    Args:
        name: Stable name identifying the resource or operation.
        server: Server consumed by direct DNS a query command.
        expected_ip: Expected IP used to verify the result.
    """
    script = f"""
import random
import socket
import struct
import sys

name = {name!r}
server = {server!r}
expected_ip = {expected_ip!r}
query_id = random.randrange(0, 65536)
qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".")) + b"\\0"
packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5)
sock.sendto(packet, (server, 53))
data, _ = sock.recvfrom(512)
if len(data) < 12:
    sys.exit("short DNS response")
response_id, flags, _qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
if response_id != query_id:
    sys.exit("DNS response ID mismatch")
rcode = flags & 0x000F
if rcode != 0:
    sys.exit(f"DNS query failed with rcode {{rcode}}")
offset = 12
while offset < len(data) and data[offset] != 0:
    offset += data[offset] + 1
offset += 5
answers = []
for _ in range(ancount):
    if offset >= len(data):
        break
    if data[offset] & 0xC0 == 0xC0:
        offset += 2
    else:
        while offset < len(data) and data[offset] != 0:
            offset += data[offset] + 1
        offset += 1
    if offset + 10 > len(data):
        break
    rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
    offset += 10
    rdata = data[offset:offset + rdlen]
    offset += rdlen
    if rtype == 1 and rclass == 1 and rdlen == 4:
        answers.append(socket.inet_ntoa(rdata))
print("\\n".join(answers))
if expected_ip not in answers:
    sys.exit(f"expected {{expected_ip}} from {{server}} for {{name}}, got {{answers}}")
"""
    encoded = base64.b64encode(script.strip().encode("utf-8")).decode("ascii")
    return f"printf %s {encoded} | base64 -d | python3 -"


def authoritative_dns_probe_command(
    domain: str, server: str, expected_ip: str, dynamic_hostname: str = "", dynamic_ip: str = ""
) -> str:
    """Return authoritative dns probe command.

    Args:
        domain: Domain consumed by authoritative DNS probe command.
        server: Server consumed by authoritative DNS probe command.
        expected_ip: Expected IP used to verify the result.
        dynamic_hostname: DHCP-learned client name expected to retain AA.
        dynamic_ip: DHCP-learned client address expected to retain PTR lookup.
    """
    script = f'''
import random
import socket
import struct
import time
from ipaddress import ip_address

server = {server!r}
dynamic_hostname = {dynamic_hostname!r}
dynamic_ip = {dynamic_ip!r}

def decode_name(data, offset):
    labels = []
    following = None
    for _ in range(128):
        length = data[offset]
        if length & 0xC0 == 0xC0:
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if following is None:
                following = offset + 2
            offset = pointer
            continue
        assert length & 0xC0 == 0
        offset += 1
        if length == 0:
            return ".".join(labels).lower(), following if following is not None else offset
        labels.append(data[offset:offset + length].decode("ascii").lower())
        offset += length
    raise AssertionError("DNS name compression loop")

def skip_name(data, offset):
    return decode_name(data, offset)[1]

def query(name, qtype, target=server, tcp=False):
    query_id = random.randrange(0, 65536)
    qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".")) + b"\\0"
    packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        if tcp:
            sock.connect((target, 53))
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            def read_exact(size):
                data = b""
                while len(data) < size:
                    part = sock.recv(size - len(data))
                    assert part, "DNS TCP connection closed early"
                    data += part
                return data
            data = read_exact(struct.unpack("!H", read_exact(2))[0])
        else:
            sock.sendto(packet, (target, 53))
            data, _ = sock.recvfrom(4096)
    response_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    assert response_id == query_id
    offset = 12
    for _ in range(qd):
        offset = skip_name(data, offset) + 4
    types = []
    values = []
    for count in (an, ns, ar):
        section = []
        section_values = []
        for _ in range(count):
            offset = skip_name(data, offset)
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            value = None
            if rtype == 1 and rdlen == 4:
                value = socket.inet_ntoa(data[offset:offset + rdlen])
            elif rtype == 12:
                value, _ = decode_name(data, offset)
            offset += rdlen
            section.append(rtype)
            section_values.append((rtype, value))
        types.append(section)
        values.append(section_values)
    return flags, types, values

domain = {domain!r}
expected = [
    (domain, 6, 0, 6, True, None),
    (domain, 2, 0, 2, True, None),
    ("ns1." + domain, 1, 0, 1, True, {expected_ip!r}),
    ("interop-appliance." + domain, 1, 0, 1, True, {expected_ip!r}),
]
if dynamic_hostname:
    for attempt in range(15):
        flags, sections, values = query(dynamic_hostname + "." + domain, 1)
        if flags & 0x000F == 0 and flags & 0x0400 and (1, dynamic_ip) in values[0]:
            break
        time.sleep(1)
    else:
        raise AssertionError((dynamic_hostname, dynamic_ip, flags, values))
    expected.append((dynamic_hostname + "." + domain, 1, 0, 1, True, dynamic_ip))
    if dynamic_ip:
        expected.append((ip_address(dynamic_ip).reverse_pointer, 12, 0, 12, False, dynamic_hostname + "." + domain))
for tcp in (False, True):
    for name, qtype, expected_rcode, expected_type, authoritative, expected_value in expected:
        for _ in range(2):
            flags, sections, values = query(name, qtype, tcp=tcp)
            assert flags & 0x000F == expected_rcode, (name, flags, sections)
            assert expected_type in sections[0], (name, flags, sections)
            if expected_value is not None:
                assert (expected_type, expected_value) in values[0], (name, expected_value, values)
            if authoritative:
                assert flags & 0x0400, (name, flags, sections)
    flags, sections, _ = query("example.com", 1, tcp=tcp)
    assert flags & 0x000F == 0 and sections[0], (flags, sections)

for _ in range(2):
    flags, sections, _ = query("missing-authoritative." + domain, 1)
    assert flags & 0x000F == 3, (flags, sections)
    assert flags & 0x0400, (flags, sections)
    assert 6 in sections[1], (flags, sections)

print("authoritative DNS lifecycle probes passed")
'''
    encoded = base64.b64encode(script.strip().encode("utf-8")).decode("ascii")
    return f"printf %s {encoded} | base64 -d | python3 -"


def recursive_dns_probe_command(server: str, expected_ip: str) -> str:
    """Return recursive dns probe command.

    Args:
        server: Server consumed by recursive DNS probe command.
        expected_ip: Expected IP used to verify the result.
    """
    reverse_name = ip_address(expected_ip).reverse_pointer
    script = f'''
import random
import socket
import struct

server = {server!r}

def skip_name(data, offset):
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1
        if length == 0:
            return offset
        offset += length

def query(name, qtype, tcp=False):
    query_id = random.randrange(0, 65536)
    qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".")) + b"\\0"
    packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        if tcp:
            sock.connect((server, 53))
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            def read_exact(size):
                data = b""
                while len(data) < size:
                    part = sock.recv(size - len(data))
                    assert part, "DNS TCP connection closed early"
                    data += part
                return data
            data = read_exact(struct.unpack("!H", read_exact(2))[0])
        else:
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
    response_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    assert response_id == query_id
    offset = 12
    for _ in range(qd):
        offset = skip_name(data, offset) + 4
    types = []
    for count in (an, ns, ar):
        section = []
        for _ in range(count):
            offset = skip_name(data, offset)
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10 + rdlen
            section.append(rtype)
        types.append(section)
    return flags, types

flags, sections = query({reverse_name!r}, 12)
assert flags & 0x000F == 0, (flags, sections)
assert 12 in sections[0], (flags, sections)

flags, sections = query("example.com", 1)
assert flags & 0x000F == 0, (flags, sections)
assert sections[0], (flags, sections)
print("recursive DNS and PTR lifecycle probes passed")
'''
    encoded = base64.b64encode(script.strip().encode("utf-8")).decode("ascii")
    return f"printf %s {encoded} | base64 -d | python3 -"


def run_host_checks(
    args: argparse.Namespace,
    checks: dict[str, str],
    *,
    appliance_as_root: bool = True,
) -> dict[str, Any]:
    """Run host checks.

    Args:
        args: Parsed command-line options consumed by the operation.
        checks: Checks consumed by run host checks.
        appliance_as_root: Whether appliance as root applies to the operation.


    Returns:
        The run host checks result.
    """
    evidence: dict[str, Any] = {}
    for name, command in checks.items():
        # plink and sudo each parse the remote command. Pass only shell-safe
        # base64 through those layers, then let one guest shell parse the check.
        encoded = base64.b64encode(command.encode("utf-8")).decode("ascii")
        result = ssh_command(
            args.appliance_ssh_host,
            args,
            f"printf %s {encoded} | base64 -d | sh",
            role="appliance",
            appliance_as_root=appliance_as_root,
        )
        require_success(result, f"host {name} check")
        evidence[name] = result
    return evidence


def managed_ldap_helper_authentication_check(args: argparse.Namespace) -> dict[str, Any]:
    """Return managed ldap helper authentication check.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    user_dn = "uid=operator,ou=users,dc=lifecycle-org-a,dc=ldap,dc=atlaso,dc=internal"
    # Keep both passwords out of the remote command. Read them in the guest
    # shell before sudo, which can otherwise consume the helper's stdin.
    helper_command = f"/opt/atlaso/bin/atlaso-helper ldap authenticate --real {user_dn}"
    user = ssh_username(args, "appliance")
    host = args.appliance_ssh_host
    hostkey = ssh_hostkey(host, args, "appliance")
    appliance_password = ssh_password(args, "appliance")
    secrets = [appliance_password, LIFECYCLE_LDAP_PASSWORD]
    if user == "root":
        remote_command = helper_command
        input_bytes = f"{LIFECYCLE_LDAP_PASSWORD}\n".encode("utf-8")
    elif appliance_password:
        remote_script = (
            "IFS= read -r sudo_password || exit 1\n"
            "IFS= read -r ldap_password || exit 1\n"
            "printf '%s\\n' \"$sudo_password\" | sudo -S -p '' -v >/dev/null || exit 1\n"
            f"printf '%s\\n' \"$ldap_password\" | sudo -n env PYTHONUNBUFFERED=1 {helper_command}\n"
        )
        encoded_script = base64.b64encode(remote_script.encode("utf-8")).decode("ascii")
        remote_command = f'sh -c "$(printf %s {encoded_script} | base64 -d)"'
        input_bytes = f"{appliance_password}\n{LIFECYCLE_LDAP_PASSWORD}\n".encode("utf-8")
    else:
        remote_command = f"sudo -n {helper_command}"
        input_bytes = f"{LIFECYCLE_LDAP_PASSWORD}\n".encode("utf-8")

    if appliance_password:
        command = ["plink", "-batch", "-ssh", "-pw", appliance_password, f"{user}@{host}", remote_command]
        if hostkey:
            command[3:3] = ["-hostkey", hostkey]
        redacted_command = redact_sequence(command, secrets)
    else:
        command = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=15"]
        if args.ssh_key:
            command.extend(["-i", args.ssh_key])
        command.extend([f"{user}@{host}", remote_command])
        redacted_command = redact_sequence(command, secrets)
    try:
        completed = subprocess.run(command, input=input_bytes, capture_output=True, timeout=120)
        result = {
            "command": redacted_command,
            "returncode": completed.returncode,
            "stdout": redact_text(completed.stdout.decode("utf-8", errors="replace"), secrets),
            "stderr": redact_text(completed.stderr.decode("utf-8", errors="replace"), secrets),
            "password_transport": "stdin-only",
            "bind_transport": "ldapi:///",
        }
    except subprocess.TimeoutExpired:
        result = {
            "command": redacted_command,
            "returncode": 124,
            "stdout": "",
            "stderr": "Managed LDAP helper authentication timed out after 120 seconds.",
            "password_transport": "stdin-only",
            "bind_transport": "ldapi:///",
        }
    require_success(result, "managed LDAP helper authentication")
    return result


def configure_esx_storage(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Configure one volume and equivalent dual-stack NFS 3 and 4.1 datastores.

    Args:
        client: Client consumed by configure ESX storage.
        args: Parsed command-line options consumed by the operation.
    """
    if not args.esx_storage_test:
        return {"skipped": "--esx-storage-test was not selected"}
    volumes = client.json_request("GET", "/api/v1/esx-storage/volumes")
    volume = next((item for item in volumes if item.get("name") == "lifecycle-esx-data"), None)
    selected_disk: dict[str, Any] = {}
    if volume is None:
        disks = client.json_request("GET", "/api/v1/esx-storage/disks")
        candidates = [item for item in disks if item.get("eligible") and item.get("candidate_type") == "blank_disk"]
        if args.esx_storage_device_id:
            candidates = [item for item in candidates if item.get("stable_device_id") == args.esx_storage_device_id]
        if len(candidates) != 1:
            raise LifecycleError(
                "ESX Storage lifecycle requires exactly one eligible blank disk after --esx-storage-device-id filtering; "
                f"found {len(candidates)}."
            )
        selected_disk = candidates[0]
        volume = client.json_request(
            "POST",
            "/api/v1/esx-storage/volumes",
            json_body={
                "name": "lifecycle-esx-data",
                "source_type": "blank_disk",
                "stable_device_id": selected_disk["stable_device_id"],
                "mount_path": "",
            },
        )
    shares = client.json_request("GET", "/api/v1/esx-storage/shares")
    desired_shares = [
        ("lifecycle-nfs3", "nfs3", "3"),
        ("lifecycle-nfs41", "nfs41", "4.1"),
    ]
    configured_shares: list[dict[str, Any]] = []
    for datastore_name, relative_path, version in desired_shares:
        payload = {
            "datastore_name": datastore_name,
            "volume_id": volume["id"],
            "relative_path": relative_path,
            "preferred_nfs_version": version,
            "interface_name": args.site_interface,
            "address_families": ["ipv4", "ipv6"],
            "ipv4_clients": [args.esx_storage_ipv4_client],
            "ipv6_clients": [args.esx_storage_ipv6_client],
            "enabled": True,
        }
        existing = next((item for item in shares if item.get("datastore_name") == datastore_name), None)
        if existing:
            configured = client.json_request("PATCH", f"/api/v1/esx-storage/shares/{existing['id']}", json_body=payload)
        else:
            configured = client.json_request("POST", "/api/v1/esx-storage/shares", json_body=payload)
        configured_shares.append(configured)
    status = client.json_request(
        "PATCH",
        "/api/v1/esx-storage/status",
        json_body={"enabled": True, "hostname": f"nfs.{args.domain}"},
    )
    return {
        "status": status,
        "volume": volume,
        "selected_disk": selected_disk,
        "shares": configured_shares,
        "ipv4_client": args.esx_storage_ipv4_client,
        "ipv6_client": args.esx_storage_ipv6_client,
    }


def routing_host_check_commands(args: argparse.Namespace) -> dict[str, str]:
    """Return routing host check commands.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    wan_network = str(ip_interface(args.wan_cidr).network)
    return {
        "network": "ip -br addr && ip route",
        "routing_tables": (
            'ip rule show && ip route show table 200 && '
            'ip rule show | grep -E "lookup (200|atlaso_lab)" && '
            f'ip route show table 200 | grep -F "{wan_network}" && '
            '! ip route show table 200 | grep -q "^default" && '
            'sysctl -n net.ipv4.ip_forward | grep "^1$"'
        ),
        "firewall": (
            'nft list chain inet atlaso forward | grep -F "policy drop;" && '
            "nft list ruleset | tee /tmp/atlaso-lifecycle-nft.txt | head -n 200 && "
            'grep -F "comment \\"route-" /tmp/atlaso-lifecycle-nft.txt && '
            'grep -F "masquerade" /tmp/atlaso-lifecycle-nft.txt'
        ),
        "wan": (
            f"sysctl net.ipv4.ip_forward; "
            f"tc qdisc show dev {args.wan_interface}; "
            f"tc qdisc show dev {args.wan_interface} | grep netem | grep delay | grep 25ms"
        ),
    }


def routing_host_state_checks(args: argparse.Namespace) -> dict[str, Any]:
    """Return routing host state checks.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    return run_host_checks(args, routing_host_check_commands(args))


def _local_console_check_command() -> str:
    """Return the appliance console service and launcher readiness check."""
    return (
        "systemctl is-active atlaso-console.service && "
        "systemctl is-enabled atlaso-console.service && "
        "test \"$(systemctl is-enabled getty@tty1.service 2>/dev/null)\" = masked && "
        "test \"$(systemctl show getty@tty2.service -p LoadState --value)\" = loaded && "
        "test \"$(systemctl show getty@tty2.service -p UnitFileState --value)\" != masked && "
        "test -x /opt/atlaso/.venv/bin/atlaso-console && "
        "/opt/atlaso/bin/atlaso-helper console status --real | "
        "grep -F '\"maintenance_isolation\": false'"
    )


def host_state_checks(args: argparse.Namespace) -> dict[str, Any]:
    """Return host state checks.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    site_ip = str(ip_interface(args.site_cidr).ip)
    httpx_probe = base64.b64encode(b"import httpx; print(httpx.__version__)").decode("ascii")
    vcf_sdk_probe = base64.b64encode(
        b'from importlib.metadata import version; assert version("vcf-sdk") == "9.1.1.0"'
    ).decode("ascii")
    powercli_probe = base64.b64encode(
        (
            '$m = Get-Module VCF.PowerCLI -ListAvailable | Where-Object Version -eq "9.1.2.25952617" | '
            'Select-Object -First 1; if (-not $m) { exit 1 }; Import-Module $m.Path -Force; '
            '$configured = Get-PowerCLIConfiguration -Scope AllUsers; if ([bool]$configured.ParticipateInCEIP) { exit 1 }; '
            'if (-not (Get-Command Connect-VIServer -ErrorAction SilentlyContinue)) { exit 1 }'
        ).encode("utf-16le")
    ).decode("ascii")
    checks = {
        **routing_host_check_commands(args),
        "local_console": _local_console_check_command(),
        "vcf_trust_dependencies": (
            f"printf %s {httpx_probe} | base64 -d | /opt/atlaso/.venv/bin/python -"
        ),
        "vcf_automation_tooling": (
            f"printf %s {vcf_sdk_probe} | base64 -d | /opt/atlaso/.venv/bin/python -"
        ),
        "ca": "test -f /etc/atlaso/ca/ca-bundle.pem && openssl x509 -in /etc/atlaso/ca/root-ca.pem -noout -subject",
        "ntpsec": (
            "rpm -q ntpsec && systemctl is-active ntpd.service && "
            "ntpq -pn && ntpq -c rv && ntpq -c ntsinfo && "
            f"test \"$(stat -c '%U:%G %a' /etc/atlaso/ntp/certs/ntp.{args.domain}.key)\" = 'root:ntp 640' && "
            "nft list ruleset | grep -F 'ntpd-' && nft list ruleset | grep -F 'ntpd-nts-'"
        ),
        "kms_external_trust_required": (
            "! systemctl is-active --quiet atlaso-kmip.service && "
            "/opt/atlaso/bin/atlaso-helper kms status | grep -F '\"runtime_state\": \"not-applied\"'"
        ),
        "ldap_files": (
            "for path in "
            "/etc/atlaso/ldap/tls/server.crt "
            "/etc/atlaso/ldap/tls/server.key "
            "/etc/systemd/system/slapd.service.d/atlaso.conf; "
            "do test -f \"$path\" || { echo \"missing $path\"; exit 1; }; done"
        ),
        "ldap_service": "systemctl is-active slapd.service || (systemctl status slapd.service --no-pager; journalctl -u slapd.service -n 100 --no-pager; exit 1)",
        "ldap_listeners": (
            "ss -lnt | grep -E '[:.]636[[:space:]]' && "
            "! ss -lnt | grep -E '[:.]389[[:space:]]'"
        ),
        "ldap_tls": (
            f"timeout 10 openssl s_client -connect {site_ip}:636 "
            f"-servername ldap.{args.domain} -verify_hostname ldap.{args.domain} "
            "-CAfile /etc/atlaso/ca/root.crt -verify_return_error </dev/null"
        ),
        "ldap_suffixes_and_nested_groups": (
            "ldapsearch -LLL -Y EXTERNAL -H ldapi:/// "
            "-b dc=lifecycle-org-a,dc=ldap,dc=atlaso,dc=internal '(uid=operator)' dn && "
            "ldapsearch -LLL -Y EXTERNAL -H ldapi:/// "
            "-b dc=lifecycle-org-b,dc=ldap,dc=atlaso,dc=internal '(uid=operator)' dn && "
            "ldapsearch -LLL -Y EXTERNAL -H ldapi:/// "
            "-b ou=groups,dc=lifecycle-org-a,dc=ldap,dc=atlaso,dc=internal "
            "'(cn=Lifecycle Nested Administrators)' member"
        ),
        "ldap_vcenter_group_projection": (
            "set -eu; "
            "base='dc=lifecycle-org-a,dc=ldap,dc=atlaso,dc=internal'; "
            "direct=$(ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H ldapi:/// "
            '-b "ou=vcenter-groups,$base" '
            "'(&(objectClass=groupOfUniqueNames)(cn=Lifecycle Operators))' uniqueMember entryUUID); "
            'printf "%s\\n" "$direct" | grep -F "uniqueMember: uid=operator,ou=users,$base"; '
            'printf "%s\\n" "$direct" | grep -E "^entryUUID: [0-9a-f-]+$"; '
            "nested=$(ldapsearch -LLL -o ldif-wrap=no -Y EXTERNAL -H ldapi:/// "
            '-b "ou=vcenter-groups,$base" '
            "'(&(objectClass=groupOfUniqueNames)(cn=Lifecycle Nested Administrators))' uniqueMember); "
            'printf "%s\\n" "$nested" | grep -F "uniqueMember: cn=Lifecycle Operators,ou=vcenter-groups,$base"'
        ),
        "vcf_backups": (
            "test -f /etc/ssh/sshd_config.d/atlaso-vcf-backups.conf && "
            "grep -F Match\\ User\\ vcf-backup /etc/ssh/sshd_config.d/atlaso-vcf-backups.conf && "
            "grep -F ForceCommand\\ internal-sftp /etc/ssh/sshd_config.d/atlaso-vcf-backups.conf && "
            "id vcf-backup && "
            "test -d /mnt/atlaso-vcf-backups/backups && "
            "systemctl is-active sshd"
        ),
    }
    checks["dnsmasq"] = "test -f /etc/atlaso/dnsmasq.d/atlaso.conf && systemctl is-active dnsmasq"
    if args.esx_storage_test:
        site_ipv6 = str(ip_interface(args.site_ipv6_cidr).ip)
        ipv4_target = f"nfs-{site_ip.replace('.', '-')}.{args.domain}"
        ipv6_token = "-".join(format(int(group, 16), "x") for group in ip_interface(args.site_ipv6_cidr).ip.exploded.split(":"))
        ipv6_target = f"nfs-{ipv6_token}.{args.domain}"
        checks["esx_storage"] = (
            "systemctl is-active rpcbind.service && systemctl is-active nfs-server.service && "
            "/opt/atlaso/bin/atlaso-helper esx-storage status --real && "
            "exportfs -v && grep -F lifecycle-nfs3 /etc/exports.d/atlaso-esx-storage.exports && "
            "grep -F lifecycle-nfs41 /etc/exports.d/atlaso-esx-storage.exports && "
            "ss -lnt | grep -E ':(111|2049|20048)[[:space:]]' && "
            "nft list ruleset | grep -F esx-nfs- && "
            f"dig +short A {ipv4_target} @127.0.0.1 | grep -Fx {site_ip} && "
            f"dig +short AAAA {ipv6_target} @127.0.0.1 | grep -Fx {site_ipv6}"
        )
    evidence = run_host_checks(args, checks)
    evidence.update(
        run_host_checks(
            args,
            {
                "vcf_powercli_user": (
                    f"pwsh -NoLogo -NoProfile -NonInteractive -EncodedCommand {powercli_probe}"
                )
            },
            appliance_as_root=False,
        )
    )
    return evidence


def authoritative_dns_state_check(args: argparse.Namespace) -> dict[str, Any]:
    """Return authoritative dns state check.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    site_ip = str(ip_interface(args.site_cidr).ip)
    if args.skip_client_checks or not args.client_a_host:
        return {"skipped": "client A host not provided"}
    refresh = ssh_command(
        args.client_a_host,
        args,
        'ELEV="$(command -v sudo || true)"; ${ELEV:+$ELEV }/usr/local/sbin/atlaso-refresh-test-dhcp; printf "HOST=%s\\n" "$(hostname -s)"; ip -4 -o addr show dev eth1',
        role="client",
    )
    require_success(refresh, "client A DHCP hostname refresh")
    hostname_match = re.search(r"^HOST=([^\s]+)$", refresh["stdout"], re.MULTILINE)
    client_hostname = hostname_match[1].lower() if hostname_match else ""
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", client_hostname):
        raise LifecycleError("Client A DHCP hostname is invalid for the authoritative DNS probe.")
    address_match = re.search(r"\binet (\d+\.\d+\.\d+\.\d+)/\d+", refresh["stdout"])
    if address_match is None:
        raise LifecycleError("Client A has no IPv4 DHCP address for the authoritative DNS probe.")
    authoritative = ssh_command(
        args.client_a_host,
        args,
        authoritative_dns_probe_command(args.domain, site_ip, site_ip, client_hostname, address_match[1]),
        role="client",
    )
    if authoritative["returncode"] != 0:
        # Preserve bounded appliance evidence before the lifecycle runner
        # cleans its VMs; a DNS reply alone cannot distinguish a missing
        # lease callback from a backend hostsdir or reload failure.
        commands = {
            "config": "cat /etc/atlaso/dnsmasq.d/atlaso.conf",
            "lease": "cat /var/lib/atlaso/dnsmasq/dhcp.leases",
            "mirrors": "cat /var/lib/atlaso-dns-authoritative-leases/*.hosts",
            "mirror_modes": "stat -c '%a %U:%G %n' /var/lib/atlaso /var/lib/atlaso/dnsmasq /var/lib/atlaso-dns-authoritative-leases /var/lib/atlaso-dns-authoritative-leases/*.hosts",
            "journal": "journalctl -u dnsmasq.service --no-pager -n 100",
            "backend_journal": "journalctl -u atlaso-dns-authoritative.service --no-pager -n 60",
            "backend": "systemctl is-active atlaso-dns-authoritative.service",
        }
        diagnostic = {"client_refresh": {
            "stdout": refresh.get("stdout", "")[-500:],
            "stderr": refresh.get("stderr", "")[-500:],
        }}
        for key, command in commands.items():
            remote_command = appliance_ssh_command(args, command) if key in {"lease", "mirrors", "mirror_modes", "backend_journal"} else command
            result = ssh_command(
                args.appliance_ssh_host, args, remote_command, role="appliance", appliance_as_root=False
            )
            lines = result.get("stdout", "").splitlines()
            if key == "config":
                lines = [line for line in lines if line.startswith((
                    "dhcp-script=", "script-on-renewal", "dhcp-ignore-names=", "dhcp-range=",
                    "dhcp-option=tag:",
                ))][:25]
            elif key == "lease":
                lines = [line for line in lines if address_match[1] in line][:4]
            elif key == "journal":
                lines = [line for line in lines if any(
                    word in line.lower() for word in ("script", "lease", "error")
                )][-20:]
            else:
                lines = lines[:20]
            diagnostic[key] = {"exit": result["returncode"], "lines": lines,
                               "stderr": result.get("stderr", "")[-300:]}
        raise LifecycleError(
            f"client A authoritative DNS probe failed: {authoritative.get('stderr', '').strip()}; "
            f"appliance diagnostic: {json.dumps(diagnostic, sort_keys=True)}"
        )
    require_success(authoritative, "client A authoritative DNS probe")
    return {"authoritative": authoritative}


def recursive_dns_state_check(args: argparse.Namespace) -> dict[str, Any]:
    """Return recursive dns state check.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    site_ip = str(ip_interface(args.site_cidr).ip)
    recursive = ssh_command(
        args.appliance_ssh_host,
        args,
        recursive_dns_probe_command("127.0.0.1", site_ip),
        role="appliance",
    )
    require_success(recursive, "appliance recursive DNS and PTR probe")
    return {"recursive_and_ptr": recursive}


def vcf_backup_client_check(args: argparse.Namespace) -> dict[str, Any]:
    """Return vcf backup client check.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    if not args.client_a_host:
        return {"skipped": "client A host not provided"}
    site = ip_interface(args.site_cidr)
    site_ip = str(site.ip)
    wan = ip_interface(args.wan_cidr)
    password = args.vcf_backup_password
    command = (
        f"ip route replace {wan.network} via {site_ip} dev eth1 2>/dev/null || true; "
        f"nc -z -w 5 {site_ip} 22; "
        "if command -v sshpass >/dev/null 2>&1; then "
        f"printf 'pwd\\nls\\nquit\\n' | sshpass -p '{password}' "
        f"sftp -oBatchMode=no -oStrictHostKeyChecking=no -oUserKnownHostsFile=/dev/null -P 22 vcf-backup@{site_ip}; "
        "else "
        "PASS_FILE=$(mktemp); ASKPASS=$(mktemp); "
        f"printf '%s\\n' '{password}' > \"$PASS_FILE\"; "
        "printf '#!/bin/sh\\ncat \"$PASS_FILE\"\\n' > \"$ASKPASS\"; chmod 700 \"$ASKPASS\"; "
        "export PASS_FILE ASKPASS SSH_ASKPASS=\"$ASKPASS\" SSH_ASKPASS_REQUIRE=force DISPLAY=none; "
        f"printf 'pwd\\nls\\nquit\\n' | setsid -w sftp -oBatchMode=no -oStrictHostKeyChecking=no -oUserKnownHostsFile=/dev/null -P 22 vcf-backup@{site_ip}; "
        "rc=$?; rm -f \"$PASS_FILE\" \"$ASKPASS\"; exit $rc; "
        "fi"
    )
    result = ssh_command(args.client_a_host, args, command, role="client", redact_values=[password])
    require_success(result, "client A VCF Backup SFTP probe")
    return {"client_a_sftp": result, "target": f"vcf-backup@{site_ip}:22"}


def vcf_depot_auth_check(client: HttpClient, args: argparse.Namespace, password: str | None = None) -> dict[str, Any]:
    """Return vcf depot auth check.

    Args:
        client: Client used to invoke the external or application interface.
        args: Parsed command-line arguments.
        password: Password supplied for the immediate authenticated operation.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    password = password or args.vcf_depot_password
    site_ip = str(ip_interface(args.site_cidr).ip)
    depot_url = f"https://{site_ip}"
    artifact_command = (
        "install -d -m 0755 /mnt/atlaso-vcf-offline-depot/PROD && "
        "printf lifecycle-auth-ok >/mnt/atlaso-vcf-offline-depot/PROD/lifecycle-auth.txt && "
        "chmod 0755 /mnt/atlaso-vcf-offline-depot /mnt/atlaso-vcf-offline-depot/PROD && "
        "chmod 0644 /mnt/atlaso-vcf-offline-depot/PROD/lifecycle-auth.txt"
    )
    artifact_result = ssh_command(args.appliance_ssh_host, args, artifact_command, role="appliance")
    require_success(artifact_result, "VCF depot lifecycle artifact creation")
    if args.skip_client_checks or not args.client_a_host:
        depot_client = HttpClient(depot_url)
        status, login_body, _headers = depot_client.request("GET", "/PROD/login?next=/PROD/")
        if status != 200:
            raise LifecycleError(f"VCF depot login page failed with HTTP {status}")
        csrf = extract_csrf(login_body)
        status, _body, _headers = depot_client.request(
            "POST",
            "/PROD/login",
            form={"username": "vcf-depot", "password": password, "csrf": csrf, "next": "/PROD/"},
            follow_redirects=False,
        )
        browser_status, browser_body, _headers = depot_client.request("GET", "/PROD/")
        if status != 303 or browser_status != 200 or "VCF Offline Depot" not in browser_body:
            raise LifecycleError(f"VCF depot browser session failed with login={status}, page={browser_status}")
        basic_value = base64.b64encode(f"vcf-depot:{password}".encode("utf-8")).decode("ascii")
        basic_headers = {"Authorization": f"Basic {basic_value}", "Accept": "*/*"}
        invalid_value = base64.b64encode(b"vcf-depot:not-the-password").decode("ascii")
        invalid_status = HttpClient(depot_url).request(
            "GET", "/PROD/", headers={"Authorization": f"Basic {invalid_value}", "Accept": "*/*"}, follow_redirects=False
        )[0]
        basic_status = HttpClient(depot_url).request("GET", "/PROD/", headers=basic_headers, follow_redirects=False)[0]
        if invalid_status != 401 or basic_status != 200:
            raise LifecycleError(f"VCF depot Basic auth returned invalid={invalid_status}, valid={basic_status}")
        return {"browser_status": browser_status, "basic_status": basic_status, "invalid_status": invalid_status, "artifact": artifact_result}
    quoted_password_form = shell_single_quote(f"password={password}")
    valid_basic = base64.b64encode(f"vcf-depot:{password}".encode("utf-8")).decode("ascii")
    invalid_basic = base64.b64encode(b"vcf-depot:not-the-password").decode("ascii")
    command = (
        f"login=$(curl -kisS '{depot_url}/PROD/login?next=/PROD/'); "
        "csrf=$(printf '%s\\n' \"$login\" | grep -o 'name=\"csrf\" value=\"[^\"]*\"' | head -n1 | cut -d'\"' -f4); "
        "cookie=$(printf '%s\\n' \"$login\" | sed -n 's/^[Ss]et-[Cc]ookie: \\([^;]*\\).*/\\1/p' | tail -n1); "
        "test -n \"$csrf\"; test -n \"$cookie\"; "
        f"post=$(curl -kisS -H \"Cookie: $cookie\" "
        f"--data-urlencode username=vcf-depot --data-urlencode {quoted_password_form} --data-urlencode csrf=\"$csrf\" "
        f"--data-urlencode next=/PROD/ {depot_url}/PROD/login); "
        "printf '%s\\n' \"$post\" | head -n1 | grep -E ' 303 '; "
        "session_cookie=$(printf '%s\\n' \"$post\" | sed -n 's/^[Ss]et-[Cc]ookie: \\([^;]*\\).*/\\1/p' | tail -n1); "
        "test -n \"$session_cookie\"; "
        f"curl -kfsS -H \"Cookie: $session_cookie\" {depot_url}/PROD/ | grep -F 'VCF Offline Depot'; "
        f"test \"$(curl -ksS -o /dev/null -w '%{{http_code}}' -H 'Authorization: Basic {invalid_basic}' {depot_url}/PROD/lifecycle-auth.txt)\" = 401; "
        f"curl -kfsS -H 'Authorization: Basic {valid_basic}' {depot_url}/PROD/lifecycle-auth.txt | grep -F lifecycle-auth-ok; "
        f"wget -qO- --no-check-certificate --header 'Authorization: Basic {valid_basic}' {depot_url}/PROD/lifecycle-auth.txt | grep -F lifecycle-auth-ok"
    )
    client_result = ssh_command(args.client_a_host, args, command, role="client", redact_values=[password])
    require_success(client_result, "client A VCF depot curl and wget probes")
    return {
        "browser_status": 200,
        "basic_status": 200,
        "invalid_status": 401,
        "artifact": artifact_result,
        "client_a": client_result,
        "target": f"{depot_url}/PROD/lifecycle-auth.txt",
    }


def rotate_vcf_depot_password_without_depot_apply(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return rotate vcf depot password without depot apply.

    Args:
        client: Client consumed by rotate VCF depot password without depot apply.
        args: Parsed command-line options consumed by the operation.
    """
    stage = stage_vcf_depot_password(client, args, args.vcf_depot_new_password)
    apply = apply_units(client, ["local_users"], args)
    site_ip = str(ip_interface(args.site_cidr).ip)
    old_basic = base64.b64encode(f"vcf-depot:{args.vcf_depot_password}".encode("utf-8")).decode("ascii")
    old_probe = ssh_command(
        args.client_a_host,
        args,
        f"test \"$(curl -ksS -o /dev/null -w '%{{http_code}}' -H 'Authorization: Basic {old_basic}' https://{site_ip}/PROD/)\" = 401",
        role="client",
        redact_values=[args.vcf_depot_password],
    )
    require_success(old_probe, "old VCF depot password rejection")
    verification = vcf_depot_auth_check(client, args, args.vcf_depot_new_password)
    return {"stage": stage, "apply": apply, "old_password_status": 401, "old_password_probe": old_probe, "new_password": verification}


def shell_single_quote(value: str) -> str:
    """Return shell single quote.

    Args:
        value: Candidate value consumed by shell single quote.
    """
    return "'" + value.replace("'", "'\"'\"'") + "'"


def verify_certificate_signed_by_root(certificate_pem: str, root_ca_pem: str, common_name: str) -> dict[str, Any]:
    """Validate certificate signed by root.

    Args:
        certificate_pem: Certificate pem consumed by verify certificate signed by root.
        root_ca_pem: Root ca pem consumed by verify certificate signed by root.
        common_name: Common name consumed by verify certificate signed by root.


    Returns:
        The verify certificate signed by root result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if x509 is None:
        raise LifecycleError("cryptography is required to verify the issued lifecycle client certificate.")
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("utf-8"))
    root = x509.load_pem_x509_certificate(root_ca_pem.encode("utf-8"))
    if certificate.issuer != root.subject:
        raise LifecycleError("Issued client certificate issuer does not match the Atlaso root CA.")
    root.public_key().verify(
        certificate.signature,
        certificate.tbs_certificate_bytes,
        padding.PKCS1v15(),
        certificate.signature_hash_algorithm,
    )
    subject_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = subject_names[0].value if subject_names else ""
    if subject_cn != common_name:
        raise LifecycleError(f"Issued client certificate CN {subject_cn!r} does not match {common_name!r}.")
    return {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "serial_number": format(certificate.serial_number, "x"),
        "not_after": certificate.not_valid_after_utc.isoformat(),
    }


def ca_client_certificate_check(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return ca client certificate check.

    Args:
        client: Client consumed by CA client certificate check.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    if not args.client_a_host:
        return {"skipped": "client A host not provided"}
    ca_client = authenticated_ui_client(client, args)
    common_name = f"client-a.{args.domain}"
    status, body, _headers = ca_client.request("GET", "/certificate-authority")
    if status >= 400:
        raise LifecycleError(f"GET /certificate-authority failed with HTTP {status}")
    certificate_id = extract_ca_certificate_id(body, common_name)
    status, certificate_pem, _headers = ca_client.request("GET", f"/certificate-authority/certificates/{certificate_id}/downloads/certificate.pem")
    if status >= 400 or "BEGIN CERTIFICATE" not in certificate_pem:
        raise LifecycleError(f"CA issued certificate download failed with HTTP {status}")
    status, root_ca_pem, _headers = ca_client.request("GET", "/certificate-authority/downloads/root-ca.pem")
    if status >= 400 or "BEGIN CERTIFICATE" not in root_ca_pem:
        raise LifecycleError(f"CA root certificate download failed with HTTP {status}")
    crypto_summary = verify_certificate_signed_by_root(certificate_pem, root_ca_pem, common_name)
    cookie_header = session_cookie_header(ca_client)
    ca_request_url = (args.client_ca_request_url or ca_client.base_url).rstrip("/")
    ca_request_host = urllib.parse.urlparse(ca_request_url).hostname or ""
    ca_probe_setup = client_ca_probe_setup(args.client_ca_request_interface, args.client_ca_request_cidr, ca_request_host)
    elevate = elevation_probe()
    command = (
        f"ELEV=\"$({elevate})\"; "
        "test -n \"$ELEV\"; "
        f"{ca_probe_setup}"
        "http_code=$(curl -k -sS --connect-timeout 10 --max-time 30 -o /dev/null -w '%{http_code}' "
        f"-H {shell_single_quote('Cookie: ' + cookie_header)} "
        f"{ca_request_url}/certificate-authority/certificates/{certificate_id}/downloads/certificate.pem); "
        "echo \"$http_code\"; test \"$http_code\" = \"200\""
    )
    download_result = ssh_command(args.client_a_host, args, command, role="client", redact_values=[cookie_header])
    require_success(download_result, "client A CA certificate download")
    return {
        "common_name": common_name,
        "certificate_id": certificate_id,
        "certificate": {**certificate_summary(certificate_pem), "signature_verification": crypto_summary},
        "client_a_download": download_result,
    }


def elevation_probe() -> str:
    """Return elevation probe."""
    return "if command -v sudo >/dev/null 2>&1; then echo 'sudo -n'; elif command -v doas >/dev/null 2>&1; then echo 'doas -n'; else echo ''; fi"


def second_host_address(cidr: str) -> str:
    """Return second host address.

    Args:
        cidr: Cidr consumed by second host address.
    """
    return host_address(cidr, 2)


def host_address(cidr: str, host_offset: int) -> str:
    """Return host address.

    Args:
        cidr: Cidr consumed by host address.
        host_offset: Host offset consumed by host address.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    network = ip_interface(cidr).network
    if host_offset <= 0 or host_offset >= network.num_addresses - 1:
        raise LifecycleError(f"Network {network} is too small for host offset {host_offset}.")
    return str(ip_address(int(network.network_address) + host_offset))


def pxe_client_ip(args: argparse.Namespace) -> str:
    """Return pxe client ip.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    if args.pxe_client_ip:
        return args.pxe_client_ip
    network = ip_interface(args.site_cidr).network
    offset = 210 if network.num_addresses > 212 else max(2, network.num_addresses - 3)
    return host_address(args.site_cidr, offset)


def client_b_wan_setup_command(args: argparse.Namespace, *, include_site_route: bool = True, include_vlan_route: bool = False) -> str:
    """Return client b wan setup command.

    Args:
        args: Parsed command-line options consumed by the operation.
        include_site_route: Whether include site route applies to the operation.
        include_vlan_route: Whether include VLAN route applies to the operation.
    """
    site = ip_interface(args.site_cidr)
    vlan = ip_interface(args.vlan_cidr)
    wan = ip_interface(args.wan_cidr)
    wan_ip = str(wan.ip)
    wan_peer_ip = second_host_address(args.wan_cidr)
    routes: list[str] = []
    if include_site_route:
        routes.append(f"$ELEV ip route replace {site.network} via {wan_ip} dev eth1 &&")
    if include_vlan_route:
        routes.append(f"$ELEV ip route replace {vlan.network} via {wan_ip} dev eth1 &&")
    return (
        f"ELEV=\"$({elevation_probe()})\" && test -n \"$ELEV\" && "
        f"$ELEV ip addr replace {wan_peer_ip}/{wan.network.prefixlen} dev eth1 && "
        "$ELEV ip link set eth1 up && "
        f"{' '.join(routes)} "
        "ip -br addr && ip route"
    )


def client_a_access_to_wan_command(args: argparse.Namespace, *, expect_success: bool) -> str:
    """Return client a access to wan command.

    Args:
        args: Parsed command-line options consumed by the operation.
        expect_success: Whether expect success applies to the operation.
    """
    site = ip_interface(args.site_cidr)
    wan = ip_interface(args.wan_cidr)
    site_ip = str(site.ip)
    site_peer_ip = second_host_address(args.site_cidr)
    if site_peer_ip == site_ip:
        site_peer_ip = host_address(args.site_cidr, 1)
    wan_peer_ip = second_host_address(args.wan_cidr)
    probe = f"ping -c 2 -W 2 {wan_peer_ip}"
    if not expect_success:
        probe = '{ ' + probe + '; rc=$?; test "$rc" -eq 1; }'
    return (
        f"ELEV=\"$({elevation_probe()})\" && test -n \"$ELEV\" && "
        f"$ELEV ip addr replace {site_peer_ip}/{site.network.prefixlen} dev eth1 && "
        "$ELEV ip link set eth1 up && "
        f"$ELEV ip route replace {wan.network} via {site_ip} dev eth1 && "
        f"{probe}"
    )


def client_a_route_role_to_wan_command(args: argparse.Namespace, *, expect_success: bool = True) -> str:
    """Return client a route role to wan command.

    Args:
        args: Parsed command-line options consumed by the operation.
        expect_success: Whether the forwarding probe must succeed.
    """
    vlan = ip_interface(args.vlan_cidr)
    wan = ip_interface(args.wan_cidr)
    vlan_peer_ip = second_host_address(args.vlan_cidr)
    vlan_ip = str(vlan.ip)
    wan_peer_ip = second_host_address(args.wan_cidr)
    probe = f"ping -c 2 -W 2 {wan_peer_ip}"
    if not expect_success:
        probe = '{ ' + probe + '; rc=$?; test "$rc" -eq 1; }'
    return (
        f"ELEV=\"$({elevation_probe()})\" && test -n \"$ELEV\" && "
        "$ELEV modprobe 8021q && "
        f"{{ ip link show dev eth2.{args.vlan_id} >/dev/null 2>&1 || "
        f"$ELEV ip link add link eth2 name eth2.{args.vlan_id} type vlan id {args.vlan_id}; }} && "
        f"$ELEV ip addr replace {vlan_peer_ip}/{vlan.network.prefixlen} dev eth2.{args.vlan_id} && "
        f"$ELEV ip link set eth2 up && $ELEV ip link set eth2.{args.vlan_id} up && "
        f"$ELEV ip route replace {wan.network} via {vlan_ip} dev eth2.{args.vlan_id} && "
        f"{probe}"
    )


def access_routing_blocked_check(args: argparse.Namespace) -> dict[str, Any]:
    """Return access routing blocked check.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    if not args.client_a_host or not args.client_b_host:
        return {"skipped": "client hosts not provided"}
    client_b = ssh_command(args.client_b_host, args, client_b_wan_setup_command(args), role="client")
    require_success(client_b, "client B WAN setup before access routing rule")
    client_a = ssh_command(args.client_a_host, args, client_a_access_to_wan_command(args, expect_success=False), role="client")
    require_success(client_a, "client A access-to-WAN expected block")
    return {"client_b_setup": client_b, "client_a_blocked": client_a}


def access_routing_allowed_check(args: argparse.Namespace) -> dict[str, Any]:
    """Prove the explicit Access permission forwards packets to the WAN peer.

    Args:
        args: Lifecycle client and interface identities.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    if not args.client_a_host or not args.client_b_host:
        return {"skipped": "client hosts not provided"}
    client_b = ssh_command(args.client_b_host, args, client_b_wan_setup_command(args), role="client")
    require_success(client_b, "client B WAN setup after access routing rule")
    client_a = ssh_command(args.client_a_host, args, client_a_access_to_wan_command(args, expect_success=True), role="client")
    require_success(client_a, "client A access-to-WAN allowed")
    return {"client_b_setup": client_b, "client_a_allowed": client_a}


def route_role_gateway_blocked_check(args: argparse.Namespace) -> dict[str, Any]:
    """Verify a Route VLAN cannot use the WAN gateway automatically.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    if not args.client_a_host or not args.client_b_host:
        return {"skipped": "client hosts not provided"}
    client_b = ssh_command(args.client_b_host, args, client_b_wan_setup_command(args, include_site_route=False, include_vlan_route=True), role="client")
    require_success(client_b, "client B WAN route-role setup")
    client_a = ssh_command(args.client_a_host, args, client_a_route_role_to_wan_command(args, expect_success=False), role="client")
    require_success(client_a, "client A route-role VLAN-to-WAN expected block")
    return {"client_b_setup": client_b, "client_a_blocked": client_a}


def route_role_allow_payload(args: argparse.Namespace) -> dict[str, Any]:
    """Describe the lifecycle-owned explicit Route gateway allow.

    Args:
        args: Lifecycle interface identities.
    """
    return {
        "name": "Lifecycle route-role gateway allow",
        "enabled": True,
        "source_interface": f"{args.trunk_interface}.{args.vlan_id}",
        "destination_interface": args.wan_interface,
        "priority": 100,
        "description": "Lifecycle check that Route VLAN gateway forwarding requires an explicit allow.",
        "policy": "allow",
        "ip_family": 4,
    }


def remove_stale_route_role_allow(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Remove an interrupted prior run's allow before the first Route probe.

    Args:
        client: Authenticated appliance client.
        args: Lifecycle interface identities.
    """
    payload = route_role_allow_payload(args)
    existing = client.json_request("GET", "/api/v1/routing-permissions")
    matches = [row for row in existing if row.get("name") == payload["name"] and not row.get("generated")]
    if not matches:
        return {"removed": False}
    if len(matches) != 1 or any(matches[0].get(key) != payload[key] for key in (
        "source_interface", "destination_interface", "priority", "description",
        "enabled", "policy", "ip_family"
    )):
        raise LifecycleError("A route-role allow name collision needs manual review before lifecycle cleanup")
    removed = remove_route_role_allow(client, matches[0]["id"])
    return {"removed": True, **removed}


def configure_route_role_allow(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Allow Route VLAN traffic through the configured gateway explicitly.

    Args:
        client: Authenticated appliance client.
        args: Lifecycle interface identities.
    """
    payload = route_role_allow_payload(args)
    existing = client.json_request("GET", "/api/v1/routing-permissions")
    saved = next((row for row in existing if row.get("name") == payload["name"] and not row.get("generated")), None)
    if saved is None:
        result = client.json_request("POST", "/api/v1/routing-permissions", json_body=payload)
    else:
        result = client.json_request("PUT", f"/api/v1/routing-permissions/{saved['id']}", json_body=payload)
    if result.get("policy") != "allow" or result.get("apply_state") not in {"pending", "applied"}:
        raise LifecycleError("Route-role gateway allow was not saved as enforceable intent")
    return {"id": result["id"], "source_interface": payload["source_interface"]}


def route_role_gateway_allowed_check(args: argparse.Namespace) -> dict[str, Any]:
    """Prove the explicit Route gateway allow reaches the host.

    Args:
        args: Lifecycle client and interface identities.
    """
    if args.skip_client_checks or not args.client_a_host or not args.client_b_host:
        return {"skipped": "Route gateway test needs both lifecycle clients"}
    client_b = ssh_command(args.client_b_host, args, client_b_wan_setup_command(args, include_site_route=False, include_vlan_route=True), role="client")
    require_success(client_b, "client B WAN route-role setup after explicit allow")
    client_a = ssh_command(args.client_a_host, args, client_a_route_role_to_wan_command(args), role="client")
    require_success(client_a, "client A explicit route-role gateway allow")
    return {"client_b_setup": client_b, "client_a_allowed": client_a}


def remove_route_role_allow(client: HttpClient, rule_id: int | str) -> dict[str, Any]:
    """Remove the exact lifecycle-owned Route gateway permission.

    Args:
        client: Authenticated appliance client.
        rule_id: Exact saved override created by this lifecycle scenario.
    """
    status, _body, _headers = client.request("DELETE", f"/api/v1/routing-permissions/{rule_id}")
    if status != 204:
        raise LifecycleError(f"Route-role gateway allow removal failed with HTTP {status}")
    return {"removed_rule_id": rule_id}


def client_checks(args: argparse.Namespace) -> dict[str, Any]:
    """Return client checks.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    evidence: dict[str, Any] = {}
    site = ip_interface(args.site_cidr)
    wan = ip_interface(args.wan_cidr)
    site_ip = str(site.ip)
    wan_ip = str(wan.ip)
    wan_peer_ip = second_host_address(args.wan_cidr)
    elevate = elevation_probe()
    if args.client_b_host:
        command = client_b_wan_setup_command(args) + f"; ping -c 2 {wan_ip}"
        result = ssh_command(args.client_b_host, args, command, role="client")
        require_success(result, "client B WAN probe")
        evidence["client_b"] = result
    else:
        evidence["client_b"] = {"skipped": "client B host not provided"}
    if args.client_a_host:
        command = (
            f"ELEV=\"$({elevate})\"; "
            "$ELEV /usr/local/sbin/atlaso-refresh-test-dhcp 2>/dev/null || /usr/local/sbin/atlaso-refresh-test-dhcp 2>/dev/null || true; "
            f"$ELEV ip route replace {wan.network} via {site_ip} dev eth1; "
            "ip -br addr; "
            "getent hosts interop-appliance.atlaso.internal; "
            f"nslookup interop-appliance.{args.domain} {site_ip}; "
            f"ping -c 2 {site_ip}; "
            f"ping -c 2 {wan_peer_ip}; "
            f"traceroute -n {wan_peer_ip} 2>/dev/null || true; "
            "resolvectl status 2>/dev/null || true"
        )
        result = ssh_command(args.client_a_host, args, command, role="client")
        require_success(result, "client A DNS/DHCP probe")
        evidence["client_a"] = result
    else:
        evidence["client_a"] = {"skipped": "client A host not provided"}
    return evidence


def dhcp_pool_verification_check(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Verify deployed candidate-check configuration and fresh leased-client evidence.

    Args:
        client: Authenticated appliance transport.
        args: Owned lifecycle appliance and client identities.
    """
    if args.skip_client_checks or not args.client_a_host:
        return {"skipped": "DHCP verification needs the owned SiteA client"}
    scopes = client.json_request("GET", "/api/v1/dhcp/scopes")
    scope = next((row for row in scopes if row.get("name") == "Lifecycle SiteA" and row.get("enabled")), None)
    if scope is None:
        raise LifecycleError("No enabled Lifecycle SiteA pool for deployed verification.")
    settings = client.json_request("GET", "/api/v1/dhcp/settings")
    if settings.get("check_ip_availability") is not True:
        raise LifecycleError("Native DHCP candidate checking did not retain the enabled default.")
    probe_command = (
        'test -f /etc/atlaso/dnsmasq.d/atlaso.conf || exit 1; '
        'if grep -qx no-ping /etc/atlaso/dnsmasq.d/atlaso.conf; then echo CHECKS=disabled; else echo CHECKS=enabled; fi; '
        'command -v dnsmasq >/dev/null || exit 1; '
        'VERSION="$(dnsmasq --version)" || exit 1; test -n "$VERSION" || exit 1; '
        'printf "%s\\n" "$VERSION" | head -n 1; systemctl is-active dnsmasq'
    )
    # Match host-state checks: keep nested shell syntax out of plink's Windows
    # argument parsing and the outer sudo shell; decode only on the appliance.
    encoded_probe = base64.b64encode(probe_command.encode("utf-8")).decode("ascii")
    probe_command = f"printf %s {encoded_probe} | base64 -d | sh"
    before = ssh_command(args.appliance_ssh_host, args, probe_command, role="appliance")
    require_success(before, "native DHCP default and daemon observation")
    if "CHECKS=enabled" not in before["stdout"]:
        raise LifecycleError("Installed DHCP configuration unexpectedly disables native checks.")
    try:
        client.json_request("PATCH", "/api/v1/dhcp/settings", json_body={**settings, "check_ip_availability": False})
        staged = ssh_command(args.appliance_ssh_host, args, probe_command, role="appliance")
        require_success(staged, "DHCP save must preserve running native checks")
        if "CHECKS=enabled" not in staged["stdout"]:
            raise LifecycleError("Saving DHCP desired state changed the installed check mode before Apply.")
        apply_units(client, ["dnsmasq"], args)
        disabled = ssh_command(args.appliance_ssh_host, args, probe_command, role="appliance")
        require_success(disabled, "native DHCP opt-out after Apply")
        if "CHECKS=disabled" not in disabled["stdout"]:
            raise LifecycleError("Applied DHCP opt-out did not emit native no-ping.")
    finally:
        client.json_request("PATCH", "/api/v1/dhcp/settings", json_body=settings)
        apply_units(client, ["dnsmasq"], args)
    restored = ssh_command(args.appliance_ssh_host, args, probe_command, role="appliance")
    require_success(restored, "native DHCP check restoration")
    if "CHECKS=enabled" not in restored["stdout"]:
        raise LifecycleError("Restored DHCP checks are not enabled in installed configuration.")
    queued = client.json_request("POST", f"/api/v1/dhcp/scopes/{scope['id']}/verification")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        report = client.json_request("GET", f"/api/v1/dhcp/scopes/{scope['id']}/verification")
        if report.get("job_id") != queued["job_id"]:
            raise LifecycleError("Pool verification task identity changed during deployed acceptance.")
        if report.get("state") not in {"pending", "running"}:
            break
        time.sleep(2)
    else:
        raise LifecycleError("Bounded deployed pool verification did not finish within 120 seconds.")
    if report.get("state") != "complete" or report.get("interface_name") != args.site_interface:
        raise LifecycleError("Deployed pool observation is incomplete or belongs to another link.")
    if not any(row.get("status") == "legitimate_use" for row in report.get("observations", [])):
        raise LifecycleError("Fresh ARP evidence did not identify the owned client's legitimate DHCP lease.")
    return {"scope_id": scope["id"], "interface_name": report["interface_name"], "job_id": queued["job_id"],
            "dnsmasq_version": report.get("dnsmasq_version"), "config_hash": report.get("config_hash"),
            "verified_at": report.get("verified_at"), "address_count": len(report["observations"]),
            "unresolved_count": report["unresolved_count"],
            "coverage": "native switch/Apply and fresh leased-client ARP; comprehensive allocation veto is not claimed"}


def ntp_client_checks(args: argparse.Namespace) -> dict[str, Any]:
    """Return ntp client checks.

    Args:
        args: Parsed command-line options consumed by the operation.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    if not args.client_a_host:
        return {"skipped": "client A host not provided"}
    # A freshly started ntpd can be active and listening while it still
    # advertises leap_alarm. Chrony correctly refuses such a server, so wait
    # for NTPsec to select a synchronized upstream before probing clients.
    synchronization = ssh_until_success(
        args.appliance_ssh_host,
        args,
        "ntpq -c rv | grep -q leap=00",
        role="appliance",
        label="appliance NTP synchronization",
        timeout_seconds=600,
        interval_seconds=15,
    )
    site_ip = str(ip_interface(args.site_cidr).ip)
    hostname = f"ntp.{args.domain}"
    elevate = elevation_probe()
    command = (
        f"ELEV=\"$({elevate})\"; test -n \"$ELEV\"; "
        "command -v chronyd; chronyd -v; "
        f"curl -ksS --connect-timeout 10 --max-time 30 https://{site_ip}/ca/downloads/root-ca.pem -o /tmp/atlaso-root-ca.pem; "
        "grep -F 'BEGIN CERTIFICATE' /tmp/atlaso-root-ca.pem; "
        f"printf '%s\\n' 'server {hostname} iburst nts' 'ntstrustedcerts /tmp/atlaso-root-ca.pem' 'driftfile /tmp/atlaso-chrony-nts.drift' > /tmp/atlaso-chrony-nts.conf; "
        "$ELEV timeout 90 chronyd -Q -t 75 -f /tmp/atlaso-chrony-nts.conf; "
        f"printf '%s\\n' 'server {site_ip} iburst' 'driftfile /tmp/atlaso-chrony-ntp.drift' > /tmp/atlaso-chrony-ntp.conf; "
        "$ELEV timeout 45 chronyd -Q -t 30 -f /tmp/atlaso-chrony-ntp.conf"
    )
    result = ssh_command(args.client_a_host, args, command, role="client")
    require_success(result, "client A NTS-authenticated and ordinary NTP probes")
    return {
        "client_a": result,
        "hostname": hostname,
        "ordinary_ntp_target": site_ip,
        "server_synchronization_attempts": synchronization["attempts"],
    }


def wan_packet_loss_check(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return wan packet loss check.

    Args:
        client: Client consumed by WAN packet loss check.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
        Exception: If a WAN loss check fails after the normal policy is restored.
    """
    if args.skip_client_checks:
        return {"skipped": "client checks disabled"}
    if not args.client_a_host or not args.client_b_host:
        return {"skipped": "client hosts not provided"}

    evidence: dict[str, Any] = {}
    cleanup_evidence: dict[str, Any] = {}
    original_error: Exception | None = None
    site = ip_interface(args.site_cidr)
    wan = ip_interface(args.wan_cidr)
    site_ip = str(site.ip)
    wan_ip = str(wan.ip)
    wan_peer_ip = second_host_address(args.wan_cidr)
    elevate = elevation_probe()
    client_b_setup = (
        f"ELEV=\"$({elevate})\"; test -n \"$ELEV\"; "
        f"$ELEV ip addr replace {wan_peer_ip}/{wan.network.prefixlen} dev eth1; "
        "$ELEV ip link set eth1 up; "
        f"$ELEV ip route replace {site.network} via {wan_ip} dev eth1; "
        "ip -br addr"
    )
    loss_ping = (
        f"ELEV=\"$({elevate})\"; test -n \"$ELEV\"; "
        "$ELEV /usr/local/sbin/atlaso-refresh-test-dhcp 2>/dev/null || /usr/local/sbin/atlaso-refresh-test-dhcp 2>/dev/null || true; "
        f"$ELEV ip route replace {wan.network} via {site_ip} dev eth1; "
        f"ping -c 3 -W 1 {wan_peer_ip}; rc=$?; "
        "test \"$rc\" -ne 0"
    )
    recovery_ping = (
        f"ELEV=\"$({elevate})\"; test -n \"$ELEV\"; "
        "$ELEV /usr/local/sbin/atlaso-refresh-test-dhcp 2>/dev/null || /usr/local/sbin/atlaso-refresh-test-dhcp 2>/dev/null || true; "
        f"$ELEV ip route replace {wan.network} via {site_ip} dev eth1; "
        f"ping -c 2 -W 2 {wan_peer_ip}"
    )
    if getattr(args, "routing_wan_only", False):
        client_b_setup = client_b_wan_setup_command(args)
        loss_ping = client_a_access_to_wan_command(args, expect_success=False)
        recovery_ping = client_a_access_to_wan_command(args, expect_success=True)

    wan_client = authenticated_ui_client(client, args)

    try:
        evidence["loss_policy"] = set_lifecycle_wan_policy(wan_client, packet_loss_percent=100.0)
        evidence["loss_apply"] = apply_units(wan_client, ["wan"], args)
        loss_command = (
            f"tc qdisc show dev {args.wan_interface} > /tmp/atlaso-wan-loss-check.txt && "
            "grep netem /tmp/atlaso-wan-loss-check.txt && "
            "grep loss /tmp/atlaso-wan-loss-check.txt && "
            "grep 100 /tmp/atlaso-wan-loss-check.txt"
        )
        try:
            loss_host = ssh_until_success(
                args.appliance_ssh_host,
                args,
                loss_command,
                role="appliance",
                label="host WAN 100 percent loss check",
                timeout_seconds=30,
            )
        except LifecycleError:
            evidence["loss_reapply"] = apply_units(wan_client, ["wan"], args)
            try:
                loss_host = ssh_until_success(
                    args.appliance_ssh_host,
                    args,
                    loss_command,
                    role="appliance",
                    label="host WAN 100 percent loss check",
                    timeout_seconds=30,
                )
            except LifecycleError:
                helper_apply = ssh_command(
                    args.appliance_ssh_host,
                    args,
                    "/opt/atlaso/bin/atlaso-helper wan apply --real /var/lib/atlaso/apply/wan/atlaso-wan.conf",
                    role="appliance",
                )
                require_success(helper_apply, "host WAN helper reapply")
                evidence["loss_helper_apply"] = helper_apply
                loss_host = ssh_until_success(
                    args.appliance_ssh_host,
                    args,
                    loss_command,
                    role="appliance",
                    label="host WAN 100 percent loss check",
                )
        evidence["loss_host"] = loss_host
        client_b = ssh_command(args.client_b_host, args, client_b_setup, role="client")
        require_success(client_b, "client B WAN loss setup")
        evidence["client_b_setup"] = client_b
        client_a_loss = ssh_command(args.client_a_host, args, loss_ping, role="client")
        require_success(client_a_loss, "client A WAN loss expected ping failure")
        evidence["client_a_loss_ping"] = client_a_loss
    except Exception as exc:  # noqa: BLE001 - restore normal WAN policy before reporting the original failure
        original_error = exc
    finally:
        try:
            cleanup_evidence["restored_policy"] = set_lifecycle_wan_policy(wan_client, packet_loss_percent=0.0)
            cleanup_evidence["restore_apply"] = apply_units(wan_client, ["wan"], args)
            restore_host = ssh_until_success(
                args.appliance_ssh_host,
                args,
                f"tc qdisc show dev {args.wan_interface} > /tmp/atlaso-wan-restore-check.txt && "
                "grep netem /tmp/atlaso-wan-restore-check.txt && "
                "grep delay /tmp/atlaso-wan-restore-check.txt && "
                "grep 25ms /tmp/atlaso-wan-restore-check.txt && "
                "! grep 'loss 100' /tmp/atlaso-wan-restore-check.txt",
                role="appliance",
                label="host WAN loss restore check",
            )
            cleanup_evidence["restore_host"] = restore_host
            client_b_recovery = ssh_command(args.client_b_host, args, client_b_setup, role="client")
            require_success(client_b_recovery, "client B WAN recovery setup")
            cleanup_evidence["client_b_recovery_setup"] = client_b_recovery
            client_a_recovery = ssh_command(args.client_a_host, args, recovery_ping, role="client")
            require_success(client_a_recovery, "client A WAN recovery ping")
            cleanup_evidence["client_a_recovery_ping"] = client_a_recovery
        except Exception as cleanup_exc:  # noqa: BLE001 - retain cleanup evidence without hiding the original failure.
            if original_error is not None:
                raise LifecycleError(f"{original_error}; WAN loss cleanup also failed: {cleanup_exc}") from cleanup_exc
            raise
    evidence["restore"] = cleanup_evidence
    if original_error is not None:
        raise original_error
    return evidence


def run_step(results: list[StepResult], name: str, func, *args) -> Any:  # type: ignore[no-untyped-def]  # Lifecycle steps intentionally accept heterogeneous call signatures.
    """Run step.

    Args:
        results: Results consumed by run step.
        name: Stable name identifying the resource or operation.
        func: Func consumed by run step.
        *args: Additional positional arguments accepted by the callable.


    Returns:
        The run step result.
    """
    step = StepResult(name=name, status="running")
    results.append(step)
    try:
        evidence = func(*args)
    except Exception as exc:  # noqa: BLE001 - preserve failing evidence in result JSON
        step.finish("failed", str(exc))
        raise
    step.evidence = evidence or {}
    step.finish("passed")
    return evidence


def export_settings_backup(client: HttpClient, args: argparse.Namespace, archive_path: str) -> dict[str, Any]:
    """Serialize settings backup.

    Args:
        client: Client consumed by export settings backup.
        args: Parsed command-line options consumed by the operation.
        archive_path: Filesystem path used for archive.


    Returns:
        The export settings backup result.

    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    export_client = authenticated_ui_client(client, args)
    status, body, _headers = export_client.request("GET", "/backup-restore")
    if status >= 400:
        raise LifecycleError(f"GET /backup-restore failed with HTTP {status}")
    csrf = extract_csrf(body)
    status, archive_bytes, response_headers = export_client.request_bytes("POST", "/backup-restore/export", form={"csrf": csrf})
    if status >= 400:
        raise LifecycleError(f"Settings backup export failed with HTTP {status}: {archive_bytes[:500].decode('utf-8', errors='replace')}")
    if not archive_bytes.strip():
        raise LifecycleError("Settings backup export returned an empty response body.")
    archive = json.loads(archive_bytes.decode("utf-8-sig"))
    path = Path(archive_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(archive_bytes)
    data = archive.get("data") or {}
    if "ntp_settings" not in data or "chrony_settings" in data:
        raise LifecycleError("Settings backup must contain ntp_settings and must not contain chrony_settings.")
    return {
        "path": str(path),
        "kind": archive.get("kind"),
        "schema_version": archive.get("schema_version"),
        "content_disposition": response_headers.get("Content-Disposition", ""),
        "total_rows": sum(len(value) for value in data.values() if isinstance(value, list)),
        "tables": sorted(data.keys()),
    }


def restore_settings_backup(client: HttpClient, args: argparse.Namespace) -> dict[str, Any]:
    """Return restore settings backup.

    Args:
        client: Client consumed by restore settings backup.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    archive_path = Path(args.restore_settings_backup)
    if not archive_path.exists():
        raise LifecycleError(f"Settings backup archive not found: {archive_path}")
    status, body, _headers = client.request("GET", "/backup-restore")
    if status >= 400:
        raise LifecycleError(f"GET /backup-restore failed with HTTP {status}")
    csrf = extract_csrf(body)
    status, response_body, _headers = client.multipart_request(
        "POST",
        "/backup-restore/restore",
        fields={"csrf": csrf},
        files={"archive_file": (archive_path.name, archive_path.read_bytes(), "application/json")},
    )
    if status >= 400 or "Settings restored" not in response_body:
        raise LifecycleError(f"Settings backup restore failed with HTTP {status}: {summarize_html_response(response_body)}")
    archive = json.loads(archive_path.read_text(encoding="utf-8-sig"))
    data = archive.get("data") or {}
    if "ntp_settings" not in data or "chrony_settings" in data:
        raise LifecycleError("Settings restore archive must contain ntp_settings and must not contain chrony_settings.")
    return {
        "path": str(archive_path),
        "http_status": status,
        "total_rows": sum(len(value) for value in data.values() if isinstance(value, list)),
        "services_forced_stopped": "Services are stopped and unconfigured" in response_body,
    }


def step_evidence(result: dict[str, Any], step_name: str) -> dict[str, Any]:
    """Return step evidence.

    Args:
        result: Operation result being inspected or returned.
        step_name: Step name consumed by step evidence.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    for step in result.get("steps", []):
        if step.get("name") == step_name and step.get("status") == "passed":
            evidence = step.get("evidence")
            if isinstance(evidence, dict):
                return evidence
    raise LifecycleError(f"Could not find passed step {step_name!r} in baseline result.")


def restored_certificate_baseline_check(args: argparse.Namespace, restored_evidence: dict[str, Any]) -> dict[str, Any]:
    """Return restored certificate baseline check.

    Args:
        args: Parsed command-line options consumed by the operation.
        restored_evidence: Restored evidence consumed by restored certificate baseline check.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    baseline_path = Path(args.certificate_baseline_result)
    if not baseline_path.exists():
        raise LifecycleError(f"Certificate baseline result not found: {baseline_path}")
    baseline = json.loads(baseline_path.read_text(encoding="utf-8-sig"))
    initial_evidence = step_evidence(baseline, "ca-client-certificate-check")
    initial_certificate = initial_evidence.get("certificate") or {}
    restored_certificate = restored_evidence.get("certificate") or {}
    comparisons = {
        "common_name": (initial_evidence.get("common_name"), restored_evidence.get("common_name")),
        "serial_number": (initial_certificate.get("serial_number"), restored_certificate.get("serial_number")),
        "sha256_fingerprint": (initial_certificate.get("sha256_fingerprint"), restored_certificate.get("sha256_fingerprint")),
        "subject": (initial_certificate.get("subject"), restored_certificate.get("subject")),
        "issuer": (initial_certificate.get("issuer"), restored_certificate.get("issuer")),
    }
    mismatches = {key: {"initial": pair[0], "restored": pair[1]} for key, pair in comparisons.items() if pair[0] != pair[1]}
    if mismatches:
        raise LifecycleError(f"Restored certificate does not match pre-restore certificate: {mismatches}")
    return {
        "baseline_result": str(baseline_path),
        "common_name": restored_evidence.get("common_name"),
        "serial_number": restored_certificate.get("serial_number"),
        "sha256_fingerprint": restored_certificate.get("sha256_fingerprint"),
    }


def ca_archive_certificate_identity(archive: dict[str, Any]) -> dict[str, Any]:
    """Return ca archive certificate identity.

    Args:
        archive: Archive consumed by CA archive certificate identity.
    """
    data = archive.get("data") or {}
    identity: dict[str, Any] = {"root_ca": None, "certificates": {}}
    settings_rows = data.get("ca_settings") or []
    for row in settings_rows:
        root_pem = row.get("root_certificate_pem")
        if root_pem:
            identity["root_ca"] = certificate_summary(root_pem)
            break
    for row in data.get("ca_certificates") or []:
        certificate_pem = row.get("certificate_pem")
        common_name = str(row.get("common_name") or "")
        if not certificate_pem or not common_name:
            continue
        summary = certificate_summary(certificate_pem)
        identity["certificates"][common_name] = {
            "status": row.get("status"),
            "managed_owner": row.get("managed_owner") or "",
            "serial_number": summary.get("serial_number"),
            "sha256_fingerprint": summary.get("sha256_fingerprint"),
            "subject": summary.get("subject"),
            "issuer": summary.get("issuer"),
        }
    return identity


def restored_ca_archive_baseline_check(args: argparse.Namespace, restored_archive_path: str) -> dict[str, Any]:
    """Return restored ca archive baseline check.

    Args:
        args: Parsed command-line options consumed by the operation.
        restored_archive_path: Filesystem path used for restored archive.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    baseline_path = Path(args.restore_settings_backup)
    restored_path = Path(restored_archive_path)
    baseline = json.loads(baseline_path.read_text(encoding="utf-8-sig"))
    restored = json.loads(restored_path.read_text(encoding="utf-8-sig"))
    baseline_identity = ca_archive_certificate_identity(baseline)
    restored_identity = ca_archive_certificate_identity(restored)
    if baseline_identity != restored_identity:
        raise LifecycleError("Restored CA archive certificates do not match the pre-restore settings backup.")
    certificates = restored_identity.get("certificates") or {}
    root_ca = restored_identity.get("root_ca") or {}
    return {
        "baseline_archive": str(baseline_path),
        "restored_archive": str(restored_path),
        "root_ca_sha256_fingerprint": root_ca.get("sha256_fingerprint"),
        "certificate_count": len(certificates),
        "certificates": {
            common_name: {
                "serial_number": values.get("serial_number"),
                "sha256_fingerprint": values.get("sha256_fingerprint"),
                "managed_owner": values.get("managed_owner"),
            }
            for common_name, values in sorted(certificates.items())
        },
    }


def run_full_lifecycle(results: list[StepResult], client: HttpClient, args: argparse.Namespace) -> None:
    """Run full lifecycle.

    Args:
        results: Results consumed by run full lifecycle.
        client: Client consumed by run full lifecycle.
        args: Parsed command-line options consumed by the operation.
    """
    run_step(results, "appliance-console-geometry", appliance_console_geometry, args)
    run_step(results, "appliance-health", appliance_health, client, args)
    run_step(
        results,
        "authentication-lifetime-policy-check",
        authentication_lifetime_policy_check,
        client,
        args,
    )
    run_step(results, "configure-network", configure_network, client, args)
    run_step(results, "configure-dns-dhcp", configure_dns_dhcp, client, args)
    run_step(results, "configure-esx-storage", configure_esx_storage, client, args)
    run_step(results, "configure-esxi-pxe", configure_esxi_pxe, client, args)
    run_step(results, "configure-firewall-wan", configure_firewall_wan, client, args)
    run_step(results, "configure-ca", configure_ca, client, args)
    run_step(results, "prepare-vmware-ntp-clock", prepare_vmware_ntp_clock, args)
    run_step(results, "configure-ntp", configure_ntp, client, args)
    run_step(results, "configure-vcf-backups", configure_vcf_backups, client, args)
    run_step(results, "configure-vcf-offline-depot", configure_vcf_offline_depot, client, args)
    run_step(results, "configure-kms", configure_kms, client, args)
    run_step(results, "configure-ldap", configure_ldap, client, args)
    run_step(
        results,
        "apply-connectivity-units",
        apply_units,
        client,
        [
            "local_users", "network", "firewall", "wan", "dnsmasq", "appliance_settings",
            "esxi_pxe", "vcf_backups", "ca", "ldap", "ntpd", "vcf_offline_depot", "public_services",
        ],
        args,
    )
    if args.esx_storage_test:
        run_step(results, "apply-esx-storage-units", apply_units, client, ["esx_storage", "dnsmasq", "firewall"], args)
    run_step(results, "client-package-readiness", client_package_readiness, args)
    run_step(results, "ca-client-certificate-request", ca_client_certificate_request, client, args)
    run_step(results, "ca-generated-certificate-request-check", ca_generated_certificate_request_check, client, args)
    run_step(results, "apply-ca-unit", apply_units, client, ["ca"], args)
    run_step(results, "apply-ntp-unit", apply_units, client, ["ntpd", "firewall"], args)
    run_step(results, "apply-vcf-offline-depot-unit", apply_units, client, ["dnsmasq", "firewall", "vcf_offline_depot", "public_services"], args)
    run_step(results, "apply-kms-unit", apply_units, client, ["dnsmasq", "firewall", "wan", "kms"], args)
    run_step(results, "authoritative-dns-state-check", authoritative_dns_state_check, args)
    run_step(results, "recursive-dns-state-check", recursive_dns_state_check, args)
    run_step(results, "host-state-checks", host_state_checks, args)
    run_step(results, "managed-ldap-helper-authentication", managed_ldap_helper_authentication_check, args)
    run_step(results, "client-checks", client_checks, args)
    run_step(results, "dhcp-pool-verification-check", dhcp_pool_verification_check, client, args)
    run_step(results, "ntp-client-checks", ntp_client_checks, args)
    run_step(results, "wan-packet-loss-check", wan_packet_loss_check, client, args)
    run_step(results, "ca-client-certificate-check", ca_client_certificate_check, client, args)
    run_step(results, "vcf-backup-client-check", vcf_backup_client_check, args)
    run_step(results, "vcf-depot-auth-check", vcf_depot_auth_check, client, args)
    run_step(results, "vcf-depot-password-rotation", rotate_vcf_depot_password_without_depot_apply, client, args)
    run_step(results, "configure-management-https", configure_management_https, client, args)
    run_step(results, "apply-appliance-settings-unit", apply_units, client, ["appliance_settings", "firewall", "public_services"], args)
    run_step(results, "management-https-check", management_https_check, client, args)
    provider = run_step(results, "configure-oidc-provider", configure_oidc_provider, client, args)
    run_step(
        results,
        "apply-oidc-certificate-and-listener",
        apply_units,
        client,
        ["ca", "dnsmasq", "firewall", "public_services"],
        args,
    )
    if not args.skip_client_checks:
        run_step(results, "oidc-site-listener-check", oidc_site_listener_check, args, provider)
    run_step(results, "oidc-authorization-code-check", oidc_authorization_code_check, client, args, client)
    if not args.skip_client_checks:
        run_step(results, "web-terminal-check", web_terminal_check, client, args)
    if args.signed_release_repository_url:
        run_step(results, "signed-release-update-check", signed_release_update_check, client, args)
    if args.export_settings_backup:
        run_step(results, "export-settings-backup", export_settings_backup, client, args, args.export_settings_backup)


def run_routing_wan_lifecycle(results: list[StepResult], client: HttpClient, args: argparse.Namespace) -> None:
    """Run routing wan lifecycle.

    Args:
        results: Results consumed by run routing WAN lifecycle.
        client: Client consumed by run routing WAN lifecycle.
        args: Parsed command-line options consumed by the operation.
    """
    run_step(results, "appliance-health", appliance_health, client, args)
    run_step(results, "configure-network", configure_network, client, args)
    run_step(results, "configure-routing-wan-settings", configure_routing_wan_settings, client)
    run_step(results, "configure-firewall", configure_firewall, client, args)
    policy = run_step(results, "configure-wan-policy", configure_wan_policy, client, args)
    run_step(results, "configure-routes-nat", configure_routes_nat, client, args, policy)
    run_step(results, "remove-stale-route-role-allow", remove_stale_route_role_allow, client, args)
    run_step(results, "apply-routing-wan-before-access-rule", apply_units, client, ["network", "firewall", "wan"], args)
    run_step(results, "host-state-checks-before-access-rule", routing_host_state_checks, args)
    run_step(results, "route-role-gateway-blocked-check", route_role_gateway_blocked_check, args)
    run_step(results, "access-routing-blocked-check", access_routing_blocked_check, args)
    run_step(results, "configure-routing-permissions", configure_routing_permissions, client, args)
    run_step(results, "apply-routing-wan-after-access-rule", apply_units, client, ["firewall", "wan"], args)
    run_step(results, "host-state-checks", routing_host_state_checks, args)
    run_step(results, "access-routing-allowed-check", access_routing_allowed_check, args)
    allow = run_step(results, "configure-route-role-allow", configure_route_role_allow, client, args)
    run_step(results, "apply-route-role-allow", apply_units, client, ["firewall", "wan"], args)
    run_step(results, "route-role-gateway-allowed-check", route_role_gateway_allowed_check, args)
    run_step(results, "remove-route-role-allow", remove_route_role_allow, client, allow["id"])
    run_step(results, "apply-route-role-allow-restore", apply_units, client, ["firewall", "wan"], args)
    run_step(results, "route-role-gateway-restored-check", route_role_gateway_blocked_check, args)
    run_step(results, "wan-packet-loss-check", wan_packet_loss_check, client, args)


def run_oidc_lifecycle(results: list[StepResult], client: HttpClient, args: argparse.Namespace) -> None:
    """Run oidc lifecycle.

    Args:
        results: Results consumed by run OIDC lifecycle.
        client: Client consumed by run OIDC lifecycle.
        args: Parsed command-line options consumed by the operation.
    """
    run_step(results, "appliance-health", appliance_health, client, args)
    run_step(results, "configure-oidc-listener", configure_oidc_listener, client, args)
    run_step(results, "apply-oidc-network", apply_units, client, ["network", "firewall"], args)
    run_step(results, "configure-ca", configure_ca, client, args)
    provider = run_step(results, "configure-oidc-provider", configure_oidc_provider, client, args)
    run_step(results, "apply-oidc-certificate-and-listener", apply_units, client, ["ca", "firewall", "public_services"], args)
    public_client = verified_oidc_public_client(client, args, provider)
    run_step(results, "oidc-authorization-code-check", oidc_authorization_code_check, client, args, public_client)


def run_restored_lifecycle(results: list[StepResult], client: HttpClient, args: argparse.Namespace) -> None:
    """Run restored lifecycle.

    Args:
        results: Results consumed by run restored lifecycle.
        client: Client consumed by run restored lifecycle.
        args: Parsed command-line options consumed by the operation.


    Raises:
        LifecycleError: If the operation encounters an invalid state.
    """
    if not args.restore_settings_backup:
        raise LifecycleError("--restored-state-run requires --restore-settings-backup.")
    run_step(results, "appliance-health", appliance_health, client, args)
    run_step(results, "restore-settings-backup", restore_settings_backup, client, args)
    run_step(results, "reauthenticate-after-restore", reauthenticate_after_restore, client, args)
    run_step(
        results,
        "authentication-lifetime-policy-check",
        authentication_lifetime_policy_check,
        client,
        args,
    )
    if args.pxe_test_mode == "esxi":
        # Settings restore intentionally excludes vaults, so recreate the
        # runtime secret before the restored Kickstart marker is validated.
        run_step(
            results,
            "stage-esxi-vault-secret",
            ensure_lifecycle_esxi_vault_secret,
            client,
            args.esxi_password,
        )
    run_step(results, "configure-ldap", configure_ldap, client, args)
    run_step(results, "configure-esx-storage", configure_esx_storage, client, args)
    run_step(results, "stage-vcf-backup-password", stage_vcf_backup_password, client, args)
    run_step(results, "stage-vcf-depot-password", stage_vcf_depot_password, client, args)
    run_step(
        results,
        "apply-connectivity-units",
        apply_units,
        client,
        [
            "local_users", "network", "firewall", "wan", "dnsmasq", "appliance_settings",
            "esxi_pxe", "vcf_backups", "ca", "ldap", "ntpd", "vcf_offline_depot", "public_services",
        ],
        args,
    )
    if args.esx_storage_test:
        run_step(results, "apply-esx-storage-units", apply_units, client, ["esx_storage", "dnsmasq", "firewall"], args)
    run_step(results, "apply-ca-unit", apply_units, client, ["ca"], args)
    run_step(results, "apply-ntp-unit", apply_units, client, ["ntpd", "firewall"], args)
    run_step(results, "apply-vcf-offline-depot-unit", apply_units, client, ["dnsmasq", "firewall", "vcf_offline_depot", "public_services"], args)
    run_step(results, "apply-kms-unit", apply_units, client, ["dnsmasq", "firewall", "wan", "kms"], args)
    run_step(results, "authoritative-dns-state-check", authoritative_dns_state_check, args)
    run_step(results, "recursive-dns-state-check", recursive_dns_state_check, args)
    run_step(results, "host-state-checks", host_state_checks, args)
    run_step(results, "managed-ldap-helper-authentication", managed_ldap_helper_authentication_check, args)
    run_step(results, "client-checks", client_checks, args)
    run_step(results, "ntp-client-checks", ntp_client_checks, args)
    run_step(results, "wan-packet-loss-check", wan_packet_loss_check, client, args)
    cert_evidence = run_step(results, "ca-client-certificate-check", ca_client_certificate_check, client, args)
    if args.certificate_baseline_result:
        run_step(results, "restored-certificate-baseline-check", restored_certificate_baseline_check, args, cert_evidence)
    restored_archive_path = str(Path(args.result_dir) / "restored-settings-backup.json")
    run_step(results, "export-restored-settings-backup", export_settings_backup, client, args, restored_archive_path)
    run_step(results, "restored-ca-archive-baseline-check", restored_ca_archive_baseline_check, args, restored_archive_path)
    run_step(results, "vcf-backup-client-check", vcf_backup_client_check, args)
    run_step(results, "vcf-depot-auth-check", vcf_depot_auth_check, client, args)
    run_step(results, "apply-appliance-settings-unit", apply_units, client, ["appliance_settings", "firewall", "public_services"], args)
    run_step(results, "management-https-check", management_https_check, client, args)
    if not args.skip_client_checks:
        run_step(results, "web-terminal-check", web_terminal_check, client, args)


def format_step_summary(step: dict[str, Any]) -> str:
    """Render step summary.

    Args:
        step: Step consumed by format step summary.


    Returns:
        The format step summary result.
    """
    status = str(step.get("status", "unknown")).upper()
    name = str(step.get("name", "unknown"))
    status_token = f"[{status}]"
    if getattr(sys.stdout, "isatty", lambda: False)():
        if status == "PASSED":
            status_token = f"\x1b[32m{status_token}\x1b[0m"
        elif status == "FAILED":
            status_token = f"\x1b[31m{status_token}\x1b[0m"
    if step.get("error"):
        return f"{status_token} {name}: {step['error']}"
    evidence = step.get("evidence") or {}
    detail = ""
    if name == "configure-ca":
        root_ca = evidence.get("root_ca") or {}
        detail = str(root_ca.get("subject") or f"{root_ca.get('pem_bytes', 0)} bytes")
    elif name == "ca-client-certificate-request":
        detail = f"{evidence.get('common_name', '')} via {evidence.get('profile', '')}"
    elif name == "ca-client-certificate-check":
        detail = f"{evidence.get('common_name', '')} certificate id {evidence.get('certificate_id', '')}"
    elif name == "restored-certificate-baseline-check":
        detail = f"{evidence.get('common_name', '')} fingerprint {str(evidence.get('sha256_fingerprint', ''))[:16]}"
    elif name == "restored-ca-archive-baseline-check":
        detail = f"{evidence.get('certificate_count', 0)} CA certificates"
    elif name == "configure-vcf-backups":
        detail = f"{evidence.get('sftp_username', 'vcf-backup')} on {evidence.get('listen_address', '')}:{22}"
    elif name == "configure-kms":
        detail = f"{evidence.get('hostname', 'kms')} on {evidence.get('listen_address', '')}:{evidence.get('port', 5696)}"
    elif name == "configure-firewall-wan":
        policy = evidence.get("wan_policy") or {}
        route = evidence.get("route") or {}
        detail = f"{policy.get('latency_ms', 0)}ms delay, {policy.get('jitter_ms', 0)}ms jitter on {route.get('interface_name', '')}"
    elif name in {
        "apply-connectivity-units",
        "apply-ca-unit",
        "apply-kms-unit",
        "apply-lifecycle-units",
        "apply-routing-wan-before-access-rule",
        "apply-routing-wan-after-access-rule",
        "apply-route-role-allow",
        "apply-route-role-allow-restore",
    }:
        detail = ", ".join(evidence.get("selected_units", []))
    elif name in {"host-state-checks", "host-state-checks-before-access-rule"}:
        detail = ", ".join(sorted(evidence.keys()))
    elif name == "access-routing-blocked-check":
        detail = "SiteA access to WAN blocked before explicit permission"
    elif name in {"route-role-gateway-blocked-check", "route-role-gateway-restored-check"}:
        detail = "Route VLAN gateway forwarding blocked without explicit permission"
    elif name == "route-role-gateway-allowed-check":
        detail = "explicit IPv4 Allow permitted Route VLAN gateway forwarding"
    elif name == "configure-routing-permissions":
        rule = evidence.get("routing_rule") or {}
        detail = f"{rule.get('source_interface', '')} to {rule.get('destination_interface', '')}"
    elif name in {"export-settings-backup", "restore-settings-backup", "export-restored-settings-backup"}:
        detail = f"{evidence.get('total_rows', 0)} rows"
    elif name == "stage-vcf-backup-password":
        detail = str(evidence.get("username", "vcf-backup"))
    elif name == "vcf-backup-client-check":
        detail = str(evidence.get("target", ""))
    elif name == "client-checks":
        detail = ", ".join(sorted(evidence.keys()))
    elif name == "wan-packet-loss-check":
        loss_policy = evidence.get("loss_policy") or {}
        restored_policy = (evidence.get("restore") or {}).get("restored_policy") or {}
        detail = f"{loss_policy.get('packet_loss_percent', 100)}% loss blocked ping; restored to {restored_policy.get('packet_loss_percent', 0)}%"
    return f"{status_token} {name}{': ' + detail if detail else ''}"


def print_human_summary(result: dict[str, Any], result_path: Path) -> None:
    """Handle print human summary.

    Args:
        result: Operation result being inspected or returned.
        result_path: Filesystem path used for result.
    """
    print("")
    print("Lifecycle summary")
    print("=================")
    print(f"Status: {str(result.get('status', 'unknown')).upper()}")
    if result.get("error"):
        print(f"Error: {result['error']}")
    plan = result.get("plan") or {}
    print(f"Appliance: {plan.get('appliance_url', '')}")
    interfaces = plan.get("interfaces") or {}
    if interfaces:
        print(
            "Networks: "
            f"site {interfaces.get('site', {}).get('name', '')} {interfaces.get('site', {}).get('ip_cidr', '')}; "
            f"vlan {interfaces.get('vlan', {}).get('name', '')} {interfaces.get('vlan', {}).get('ip_cidr', '')}; "
            f"wan {interfaces.get('wan', {}).get('name', '')} {interfaces.get('wan', {}).get('ip_cidr', '')}"
        )
    if plan.get("apply_units"):
        print(f"Apply units: {', '.join(plan['apply_units'])}")
    print("Steps:")
    for step in result.get("steps", []):
        print(f"  {format_step_summary(step)}")
    print(f"Result JSON: {result_path}")


def routing_wan_http_client(args: argparse.Namespace) -> HttpClient:
    """Verify the routing appliance HTTPS and all three SSH identities before Apply.

    Args:
        args: Exact VM endpoint identities and protected lifecycle credentials.
    """
    expected = f"https://{ip_address(args.appliance_ssh_host)}"
    if args.appliance_url.rstrip("/") not in {expected, f"{expected}:443"}:
        raise LifecycleError("Routing/WAN HTTPS must target the owned management address.")
    with args.routing_wan_ca_file.open("r", encoding="ascii") as stream:
        ca_pem = stream.read(65_537)
    if not ca_pem or len(ca_pem) > 65_536:
        raise LifecycleError("Routing/WAN CA evidence is missing or exceeds its bound.")
    client = HttpClient(args.appliance_url, trusted_ca_pem=ca_pem, strict_origin=True)
    if client.request("GET", "/openapi.json", follow_redirects=False)[0] != 200:
        raise LifecycleError("Routing/WAN HTTPS readiness did not return HTTP 200.")
    for host, role in (
        (args.appliance_ssh_host, "appliance"),
        (args.client_a_host, "client"),
        (args.client_b_host, "client"),
    ):
        require_success(ssh_command(host, args, "true", role=role), f"owned {role} SSH identity")
    return client


def main() -> int:
    """Run the command-line entry point.

    Returns:
        The main result.
    """
    args = parse_args()
    result_dir = Path(args.result_dir)
    result_dir.mkdir(parents=True, exist_ok=True)
    results: list[StepResult] = []
    result: dict[str, Any] = {
        "started_at": utc_now(),
        "plan": lifecycle_plan(args),
        "steps": [],
        "status": "running",
    }
    if args.plan_only:
        result["status"] = "planned"
        result["finished_at"] = utc_now()
        (result_dir / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result["plan"], indent=2))
        return 0

    try:
        if args.secret_stdin:
            load_lifecycle_secrets(args, sys.stdin)
        elif not args.password:
            raise LifecycleError("--password or --secret-stdin is required for a lifecycle run.")
        if args.pxe_test_mode == "esxi":
            if not args.esxi_password:
                raise LifecycleError("The lifecycle secret input must include an ESXi password for an ESXi PXE run.")
        if args.same_interface_gateway_only:
            module_path = Path(__file__).with_name("same_interface_gateway_lifecycle.py")
            spec = importlib.util.spec_from_file_location("atlaso_gateway_lifecycle", module_path)
            if spec is None or spec.loader is None:
                raise LifecycleError("The gateway lifecycle module is unavailable.")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            module.run_same_interface_gateway_acceptance(sys.modules[__name__], results, args)
        elif args.time_source_only:
            module_path = Path(__file__).with_name("time_source_acceptance.py")
            spec = importlib.util.spec_from_file_location("atlaso_time_source_acceptance", module_path)
            if spec is None or spec.loader is None:
                raise LifecycleError("The focused time-source acceptance module is unavailable.")
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            evidence = run_step(results, "time-source-acceptance", lambda: module.run_time_source_acceptance(args))
            if evidence is None:
                raise LifecycleError("The focused time-source acceptance did not produce evidence.")
        else:
            client = routing_wan_http_client(args) if args.routing_wan_only else HttpClient(args.appliance_url)
            if args.reverse_proxy_only:
                module_path = Path(__file__).with_name("reverse_proxy_acceptance.py")
                spec = importlib.util.spec_from_file_location("atlaso_reverse_proxy_acceptance", module_path)
                if spec is None or spec.loader is None:
                    raise LifecycleError("The focused reverse-proxy acceptance module is unavailable.")
                module = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = module
                spec.loader.exec_module(module)
                module.run_reverse_proxy_acceptance(sys.modules[__name__], results, client, args)
            elif args.oidc_only:
                run_oidc_lifecycle(results, client, args)
            elif args.routing_wan_only:
                run_routing_wan_lifecycle(results, client, args)
            elif args.restored_state_run:
                run_restored_lifecycle(results, client, args)
            else:
                run_full_lifecycle(results, client, args)
        result["status"] = "passed"
        return_code = 0
    except Exception as exc:  # noqa: BLE001 - record a final safe lifecycle result for any integration failure.
        result["status"] = "failed"
        result["error"] = str(exc)
        return_code = 1
    finally:
        result["finished_at"] = utc_now()
        result["steps"] = [step.__dict__ for step in results]
        result_path = result_dir / "result.json"
        result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print_human_summary(result, result_path)
    return return_code


if __name__ == "__main__":
    sys.exit(main())
