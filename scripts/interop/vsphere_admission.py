"""Trusted operator admission for a fresh, single-host vSphere DHCP fixture."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import subprocess
import time
from collections.abc import Callable
from contextlib import AsyncExitStack
from pathlib import Path
from uuid import UUID

from scripts.installation.inspection import (
    guest_program,
    helper_inputs,
    validate_report,
)
from scripts.interop.vsphere_topology import inspect_pair

ROOT = Path(__file__).resolve().parents[2]
ROLES = ("appliance", "peer")


def _require(ok: object) -> None:
    """Stop admission when a prerequisite fails.

    Args:
        ok: Required admission condition.
    """
    if not ok:
        raise ValueError("vSphere fixture admission refused")


def _digest(value: str) -> str:
    """Validate a lowercase SHA-256 digest.

    Args:
        value: Candidate hexadecimal digest.
    """
    _require(re.fullmatch("[a-f0-9]{64}", value))
    return value


def _unique(items: list) -> dict:
    """Reject duplicate JSON object keys.

    Args:
        items: Ordered key and value pairs supplied by the JSON decoder.
    """
    result = dict(items)
    _require(len(result) == len(items))
    return result


def _receipt(raw: bytes, pin: str) -> dict:
    """Check the original byte digest before parsing the bounded receipt.

    Args:
        raw: Original receipt bytes.
        pin: Independently retained SHA-256 digest.
    """
    _require(0 < len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == _digest(pin))
    result = json.loads(raw, object_pairs_hook=_unique)
    _require(isinstance(result, dict))
    return result


def _source(scope: dict) -> None:
    """Match a clean checkout to the open pull request and linked issue.

    Args:
        scope: Expected task, issue, pull request and reviewed source identities.
    """
    commit = scope["source_commit"]
    _require(re.fullmatch("[0-9a-f]{40}", commit))
    for args, wanted in [(("rev-parse", "HEAD"), commit), (("status", "--porcelain", "-uall"), "")]:
        result = subprocess.run(["git", "--no-replace-objects", *args], cwd=ROOT, check=True,
                                timeout=15, capture_output=True)
        _require(result.stdout.decode().strip() == wanted)
    pr = json.loads(subprocess.run(
        ["gh", "pr", "view", str(scope["pr"]), "--repo", "mdaneri/Atlaso", "--json",
         "state,isCrossRepository,headRefOid,closingIssuesReferences"],
        cwd=ROOT, check=True, capture_output=True, timeout=15).stdout)
    _require(pr["state"] == "OPEN" and pr["isCrossRepository"] is False and pr["headRefOid"] == commit)
    _require(any(item["url"] == f"https://github.com/mdaneri/Atlaso/issues/{scope['issue']}"
                 for item in pr["closingIssuesReferences"]))


def _software(scope: dict, installer: str, helper: str) -> None:
    """Verify installer and wheel ancestry and the exact installed helper.

    Args:
        scope: Expected task, issue, pull request and reviewed source identities.
        installer: Installer source commit from the original ISO.
        helper: Expected SHA-256 of the normalized appliance helper.
    """
    for commit in (installer, scope["deployed_commit"]):
        _require(re.fullmatch("[0-9a-f]{40}", commit))
        subprocess.run(["git", "--no-replace-objects", "merge-base", "--is-ancestor", commit,
                        scope["source_commit"]], cwd=ROOT, capture_output=True, check=True, timeout=15)
    raw = subprocess.run(["git", "--no-replace-objects", "show", installer + ":scripts/appliance/atlaso-helper"],
                         cwd=ROOT, check=True, timeout=15, capture_output=True).stdout
    _require(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == helper)


def _plan(receipts: dict, pins: dict, scope: dict) -> dict:
    """Join separately pinned intent, creation and boot records without overriding fields.

    Args:
        receipts: Original intent, creation and boot records as bytes.
        pins: Independent SHA-256 digests keyed by record name.
        scope: Expected task, issue, pull request and reviewed source identities.
    """
    _require(set(receipts) == set(pins) == {"intent", "created", "boot"})
    intent, created, boot = (_receipt(receipts[k], pins[k]) for k in ("intent", "created", "boot"))
    _require(created["intent_sha256"] == pins["intent"] and boot["created_sha256"] == pins["created"])
    _require(json.dumps(intent["scope"], sort_keys=True) == json.dumps(scope, sort_keys=True)
             and scope["repository"] == "mdaneri/Atlaso")
    for key in ("issue", "pr"):
        _require(type(scope[key]) is int and scope[key] > 0)
    _require(type(scope["task_id"]) is str and scope["task_id"].strip())
    _require(scope["case"] in ("replacement", "exhausted"))
    _source(scope)
    for key in ("run_id", "vcenter_uuid"):
        _require(UUID(intent[key]).int)
    _require(intent["run_id"] == scope["run_id"])
    _digest(intent["tls_sha256"])
    _require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", intent["server"]))
    _require(created["host_id"] == intent["host_id"])
    plan = {k: created[k] for k in ("host_id", "network_id", "switch_key", "portgroup_key", *ROLES)}
    for key in ("host_id", "network_id", "switch_key", "portgroup_key"):
        _require(plan[key].strip())
    for role in ROLES:
        plan[role]["change_version"] = boot[role]["change_version"]
    for key in ("vm_id", "instance_uuid", "bios_uuid", "mac", "change_version"):
        _require(all(plan[r][key].strip() for r in ROLES))
        if key != "change_version":
            _require(plan["appliance"][key].lower() != plan["peer"][key].lower())
    for role in ROLES:
        vm = plan[role]
        for key in ("bios_uuid", "instance_uuid"):
            _require(UUID(vm[key]).int)
        _require(re.fullmatch("(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", vm["mac"]))
        _require(boot[role]["instance_uuid"] == vm["instance_uuid"])
        _require(UUID(boot[role]["boot_id"]).int)
        _require(str(UUID(boot[role]["boot_id"])) == boot[role]["boot_id"])
        _digest(boot[role]["ssh_public_file_sha256"])
    for key in ("boot_id", "ssh_public_file_sha256"):
        _require(boot["appliance"][key] != boot["peer"][key])
    for role in ROLES:
        _require(created[role]["image_sha256"] == _digest(intent[role]["image_sha256"]))
    for role in ROLES:
        path = Path(intent[role]["path"])
        _require(path.is_absolute() and path.is_file() and path.stat().st_size > 0)
    with Path(intent["peer"]["path"]).open("rb") as stream:
        _require(hashlib.file_digest(stream, "sha256").hexdigest() == intent["peer"]["image_sha256"])
    media = helper_inputs(Path(intent["appliance"]["path"]), intent["appliance"]["image_sha256"])
    helper = media.pop("helper_sha256")
    installer = media.pop("installer_source_commit")
    _require(installer == intent["installer_source_commit"] and media["source_commit"] == scope["deployed_commit"])
    _software(scope, installer, helper)
    report = json.dumps(boot["report"], sort_keys=True, separators=(",", ":")).encode()
    validate_report(report, media)
    plan.update(intent=intent, boot=boot, helper=_digest(helper), media=media,
                marker=base64.b64encode(report).decode())
    return plan


def _probe(plan: dict, role: str) -> str:
    """Compare public guest facts inside the VM. Return only a process exit code.

    Args:
        plan: Admitted fixture identities and source expectations.
        role: Appliance or peer selected for the operation.
    """
    boot = plan["boot"][role]
    checks = [
        f'test "$(cat /proc/sys/kernel/random/boot_id)" = {boot["boot_id"]}',
        f'test "$(cat /sys/class/net/eth0/address)" = {plan[role]["mac"]}',
        'test "$(ls /sys/class/net | sort | xargs)" = "eth0 lo"',
        'test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0',
        'test "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0',
        f'echo "{boot["ssh_public_file_sha256"]}  /etc/ssh/ssh_host_ed25519_key.pub" | sha256sum -c -',
    ]
    if role == "appliance":
        checks.extend([
            f'echo "{plan["helper"]}  /opt/atlaso/bin/atlaso-helper" | sha256sum -c -',
            f'test "$({guest_program(plan["media"])})" = "ATLASO-INSPECTION:{plan["marker"]}:END"',
        ])
    return " && ".join(checks)


async def _call(client, name: str, arguments: dict) -> dict:
    """Read one successful plugin response as a JSON object.

    Args:
        client: Connected VMware vSphere plugin session.
        name: Exact plugin tool name.
        arguments: Reviewed arguments for the selected operation.
    """
    result = await client.call_tool(name, arguments)
    _require(result.isError is False)
    data = result.structuredContent
    if data is None:
        block, = result.content
        _require(block.type == "text" and len(block.text) <= 65536)
        data = json.loads(block.text, object_pairs_hook=_unique)
    _require(isinstance(data, dict))
    return data


async def _inventory(client, plan: dict) -> dict:
    """Verify the endpoint certificate and fresh private network observation.

    Args:
        client: Connected VMware vSphere plugin session.
        plan: Admitted fixture identities and source expectations.
    """
    intent = plan["intent"]
    cert = await _call(client, "certificate_inspect", {})
    _require(cert["host"] == intent["server"] and cert["port"] == 443
             and cert["sha256"].replace(":", "").lower() == intent["tls_sha256"])
    row = await _call(client, "standard_network_evidence",
                      {key: plan[key] for key in ("host_id", "network_id")})
    inspect_pair(row, plan)
    return row


async def _release(client, vm_id: str, reference: str) -> None:
    """Revoke only the temporary reference issued for this VM.

    Args:
        client: Connected VMware vSphere plugin session.
        vm_id: Managed object ID of the guest that owns the binding.
        reference: Temporary native binding returned by the plugin.
    """
    reply = await _call(client, "guest_default_release", {"vm_id": vm_id, "credential_ref": reference})
    _require(reply["vm_id"] == vm_id and reply["released"] is True)


async def _bind_defaults(client, plan: dict, baseline: dict, stack: AsyncExitStack) -> dict:
    """Check both live identities before acquiring any temporary guest reference.

    Args:
        client: Connected VMware vSphere plugin session.
        plan: Admitted fixture identities and source expectations.
        baseline: Original approved network observation for this operation.
        stack: Cleanup stack that releases each acquired binding on exit.
    """
    intent = plan["intent"]
    identities = {}
    references = {}

    async def check():
        row = await _inventory(client, plan)
        _require(row == dict(baseline, observed_at=row["observed_at"]))

    for role in ROLES:
        vm = plan[role]
        expected = {key: vm[key] for key in ("vm_id", "bios_uuid", "instance_uuid")}
        expected.update(url=f"https://{intent['server']}/sdk", vcenter_uuid=intent["vcenter_uuid"])
        await check()
        status = await _call(client, "guest_default_status", {"vm_id": vm["vm_id"]})
        _require(status["available"] is True and all(status[k] == v for k, v in expected.items()))
        await check()
        identities[role] = expected

    for role, identity in identities.items():
        await check()
        response = await _call(client, "guest_default_bind", dict(identity, ttl_seconds=300))
        ref = response["credential_ref"]
        _require(response["vm_id"] == identity["vm_id"] and re.fullmatch("native:[0-9a-f]{32}", ref))
        stack.push_async_callback(_release, client, identity["vm_id"], ref)
        _require(ref not in references.values())
        references[role] = ref
        await check()
    return references


async def guarded_step(*, client, receipts: dict, pins: dict, scope: dict, references: dict | None,
                       role: str, tool: str, arguments: dict, record: Callable) -> dict:
    """Dispatch one operation through the installed vSphere plugin with fresh evidence.

    Args:
        client: Session yielded by the plugin's guarded_guest.connect().
        receipts: Trusted journal bytes for intent, creation and boot.
        pins: Corresponding independent SHA-256 values retained at creation.
        scope: Independently selected task, case and reviewed source.
        references: Select None for the approved native default, or supply explicit per-VM aliases.
        role: Name of the one target guest.
        tool: Authorized plugin Guest Operation.
        arguments: Reviewed operation parameters without VM or credential selectors.
        record: Synchronous durable public observation writer, raising on failure.
    """
    _require(role in ROLES)
    if references is not None:
        _require(set(references) == set(ROLES))
        references = dict(references)
        _require(all(isinstance(a, str) and re.fullmatch(r"(?:op:)?[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", a)
                     for a in references.values()))
        _require(not references["peer"].startswith("op:") or references["peer"] != references["appliance"])
    _require(tool in {"guest_process_start", "guest_process_list", "guest_file_upload",
                      "guest_file_download", "guest_file_list"})
    _require(not {"vm_id", "credential_ref"}.intersection(arguments))
    plan = _plan(receipts, pins, scope)
    baseline = await _inventory(client, plan)
    async with AsyncExitStack() as stack:
        if references is None:
            references = await _bind_defaults(client, plan, baseline, stack)
        return await _dispatch(client, plan, baseline, references, role, tool, arguments, record)


async def _dispatch(client, plan, baseline, references, role, tool, arguments, record):
    """Authenticate both guests and probe their identities before the requested operation.

    Args:
        client: Connected VMware vSphere plugin session.
        plan: Admitted fixture identities and source expectations.
        baseline: Original approved network observation for this operation.
        references: Guest authentication references keyed by role.
        role: Appliance or peer selected for the operation.
        tool: Requested Guest Operations tool.
        arguments: Reviewed arguments for the selected operation.
        record: Synchronous writer for public topology observations.
    """
    scope = plan["intent"]["scope"]
    deadline = time.monotonic() + 120

    async def invoke(target: str, name: str, params: dict) -> dict:
        """Check live inventory around a single guest operation.

        Args:
            target: Guest role for this individual call.
            name: Exact plugin tool name.
            params: Tool parameters before adding the verified VM and credential selectors.
        """
        before = await _inventory(client, plan)
        _require(before == dict(baseline, observed_at=before["observed_at"]))
        _require(time.monotonic() < deadline)
        try:
            return await _call(client, name, dict(params, vm_id=plan[target]["vm_id"],
                                                  credential_ref=references[target]))
        finally:
            after = await _inventory(client, plan)
            _require(after == dict(baseline, observed_at=after["observed_at"]))
            record(name, after)

    for guest in ROLES:
        status = await invoke(guest, "guest_status", {})
        _require(status["vm_id"] == plan[guest]["vm_id"] and status["ready"] is True
                 and status["authenticated"] is True)
    for guest in ROLES:
        started = await invoke(guest, "guest_process_start",
                               {"program": "/bin/sh", "arguments": ["-c", _probe(plan, guest)]})
        pid = started["pid"]
        _require(started["vm_id"] == plan[guest]["vm_id"] and type(pid) is int and pid > 0)
        while True:
            result = await invoke(guest, "guest_process_list", {"pid": pid})
            process, = result["processes"]
            _require(process["pid"] == pid)
            if process["ended_at"] is not None:
                _require(type(process["exit_code"]) is int and process["exit_code"] == 0)
                break
            await asyncio.sleep(0.5)
    _source(scope)
    record("before", baseline)
    return await invoke(role, tool, arguments)
