"""Exercise the trusted-controller boundary without contacting a hypervisor."""

import asyncio
import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock
from uuid import uuid4

import pytest

from scripts.interop import vsphere_admission as admission

SHA = "a" * 64
HEAD = "b" * 40


def digest(data):
    """Hash fixture bytes using the receipt digest format.

    Args:
        data: Synthetic image or receipt bytes.
    """
    return hashlib.sha256(data).hexdigest()


def encode(intent, created, boot):
    """Serialize the three linked fixture records and retain independent pins.

    Args:
        intent: Fixture task, placement and image selections.
        created: Fixture network and VM creation results.
        boot: First-boot guest and software measurements.
    """
    receipts, pins = {}, {}
    for key, value in (("intent", intent), ("created", created), ("boot", boot)):
        if pins:
            last = next(reversed(pins))
            value[last + "_sha256"] = pins[last]
        receipts[key] = json.dumps(value).encode()
        pins[key] = digest(receipts[key])
    return receipts, pins


@pytest.fixture
def lab(monkeypatch):
    """Construct a fresh synthetic pair with pinned installation evidence.

    Args:
        monkeypatch: Pytest fixture for isolating local source and media checks.
    """
    image = Path(__file__).resolve()
    media = dict(schema=1, iso_sha256=digest(image.read_bytes()), version="1.2.3", source_commit=HEAD,
                 release_manifest_sha256=SHA, software_verifier_sha256=SHA,
                 payload_inspector_sha256=SHA, wheel_sha256=SHA)
    monkeypatch.setattr(admission, "helper_inputs", lambda *_: dict(media, installer_source_commit=HEAD,
                                                                   helper_sha256=SHA))
    monkeypatch.setattr(admission, "_source", Mock())
    monkeypatch.setattr(admission, "_software", Mock())
    scope = dict(deployed_commit=HEAD, repository="mdaneri/Atlaso", issue=1314, pr=1, task_id="test", case="replacement",
                 source_commit=HEAD, run_id=str(uuid4()))
    intent = dict(scope=scope, server="vc.example.test", tls_sha256=SHA, vcenter_uuid=str(uuid4()),
                  host_id="host-1", run_id=scope["run_id"], installer_source_commit=HEAD)
    created = dict(host_id="host-1", network_id="network-1", switch_key="switch", portgroup_key="group")
    boot = dict(report=dict(schema=1, version="1.2.3", source_commit=HEAD, wheel_sha256=SHA,
                            machine_id_sha256=SHA, wheel_payload_sha256=SHA, installed_payload_sha256=SHA,
                            host_key_sha256="SHA256:" + base64.b64encode(bytes(32)).decode().rstrip("="),
                            verified_payload_files=1))
    for i, role in enumerate(admission.ROLES):
        intent[role] = dict(path=str(image), image_sha256=media["iso_sha256"])
        created[role] = dict(vm_id=f"vm-{i}", instance_uuid=str(uuid4()), bios_uuid=str(uuid4()),
                             mac=f"00:50:56:00:00:0{i}", image_sha256=media["iso_sha256"])
        boot[role] = dict(instance_uuid=created[role]["instance_uuid"], boot_id=str(uuid4()),
                          change_version="1", ssh_public_file_sha256=str(i) * 64)
    return intent, created, boot


@pytest.mark.parametrize("field", ["scope", "host", "guest", "report", "image", "receipt", "case", "source"])
def test_refuses_drift(lab, field):
    """Verify that a changed receipt or scope fails admission.

    Args:
        lab: Synthetic intent, creation and boot records.
        field: Evidence field to change before admission.
    """
    intent, created, boot = lab
    scope = intent["scope"].copy()
    if field == "scope":
        scope["pr"] += 1
    if field == "case":
        scope["case"] = "exhausted"
    if field == "host":
        created["host_id"] = "host-2"
    if field == "guest":
        boot["peer"]["instance_uuid"] = boot["appliance"]["instance_uuid"]
    if field == "report":
        boot["report"]["installed_payload_sha256"] = "0" * 64
    if field == "source":
        scope["deployed_commit"] = intent["scope"]["deployed_commit"] = "c" * 40
    if field == "image":
        intent["peer"]["image_sha256"] = created["peer"]["image_sha256"] = SHA
    receipts, pins = encode(*lab)
    if field == "receipt":
        receipts["boot"] += b" "
    with pytest.raises(ValueError):
        admission._plan(receipts, pins, scope)


def test_ambiguous_receipt():
    raw = b'{"peer":1,"peer":2}'
    with pytest.raises(ValueError):
        admission._receipt(raw, digest(raw))


@pytest.mark.parametrize("fault", [
    "none", "guest", "topology", "late", "center", "step", "pin", "alias", "override",
    "environment", "duplicate", "missing", "unauthenticated",
])
def test_one_step(monkeypatch, lab, fault):
    """Check the operation order and refusal behavior for explicit guest aliases.

    Args:
        monkeypatch: Pytest fixture for isolating local source and media checks.
        lab: Synthetic intent, creation and boot records.
        fault: Scenario selecting the expected outcome or injected failure.
    """
    from test_vsphere_topology import inventory

    intent, _, _ = lab
    receipts, pins = encode(*lab)
    plan = admission._plan(receipts, pins, intent["scope"])
    now = [0]
    monkeypatch.setattr(admission, "time", NS(monotonic=lambda: now[0]))
    calls = []
    references = dict(appliance="default", peer="default")
    if fault == "environment":
        references = dict(appliance="op:appliance", peer="op:peer")
    if fault == "duplicate":
        references = dict(appliance="op:shared", peer="op:shared")
    if fault == "alias":
        references["peer"] = "bad alias"
    if fault == "missing":
        references.pop("peer")

    async def call_tool(name, args):
        """Simulate a plugin response for the selected test case.

        Args:
            name: Exact plugin tool name.
            args: Arguments received by the simulated plugin.
        """
        calls.append(name)
        if name == "certificate_inspect":
            cert = dict(host=intent["server"], port=443, sha256="" if fault == "pin" else SHA)
            return NS(isError=False, structuredContent=None, content=[NS(type="text", text=json.dumps(cert))])
        if name == "standard_network_evidence":
            data = inventory(plan)
            if fault == "center":
                data["vcenter_uuid"] = "changed"
            if fault == "topology" and calls.count(name) == 14:
                data["switch"]["uplinks"].append("external")
        else:
            assert calls[-2] == "standard_network_evidence"
            target, = [r for r in admission.ROLES if plan[r]["vm_id"] == args["vm_id"]]
            assert args["credential_ref"] == references[target]
            if name == "guest_process_start":
                assert calls.count("guest_status") == 2
            data = dict(vm_id=args["vm_id"], ready=True, pid=12,
                        authenticated=None if fault == "unauthenticated" and target == "peer" else True,
                        processes=[dict(pid=12, ended_at="now", exit_code=int(fault == "guest"))])
        return NS(isError=fault == "step" and name == "guest_file_list", structuredContent=data)

    def record(phase, evidence):
        """Track the observation boundary and simulate delayed publication.

        Args:
            phase: Operation or checkpoint being recorded.
            evidence: Public observation supplied by the controller.
        """
        if phase == "before" and fault == "late":
            now[0] += 121

    args = dict(client=NS(call_tool=call_tool), receipts=receipts, pins=pins, scope=intent["scope"],
                references=references,
                role="peer", tool="guest_file_list", arguments={"vm_id": "other"} if fault == "override" else {},
                record=record)
    if fault in {"none", "environment"}:
        asyncio.run(admission.guarded_step(**args))
    else:
        with pytest.raises(ValueError):
            asyncio.run(admission.guarded_step(**args))
    if fault in {"alias", "duplicate", "missing", "override"}:
        assert not calls
    if fault == "unauthenticated":
        assert "guest_process_start" not in calls
    if fault in {"none", "environment", "step"}:
        assert calls.count("guest_file_list") == 1
        assert calls[-1] == "standard_network_evidence"
        assert calls.count("guest_process_start") == 2
    else:
        assert "guest_file_list" not in calls


@pytest.mark.parametrize("fault", ["none", "missing", "wrong_vm", "second_bind", "guest", "release", "drift"])
def test_native_default_lifetime(lab, fault):
    """Verify temporary reference ownership across success and partial failure.

    Args:
        lab: Synthetic intent, creation and boot records.
        fault: Scenario selecting the expected outcome or injected failure.
    """
    from test_vsphere_topology import inventory

    intent, created, _ = lab
    receipts, pins = encode(*lab)
    plan = admission._plan(receipts, pins, intent["scope"])
    bindings = {}
    released = []
    dispatched = []

    async def call_tool(name, args):
        """Simulate a plugin response for the selected test case.

        Args:
            name: Exact plugin tool name.
            args: Arguments received by the simulated plugin.
        """
        if name == "certificate_inspect":
            data = dict(host=intent["server"], port=443, sha256=SHA)
        elif name == "standard_network_evidence":
            data = inventory(plan)
            if bindings and fault == "drift":
                data["switch"]["uplinks"].append("unexpected")
        else:
            vm_id = args["vm_id"]
            role, = [r for r in admission.ROLES if created[r]["vm_id"] == vm_id]
            identity = {k: created[role][k] for k in ("vm_id", "bios_uuid", "instance_uuid")}
            identity.update(url="https://vc.example.test/sdk", vcenter_uuid=intent["vcenter_uuid"])
            if name == "guest_default_status":
                data = dict(identity, available=not (fault == "missing" and role == "peer"))
                if fault == "wrong_vm" and role == "peer":
                    data["bios_uuid"] = created["appliance"]["bios_uuid"]
            elif name == "guest_default_bind":
                assert args == dict(identity, ttl_seconds=300)
                if fault == "second_bind" and role == "peer":
                    return NS(isError=True)
                bindings[vm_id] = "native:" + uuid4().hex
                data = dict(vm_id=vm_id, credential_ref=bindings[vm_id])
            else:
                assert args["credential_ref"] == bindings[vm_id]
                if name == "guest_default_release":
                    released.append(vm_id)
                    data = dict(vm_id=vm_id, released=fault != "release")
                else:
                    dispatched.append(name)
                    data = dict(vm_id=vm_id, ready=True, authenticated=fault != "guest", pid=12,
                                processes=[dict(pid=12, ended_at="now", exit_code=0)])
        return NS(isError=False, structuredContent=data)

    writer = Mock()
    action = admission.guarded_step(client=NS(call_tool=call_tool), receipts=receipts, pins=pins,
                                    scope=intent["scope"], references=None, role="peer",
                                    tool="guest_file_list", arguments={"path": "/tmp"}, record=writer)
    if fault == "none":
        asyncio.run(action)
    else:
        with pytest.raises(ValueError):
            asyncio.run(action)
    assert len(bindings) == {"missing": 0, "wrong_vm": 0, "second_bind": 1, "drift": 1}.get(fault, 2)
    assert released == list(reversed(bindings))
    assert dispatched.count("guest_file_list") == int(fault in {"none", "release"})
    assert "native:" not in str(writer.call_args_list)
