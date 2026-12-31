"""Exercise the trusted-controller boundary without contacting a hypervisor."""

import base64
import hashlib
import json
import ssl
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock
from uuid import uuid4

import pytest

from scripts.interop import vsphere_admission as admission

SHA = "a" * 64
HEAD = "b" * 40


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(intent, created, boot):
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


@pytest.mark.parametrize("failure", ["none", "guest", "topology", "late", "center", "step"])
def test_one_step(monkeypatch, lab, failure):
    intent, _, _ = lab
    receipts, pins = encode(*lab)
    manager = Mock()
    manager.StartProgramInGuest.return_value = 23
    manager.ListProcessesInGuest.return_value = [NS(pid=23, endTime=1, exitCode=int(failure == "guest"))]
    content = NS(about=NS(instanceUuid="" if failure == "center" else intent["vcenter_uuid"],
                          apiType="VirtualCenter", build="123"), sessionManager=NS(currentSession=object()),
                 guestOperationsManager=NS(processManager=manager))
    service = Mock()
    service.RetrieveContent.return_value = content
    connect, close = Mock(return_value=service), Mock()
    pair = ("a", "b")
    inspect = Mock(return_value=pair)
    if failure == "topology":
        inspect.side_effect = [pair, pair, pair, ValueError("drift")]
    monkeypatch.setattr(admission, "SmartConnect", connect)
    monkeypatch.setattr(admission, "Disconnect", close)
    monkeypatch.setattr(admission, "inspect_pair", inspect)
    monkeypatch.setattr(admission._PinnedTLS, "load_verify_locations", Mock())
    now = [0]
    monkeypatch.setattr(admission, "time", NS(monotonic=lambda: now[0]))
    records = []

    def record(phase, evidence):
        records.append(phase)
        if failure == "late":
            now[0] += 61

    step = Mock(side_effect=ValueError() if failure == "step" else None)
    args = dict(receipts=receipts, pins=pins, scope=intent["scope"], ca=Path("test"),
                credentials=dict(user="", password="", peer=None, appliance=None), step=step, record=record)
    if failure == "none":
        admission.guarded_step(**args)
    else:
        with pytest.raises(ValueError):
            admission.guarded_step(**args)
    if failure in {"none", "step"}:
        step.assert_called_once_with(*pair)
        assert records == ["before", "after"]
        assert manager.StartProgramInGuest.call_count == 4
        assert "ATLASO-INSPECTION" in manager.StartProgramInGuest.call_args_list[0].args[2].arguments
    else:
        step.assert_not_called()
    close.assert_called_once_with(service)


def test_trusted_ca_does_not_bypass_leaf_pin(monkeypatch):
    context = admission._PinnedTLS(ssl.PROTOCOL_TLS_CLIENT)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    sock = Mock()
    sock.getpeercert.return_value = b"original"
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", Mock(return_value=sock))
    context.pin = digest(b"original")
    assert context.wrap_socket() is sock
    sock.getpeercert.return_value = b"changed"
    with pytest.raises(ssl.SSLError):
        context.wrap_socket()
    sock.close.assert_called_once()
