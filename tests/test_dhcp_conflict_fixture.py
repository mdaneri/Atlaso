import argparse
import struct

import pytest

from scripts.interop import dhcp_conflict_fixture as fixture


def _plan(replace=True):
    return fixture.Plan.parse(argparse.Namespace(
        peer_cidr="192.168.77.1/24",
        baseline="192.168.77.30",
        occupied="192.168.77.10",
        replacement="192.168.77.40" if replace else None,
        client_mac="00:50:56:20:30:40",
        peer_mac="00:50:56:20:30:41",
    ))


def _request(plan, kind, xid, *, address=None, server=None):
    header = bytearray(236)
    header[:3] = b"\x01\x01\x06"
    header[4:8] = xid.to_bytes(4, "big")
    header[28:34] = plan.client_mac
    options = bytes((53, 1, kind))
    if address is not None:
        options += bytes((50, 4)) + address.packed
    if server is not None:
        options += bytes((54, 4)) + server.packed
    data = bytes(header) + fixture.COOKIE + options + b"\xff"
    return fixture.decode_message(data, plan.client_mac, request=True)


def _frame(plan, payload, *, request):
    src, dst = (68, 67) if request else (67, 68)
    mac = plan.client_mac if request else plan.peer_mac
    ip = b"\0" * 4 if request else plan.peer.ip.packed
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0, ip, b"\xff" * 4)
    udp_header = struct.pack("!HHHH", src, dst, len(payload) + 8, 0)
    return b"\xff" * 6 + mac + b"\x08\x00" + ip_header + udp_header + payload


def _arp_claim(plan):
    return (
        plan.client_mac + plan.peer_mac + b"\x08\x06" + b"\0\x01\x08\0\x06\x04\0\x02"
        + plan.peer_mac + plan.occupied.packed + plan.client_mac + b"\0" * 4
    )


def _write(path, frames):
    capture = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1518, 1)
    for index, frame in enumerate(frames):
        capture += struct.pack("<IIII", 123, index, len(frame), len(frame)) + frame
    path.write_bytes(capture)


def _transaction(plan, server, xid, address):
    discover = _request(plan, fixture.DISCOVER, xid)
    offer = server.receive(discover)
    request = _request(plan, fixture.REQUEST, xid, address=address, server=plan.peer.ip)
    ack = server.receive(request)
    return [
        _frame(plan, offer, request=False),
        _frame(plan, ack, request=False),
    ]


def _sequence(plan):
    server = fixture.LeaseSequence(plan)
    frames = _transaction(plan, server, 1, plan.occupied)
    frames.append(_arp_claim(plan))
    decline = _request(plan, fixture.DECLINE, 5, address=plan.occupied, server=plan.peer.ip)
    assert server.receive(decline) is None
    discover = _request(plan, fixture.DISCOVER, 2)
    frames.append(_frame(plan, decline.raw, request=True))
    frames.append(_frame(plan, discover.raw, request=True))
    if plan.replacement:
        frames.extend(_transaction(plan, server, 2, plan.replacement))
    else:
        assert server.receive(discover) is None
    return frames


@pytest.mark.parametrize("replace", [True, False])
def test_conflict_capture_requires_real_decline_and_selected_pool_result(tmp_path, replace):
    plan = _plan(replace)
    path = tmp_path / "lab.pcap"
    _write(path, _sequence(plan))
    report = fixture.verify_capture(path, plan)
    assert report["wire_order"][:4] == ["occupied-offer", "occupied-ack", "peer-arp-reply", "client-decline"]
    assert ("replacement-ack" in report["wire_order"]) is replace
    assert report["discovery_restarted"]


@pytest.mark.parametrize("missing", [0, 1, 2, 3, 4, 5, 6])
def test_missing_wire_event_fails_acceptance(tmp_path, missing):
    plan = _plan()
    frames = _sequence(plan)
    frames.pop(missing)
    path = tmp_path / "incomplete.pcap"
    _write(path, frames)
    with pytest.raises(ValueError):
        fixture.verify_capture(path, plan)


def test_peer_does_not_advance_on_unacknowledged_or_wrong_server_decline():
    plan = _plan()
    server = fixture.LeaseSequence(plan)
    assert server.receive(_request(plan, fixture.DECLINE, 1, address=plan.occupied, server=plan.peer.ip)) is None
    assert server.address == plan.occupied
    _transaction(plan, server, 2, plan.occupied)
    assert server.receive(_request(plan, fixture.DECLINE, 2, address=plan.occupied, server=plan.baseline)) is None
    assert server.address == plan.occupied
