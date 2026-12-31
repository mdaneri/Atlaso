import argparse
import struct
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from scripts.interop import dhcp_conflict_fixture as fixture


def _plan(replace=True):
    """Construct the two-member private test subnet.

    Args:
        replace: Include a lease to offer after the occupied lease is declined.
    """
    return fixture.Plan.parse(argparse.Namespace(
        peer_cidr="192.168.77.1/24",
        baseline="192.168.77.30",
        occupied="192.168.77.10",
        replacement="192.168.77.40" if replace else None,
        client_mac="00:50:56:20:30:40",
        peer_mac="00:50:56:20:30:41",
    ))


def _request(plan, kind, xid, *, address=None, server=None):
    """Create a DHCP client message.

    Args:
        plan: Fixture supplying the enrolled client MAC.
        kind: DHCP message type.
        xid: DHCP transaction ID.
        address: Optional requested IPv4 address.
        server: Optional DHCP server identifier.
    """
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
    """Wrap a DHCP payload in an Ethernet IPv4 datagram.

    Args:
        plan: Fixture supplying the source MAC and peer address.
        payload: Encoded DHCP message.
        request: Whether the datagram is sent by the client.
    """
    src, dst = (68, 67) if request else (67, 68)
    mac = plan.client_mac if request else plan.peer_mac
    ip = b"\0" * 4 if request else plan.peer.ip.packed
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0, ip, b"\xff" * 4)
    udp_header = struct.pack("!HHHH", src, dst, len(payload) + 8, 0)
    return b"\xff" * 6 + mac + b"\x08\x00" + ip_header + udp_header + payload


def _arp_claim(plan):
    """Create the conflict response from the private peer.

    Args:
        plan: Fixture identifying the occupied address and both MACs.
    """
    return (
        plan.client_mac + plan.peer_mac + b"\x08\x06" + b"\0\x01\x08\0\x06\x04\0\x02"
        + plan.peer_mac + plan.occupied.packed + plan.client_mac + b"\0" * 4
    )


def _write(path, frames):
    """Write a test Ethernet capture.

    Args:
        path: Capture destination.
        frames: Ethernet frames in observation order.
    """
    capture = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1518, 1)
    for index, frame in enumerate(frames):
        capture += struct.pack("<IIII", 123, index, len(frame), len(frame)) + frame
    path.write_bytes(capture)


def _transaction(plan, server, xid, address):
    """Complete one simulated OFFER and ACK exchange.

    Args:
        plan: Fixture supplying addressing and Ethernet identities.
        server: Lease sequence under test.
        xid: DHCP transaction ID for both messages.
        address: Address being requested.
    """
    discover = _request(plan, fixture.DISCOVER, xid)
    offer = server.receive(discover)
    request = _request(plan, fixture.REQUEST, xid, address=address, server=plan.peer.ip)
    ack = server.receive(request)
    return [
        _frame(plan, offer, request=False),
        _frame(plan, ack, request=False),
    ]


def _sequence(plan):
    """Build the expected wire sequence for the selected case.

    Args:
        plan: Fixture specifying whether the pool has a replacement lease.
    """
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
    """Verify the occupied lease is declined in both simulated pool cases.

    Args:
        tmp_path: Isolated capture directory provided by pytest.
        replace: Whether the case expects a replacement ACK.
    """
    plan = _plan(replace)
    path = tmp_path / "lab.pcap"
    _write(path, _sequence(plan))
    report = fixture.verify_capture(path, plan)
    assert report["wire_order"][:4] == ["occupied-offer", "occupied-ack", "peer-arp-reply", "client-decline"]
    assert ("replacement-ack" in report["wire_order"]) is replace
    assert report["discovery_restarted"]


@pytest.mark.parametrize("missing", [0, 1, 2, 3, 4, 5, 6])
def test_missing_wire_event_fails_acceptance(tmp_path, missing):
    """Reject an incomplete capture.

    Args:
        tmp_path: Isolated capture directory provided by pytest.
        missing: Index of the frame to omit.
    """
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


def test_serve_handles_broadcast_on_private_packet_socket(tmp_path, monkeypatch):
    """Verify a DHCP broadcast is received without a wildcard UDP bind.

    Args:
        tmp_path: Isolated capture and readiness directory provided by pytest.
        monkeypatch: Pytest fixture substituting sockets and the bounded clock.
    """
    plan = _plan()
    discover = _frame(plan, _request(plan, fixture.DISCOVER, 1).raw, request=True)
    wrong_destination = discover[:30] + plan.baseline.packed + discover[34:]
    udp, wire, selector = MagicMock(), MagicMock(), MagicMock()
    for resource in (udp, wire, selector):
        resource.__enter__.return_value = resource
    wire.recv.side_effect = [wrong_destination, discover]
    selector.select.return_value = [(None, fixture.selectors.EVENT_READ)] * 2
    transport = SimpleNamespace(
        AF_INET=2, AF_PACKET=17, SOCK_DGRAM=2, SOCK_RAW=3, IPPROTO_UDP=17,
        SOL_SOCKET=1, SO_BINDTODEVICE=25, SO_BROADCAST=6, htons=Mock(return_value=768),
        socket=Mock(side_effect=[udp, wire]),
    )
    monkeypatch.setattr(fixture, "socket", transport)
    monkeypatch.setattr(fixture, "check_peer", Mock())
    monkeypatch.setattr(fixture.selectors, "DefaultSelector", Mock(return_value=selector))
    monkeypatch.setattr(fixture, "time", SimpleNamespace(monotonic=Mock(side_effect=[0, 0, 0, 1]), time_ns=lambda: 1))
    capture, ready = tmp_path / "wire.pcap", tmp_path / "ready"

    fixture.serve(plan, capture, ready, 1)

    udp.bind.assert_called_once_with((str(plan.peer.ip), 67))
    udp.setsockopt.assert_any_call(transport.SOL_SOCKET, transport.SO_BINDTODEVICE, b"eth1\0")
    wire.bind.assert_called_once_with(("eth1", 3))
    selector.register.assert_called_once_with(wire, fixture.selectors.EVENT_READ)
    udp.sendto.assert_called_once()
    payload, destination = udp.sendto.call_args.args
    assert destination == ("255.255.255.255", 68)
    offer = fixture.decode_message(payload, plan.client_mac, request=False)
    assert offer.kind == fixture.OFFER and offer.address == plan.occupied.packed
    assert ready.read_text(encoding="ascii") == "ready\n"
    assert capture.read_bytes()[40:] == discover
