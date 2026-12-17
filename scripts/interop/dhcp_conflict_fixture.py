"""Serve and verify the two DHCPv4 conflict cases on an admitted VMware peer."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import selectors
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

INTERFACE = "eth1"
COOKIE = b"\x63\x82\x53\x63"
ZERO = b"\0" * 4
DISCOVER, OFFER, REQUEST, DECLINE, ACK, RELEASE = 1, 2, 3, 4, 5, 7
MAX_CAPTURE_BYTES = 60 * 1024
RFC1918 = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


@dataclass(frozen=True)
class Plan:
    peer: ipaddress.IPv4Interface
    baseline: ipaddress.IPv4Address
    occupied: ipaddress.IPv4Address
    replacement: ipaddress.IPv4Address | None
    client_mac: bytes
    peer_mac: bytes

    @classmethod
    def parse(cls, args: argparse.Namespace) -> Plan:
        peer = ipaddress.IPv4Interface(args.peer_cidr)
        baseline = ipaddress.IPv4Address(args.baseline)
        occupied = ipaddress.IPv4Address(args.occupied)
        replacement = ipaddress.IPv4Address(args.replacement) if args.replacement else None
        addresses = [peer.ip, baseline, occupied]
        if replacement is not None:
            addresses.append(replacement)
        if (
            not any(peer.network.subnet_of(network) for network in RFC1918)
            or len(addresses) != len(set(addresses))
            or any(
                address not in peer.network
                or address in (peer.network.network_address, peer.network.broadcast_address)
                for address in addresses
            )
        ):
            raise ValueError("fixture needs distinct usable RFC 1918 addresses on its private link")
        macs = (args.client_mac, args.peer_mac)
        if any(not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value) for value in macs):
            raise ValueError("fixture needs both admitted Ethernet MAC addresses")
        client_mac, peer_mac = (bytes.fromhex(value.replace(":", "")) for value in macs)
        if client_mac == peer_mac or any(not any(mac) or mac[0] & 1 for mac in (client_mac, peer_mac)):
            raise ValueError("fixture MAC addresses must be distinct unicast identities")
        return cls(peer, baseline, occupied, replacement, client_mac, peer_mac)


@dataclass(frozen=True)
class Message:
    raw: bytes
    options: dict[int, bytes]

    @property
    def kind(self) -> int:
        return self.options[53][0]

    @property
    def xid(self) -> bytes:
        return self.raw[4:8]

    @property
    def address(self) -> bytes:
        return self.raw[16:20]


def decode_message(data: bytes, mac: bytes, *, request: bool) -> Message | None:
    """Read DHCP options for the enrolled client and reject relayed packets."""
    if (
        len(data) < 241 or data[:4] != bytes((1 if request else 2, 1, 6, 0))
        or data[24:28] != ZERO or data[28:34] != mac or data[236:240] != COOKIE
    ):
        return None
    options = {}
    offset = 240
    while offset < len(data):
        code = data[offset]
        offset += 1
        if code == 0:
            continue
        if code == 255:
            return Message(data, options) if len(options.get(53, b"")) == 1 else None
        if offset == len(data) or code in options:
            return None
        length = data[offset]
        offset += 1
        if offset + length > len(data):
            return None
        options[code] = data[offset:offset + length]
        offset += length
    return None


def response(message: Message, plan: Plan, kind: int, address: ipaddress.IPv4Address) -> bytes:
    """Return the controlled lease without advertising a gateway or DNS server."""
    header = bytearray(236)
    header[:3] = b"\x02\x01\x06"
    header[4:8] = message.xid
    header[10:12] = message.raw[10:12]
    header[16:20] = address.packed
    header[28:34] = plan.client_mac
    options = (
        COOKIE + bytes((53, 1, kind, 54, 4)) + plan.peer.ip.packed
        + bytes((51, 4)) + (300).to_bytes(4, "big")
        + bytes((1, 4)) + plan.peer.network.netmask.packed + b"\xff"
    )
    return (bytes(header) + options).ljust(300, b"\0")


class LeaseSequence:
    """Offer the occupied address once per discovery until the client declines it."""

    def __init__(self, plan: Plan) -> None:
        self.plan = plan
        self.address: ipaddress.IPv4Address | None = plan.occupied
        self.offered_xid: bytes | None = None
        self.acknowledged = False

    def receive(self, message: Message) -> bytes | None:
        address = self.address
        if address is None:
            return None
        if message.kind == DISCOVER:
            self.offered_xid = message.xid
            self.acknowledged = False
            return response(message, self.plan, OFFER, address)
        expected = (
            message.options.get(54) == self.plan.peer.ip.packed
            and message.options.get(50) == address.packed
        )
        if message.kind == REQUEST and expected and message.xid == self.offered_xid:
            self.acknowledged = True
            return response(message, self.plan, ACK, address)
        if message.kind == DECLINE and expected and self.acknowledged and address == self.plan.occupied:
            self.address = self.plan.replacement
            self.offered_xid = None
            self.acknowledged = False
        return None


def wire_message(frame: bytes, plan: Plan) -> Message | None:
    """Read only direct DHCP datagrams between the admitted peer and client."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[14] != 0x45 or frame[23] != 17:
        return None
    ports = struct.unpack_from("!HHHH", frame, 34)
    total = int.from_bytes(frame[16:18], "big")
    fragment = int.from_bytes(frame[20:22], "big")
    if fragment & 0x3FFF or ports[2] != total - 20 or total + 14 > len(frame):
        return None
    request = ports[:2] == (68, 67) and frame[6:12] == plan.client_mac
    reply = ports[:2] == (67, 68) and frame[6:12] == plan.peer_mac and frame[26:30] == plan.peer.ip.packed
    return decode_message(frame[42:14 + total], plan.client_mac, request=request) if request or reply else None


def wire_arp_claim(frame: bytes, plan: Plan) -> bool:
    """Match the peer's ARP reply for the occupied address to the appliance."""
    return (
        len(frame) >= 42 and frame[:6] == plan.client_mac and frame[6:12] == plan.peer_mac
        and frame[12:22] == b"\x08\x06\0\x01\x08\0\x06\x04\0\x02"
        and frame[22:28] == plan.peer_mac and frame[28:32] == plan.occupied.packed
        and frame[32:38] == plan.client_mac
    )


def verify_capture(path: Path, plan: Plan) -> dict[str, object]:
    """Require wire OFFER/ACK and DECLINE before the expected pool outcome."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_CAPTURE_BYTES + 1)
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1518, 1)
    if len(raw) > MAX_CAPTURE_BYTES or not raw.startswith(header):
        raise ValueError("capture is not a bounded Ethernet pcap written by this fixture")
    offset = len(header)
    offers: dict[bytes, bytes] = {}
    occupied_ack = arp_claim = declined = replacement_ack = rediscovered = False
    frames = 0
    wire_order = []
    while offset < len(raw):
        if len(raw) - offset < 16:
            raise ValueError("truncated packet header")
        _, micros, size, original = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        if micros >= 1_000_000 or size != original or not 42 <= size <= 1518 or offset + size > len(raw):
            raise ValueError("incomplete or malformed recorded packet")
        frame = raw[offset:offset + size]
        offset += size
        frames += 1
        if wire_arp_claim(frame, plan):
            if occupied_ack and not declined:
                arp_claim = True
            continue
        message = wire_message(frame, plan)
        if message is None:
            raise ValueError("unexpected packet in fixture capture")
        if message.kind == RELEASE:
            raise ValueError("client emitted DHCPRELEASE")
        if message.kind == DISCOVER and declined:
            rediscovered = True
        if message.kind == OFFER:
            expected_address = plan.replacement if declined else plan.occupied
            if (
                expected_address is None or message.address != expected_address.packed
                or message.options.get(54) != plan.peer.ip.packed or (declined and not rediscovered)
            ):
                raise ValueError("server offered an unexpected lease in the selected phase")
            offers[message.xid] = message.address
        if message.kind == ACK:
            if offers.get(message.xid) != message.address or message.options.get(54) != plan.peer.ip.packed:
                raise ValueError("DHCPACK has no matching earlier DHCPOFFER")
            if not declined and message.address == plan.occupied.packed:
                if not occupied_ack:
                    wire_order = ["occupied-offer", "occupied-ack"]
                occupied_ack = True
            elif declined and rediscovered and plan.replacement is not None and message.address == plan.replacement.packed:
                if not replacement_ack:
                    wire_order += ["replacement-offer", "replacement-ack"]
                replacement_ack = True
            else:
                raise ValueError("unexpected DHCPACK in fixture")
        if message.kind == DECLINE:
            if (
                not occupied_ack or not arp_claim or declined or message.options.get(50) != plan.occupied.packed
                or message.options.get(54) != plan.peer.ip.packed
            ):
                raise ValueError("DHCPDECLINE does not identify the acknowledged occupied address")
            declined = True
            wire_order += ["peer-arp-reply", "client-decline"]
    if not declined or not rediscovered or replacement_ack != (plan.replacement is not None):
        raise ValueError("capture does not prove the selected post-decline pool outcome")
    return {"frames": frames, "wire_order": wire_order, "discovery_restarted": rediscovered}


def check_peer(plan: Plan) -> None:
    """Require the original isolated peer adapter and its occupied /32 alias."""
    for name in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        if Path("/proc/sys/net", name).read_text().strip() != "0":
            raise ValueError("peer has IP forwarding enabled")
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show", "dev", INTERFACE]))
    interfaces = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show", "dev", INTERFACE]))
    if (
        len(links) != 1 or links[0].get("address") != plan.peer_mac.hex(":") or "master" in links[0]
        or "LOWER_UP" not in links[0].get("flags", []) or len(interfaces) != 1
        or {(row["local"], row["prefixlen"]) for row in interfaces[0].get("addr_info", [])}
        != {(str(plan.peer.ip), plan.peer.network.prefixlen), (str(plan.occupied), 32)}
    ):
        raise ValueError("peer adapter or exact occupied address claim is missing")


def serve(plan: Plan, capture: Path, ready: Path, seconds: int) -> None:
    """Open the dedicated peer's bounded DHCP and Ethernet capture sockets."""
    check_peer(plan)
    leases = LeaseSequence(plan)
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as dhcp,
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as wire,
        selectors.DefaultSelector() as selector,
        capture.open("xb") as output,
    ):
        dhcp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, INTERFACE.encode() + b"\0")
        dhcp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        dhcp.bind(("0.0.0.0", 67))
        wire.bind((INTERFACE, 3))
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1518, 1))
        output.flush()
        selector.register(dhcp, selectors.EVENT_READ)
        selector.register(wire, selectors.EVENT_READ)
        deadline = time.monotonic() + seconds
        with ready.open("x", encoding="ascii") as marker:
            marker.write("ready\n")
        while time.monotonic() < deadline:
            for key, _ in selector.select(timeout=max(0, deadline - time.monotonic())):
                packet = key.fileobj.recv(2048)
                if key.fileobj is dhcp:
                    message = decode_message(packet, plan.client_mac, request=True)
                    reply = leases.receive(message) if message is not None else None
                    if reply is not None:
                        dhcp.sendto(reply, ("255.255.255.255", 68))
                elif wire_message(packet, plan) is not None or wire_arp_claim(packet, plan):
                    if output.tell() + len(packet) + 16 > MAX_CAPTURE_BYTES:
                        raise ValueError("fixture capture budget exceeded")
                    moment, nanos = divmod(time.time_ns(), 1_000_000_000)
                    output.write(struct.pack("<IIII", moment, nanos // 1000, len(packet), len(packet)))
                    output.write(packet)
                    output.flush()
    check_peer(plan)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "verify"))
    parser.add_argument("--peer-cidr", required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--occupied", required=True)
    parser.add_argument("--replacement")
    parser.add_argument("--client-mac", required=True)
    parser.add_argument("--peer-mac", required=True)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--ready", type=Path)
    parser.add_argument("--seconds", type=int, choices=range(30, 181), default=120)
    args = parser.parse_args()
    try:
        plan = Plan.parse(args)
        if args.mode == "serve":
            if args.ready is None:
                raise ValueError("serve requires a new readiness marker")
            serve(plan, args.capture, args.ready, args.seconds)
        print(json.dumps(verify_capture(args.capture, plan)))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"DHCP fixture refused: {exc}\n")


if __name__ == "__main__":
    main()
