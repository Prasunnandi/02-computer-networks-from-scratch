"""
Day 73: ICMPv6 Neighbor Discovery Protocol (NDP) & Neighbor Cache Simulator
===========================================================================
A pure Python standard-library simulator modeling RFC 4861 Neighbor Discovery.
Features:
1. ICMPv6 Neighbor Solicitation (Type 135) and Neighbor Advertisement (Type 136) serialization.
2. Solicited-Node Multicast address computation and Ethernet Multicast MAC mapping.
3. 16-bit one's complement ICMPv6 pseudo-header checksum calculation.
4. RFC 4861 Neighbor Cache 5-state machine (INCOMPLETE, REACHABLE, STALE, DELAY, PROBE).
5. Reachability confirmations and automated verification test suite.
"""

from dataclasses import dataclass, field
from enum import Enum
import ipaddress
import random
import struct
from typing import Dict, List, Optional, Tuple


class NeighborState(Enum):
    INCOMPLETE = "INCOMPLETE"
    REACHABLE = "REACHABLE"
    STALE = "STALE"
    DELAY = "DELAY"
    PROBE = "PROBE"


def compute_solicited_node_multicast(target_ip: str) -> str:
    """Computes the Solicited-Node Multicast address: ff02::1:ffxx:xxxx."""
    addr = ipaddress.IPv6Address(target_ip)
    packed = addr.packed
    # Last 3 bytes (24 bits)
    low_24_bits = packed[13:16]
    solicited_packed = b"\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xff" + low_24_bits
    return str(ipaddress.IPv6Address(solicited_packed))


def compute_ethernet_multicast_mac(multicast_ip: str) -> str:
    """Computes the 48-bit Ethernet multicast MAC: 33:33:xx:xx:xx:xx (RFC 2464)."""
    addr = ipaddress.IPv6Address(multicast_ip)
    packed = addr.packed
    # Lowest 32 bits (4 bytes)
    low_32_bits = packed[12:16]
    mac_bytes = b"\x33\x33" + low_32_bits
    return ":".join(f"{b:02x}" for b in mac_bytes)


def calculate_internet_checksum(data: bytes) -> int:
    """Computes standard 16-bit one's complement Internet checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        s += word
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_icmpv6_pseudo_header(src_ip: str, dst_ip: str, payload_len: int) -> bytes:
    """Constructs 40-byte IPv6 pseudo-header for ICMPv6 checksum calculation."""
    src_bytes = ipaddress.IPv6Address(src_ip).packed
    dst_bytes = ipaddress.IPv6Address(dst_ip).packed
    return struct.pack("!16s16sIBBB", src_bytes, dst_bytes, payload_len, 0, 0, 58)


@dataclass
class NeighborSolicitation:
    """ICMPv6 Type 135: Neighbor Solicitation."""
    src_ip: str
    dst_ip: str
    target_ip: str
    src_mac: Optional[str] = None  # Source Link-Layer Address Option

    def pack(self) -> bytes:
        target_bytes = ipaddress.IPv6Address(self.target_ip).packed
        opt_bytes = b""
        if self.src_mac:
            # Option Type 1 (Source L2), Length 1 (8 octets): type (1), len (1), 6-byte MAC
            mac_octets = bytes.fromhex(self.src_mac.replace(":", ""))
            opt_bytes = struct.pack("!BB6s", 1, 1, mac_octets)

        # Build packet without checksum
        icmp_body = struct.pack("!BBHI16s", 135, 0, 0, 0, target_bytes) + opt_bytes
        pseudo_hdr = build_icmpv6_pseudo_header(self.src_ip, self.dst_ip, len(icmp_body))
        cksum = calculate_internet_checksum(pseudo_hdr + icmp_body)

        # Repack with real checksum
        return struct.pack("!BBHI16s", 135, 0, cksum, 0, target_bytes) + opt_bytes

    @classmethod
    def unpack(cls, data: bytes, src_ip: str, dst_ip: str) -> "NeighborSolicitation":
        if len(data) < 24:
            raise ValueError("Data too short for Neighbor Solicitation header")
        msg_type, code, cksum, reserved, target_bytes = struct.unpack("!BBHI16s", data[:24])
        if msg_type != 135:
            raise ValueError(f"Invalid message type for NS: {msg_type}")

        src_mac = None
        rem = data[24:]
        if len(rem) >= 8:
            opt_type, opt_len, mac_bytes = struct.unpack("!BB6s", rem[:8])
            if opt_type == 1 and opt_len == 1:
                src_mac = ":".join(f"{b:02x}" for b in mac_bytes)

        return cls(src_ip=src_ip, dst_ip=dst_ip, target_ip=str(ipaddress.IPv6Address(target_bytes)), src_mac=src_mac)


@dataclass
class NeighborAdvertisement:
    """ICMPv6 Type 136: Neighbor Advertisement."""
    src_ip: str
    dst_ip: str
    target_ip: str
    router: bool = False
    solicited: bool = True
    override: bool = True
    target_mac: Optional[str] = None

    def pack(self) -> bytes:
        target_bytes = ipaddress.IPv6Address(self.target_ip).packed
        flags = (1 << 31 if self.router else 0) | (1 << 30 if self.solicited else 0) | (1 << 29 if self.override else 0)

        opt_bytes = b""
        if self.target_mac:
            # Option Type 2 (Target L2), Length 1 (8 octets)
            mac_octets = bytes.fromhex(self.target_mac.replace(":", ""))
            opt_bytes = struct.pack("!BB6s", 2, 1, mac_octets)

        icmp_body = struct.pack("!BBHI16s", 136, 0, 0, flags, target_bytes) + opt_bytes
        pseudo_hdr = build_icmpv6_pseudo_header(self.src_ip, self.dst_ip, len(icmp_body))
        cksum = calculate_internet_checksum(pseudo_hdr + icmp_body)

        return struct.pack("!BBHI16s", 136, 0, cksum, flags, target_bytes) + opt_bytes

    @classmethod
    def unpack(cls, data: bytes, src_ip: str, dst_ip: str) -> "NeighborAdvertisement":
        if len(data) < 24:
            raise ValueError("Data too short for Neighbor Advertisement header")
        msg_type, code, cksum, flags, target_bytes = struct.unpack("!BBHI16s", data[:24])
        if msg_type != 136:
            raise ValueError(f"Invalid message type for NA: {msg_type}")

        router = bool(flags & (1 << 31))
        solicited = bool(flags & (1 << 30))
        override = bool(flags & (1 << 29))

        target_mac = None
        rem = data[24:]
        if len(rem) >= 8:
            opt_type, opt_len, mac_bytes = struct.unpack("!BB6s", rem[:8])
            if opt_type == 2 and opt_len == 1:
                target_mac = ":".join(f"{b:02x}" for b in mac_bytes)

        return cls(
            src_ip=src_ip,
            dst_ip=dst_ip,
            target_ip=str(ipaddress.IPv6Address(target_bytes)),
            router=router,
            solicited=solicited,
            override=override,
            target_mac=target_mac,
        )


@dataclass
class NeighborEntry:
    """Represents a cached neighbor record in the Linux kernel."""
    ip_addr: str
    mac_addr: Optional[str] = None
    state: NeighborState = NeighborState.INCOMPLETE
    is_router: bool = False
    probes_sent: int = 0
    time_in_state: float = 0.0  # Simulated seconds


class NeighborCacheEngine:
    """Simulates the deterministic RFC 4861 Neighbor Cache State Machine."""

    def __init__(
        self,
        local_ip: str,
        local_mac: str,
        base_reachable_time: float = 30.0,
        delay_first_probe_time: float = 5.0,
        max_unicast_solicit: int = 3,
        retrans_timer: float = 1.0,
    ):
        self.local_ip = local_ip
        self.local_mac = local_mac
        self.base_reachable_time = base_reachable_time
        self.delay_first_probe_time = delay_first_probe_time
        self.max_unicast_solicit = max_unicast_solicit
        self.retrans_timer = retrans_timer
        self.cache: Dict[str, NeighborEntry] = {}
        self.transmitted_packets: List[bytes] = []

    def compute_reachable_time(self) -> float:
        """RFC 4861 Jitter: Uniform(0.5, 1.5) * BaseReachableTime."""
        return random.uniform(0.5, 1.5) * self.base_reachable_time

    def send_packet_to_neighbor(self, dst_ip: str) -> Tuple[bool, str]:
        """Initiates transmission to dst_ip, driving Neighbor Cache transitions."""
        if dst_ip not in self.cache:
            # Entry does not exist -> Create INCOMPLETE and transmit multicast NS
            entry = NeighborEntry(ip_addr=dst_ip, state=NeighborState.INCOMPLETE, probes_sent=1)
            self.cache[dst_ip] = entry
            solicited_mcast = compute_solicited_node_multicast(dst_ip)
            ns = NeighborSolicitation(src_ip=self.local_ip, dst_ip=solicited_mcast, target_ip=dst_ip, src_mac=self.local_mac)
            self.transmitted_packets.append(ns.pack())
            return False, f"Neighbor unresolved: Created INCOMPLETE entry and sent NS to {solicited_mcast}"

        entry = self.cache[dst_ip]
        if entry.state == NeighborState.INCOMPLETE:
            return False, "Packet queued: Neighbor resolution in progress (INCOMPLETE)"

        if entry.state == NeighborState.REACHABLE:
            return True, f"Packet sent immediately to known MAC: {entry.mac_addr}"

        if entry.state == NeighborState.STALE:
            # STALE -> DELAY on packet transmission
            entry.state = NeighborState.DELAY
            entry.time_in_state = 0.0
            return True, f"Packet sent using cached MAC {entry.mac_addr}; transitioned STALE -> DELAY"

        if entry.state in (NeighborState.DELAY, NeighborState.PROBE):
            return True, f"Packet sent using cached MAC {entry.mac_addr} (state: {entry.state.value})"

        return False, "Unknown neighbor state"

    def receive_neighbor_advertisement(self, na: NeighborAdvertisement) -> None:
        """Processes an incoming Neighbor Advertisement according to RFC 4861."""
        target = na.target_ip
        if target not in self.cache:
            if na.target_mac:
                self.cache[target] = NeighborEntry(
                    ip_addr=target,
                    mac_addr=na.target_mac,
                    state=NeighborState.STALE,
                    is_router=na.router,
                )
            return

        entry = self.cache[target]
        if entry.state == NeighborState.INCOMPLETE:
            if na.target_mac:
                entry.mac_addr = na.target_mac
                entry.is_router = na.router
                entry.probes_sent = 0
                entry.time_in_state = 0.0
                if na.solicited:
                    entry.state = NeighborState.REACHABLE
                else:
                    entry.state = NeighborState.STALE
        elif entry.state in (NeighborState.REACHABLE, NeighborState.STALE, NeighborState.DELAY, NeighborState.PROBE):
            if na.override or (entry.mac_addr == na.target_mac):
                if na.target_mac:
                    entry.mac_addr = na.target_mac
                if na.solicited:
                    entry.state = NeighborState.REACHABLE
                    entry.probes_sent = 0
                    entry.time_in_state = 0.0

    def upper_layer_reachability_hint(self, ip_addr: str) -> None:
        """Called when an upper layer (e.g. TCP ACK) confirms forward progress."""
        if ip_addr in self.cache:
            entry = self.cache[ip_addr]
            if entry.state in (NeighborState.DELAY, NeighborState.PROBE, NeighborState.STALE):
                entry.state = NeighborState.REACHABLE
                entry.probes_sent = 0
                entry.time_in_state = 0.0

    def advance_time(self, seconds: float) -> List[str]:
        """Simulates the passage of time across all neighbor entries and timer expiries."""
        events = []
        to_delete = []

        for ip_addr, entry in self.cache.items():
            entry.time_in_state += seconds

            if entry.state == NeighborState.REACHABLE:
                # Reachable timer expired -> STALE
                if entry.time_in_state >= self.base_reachable_time:
                    entry.state = NeighborState.STALE
                    entry.time_in_state = 0.0
                    events.append(f"{ip_addr}: REACHABLE -> STALE (timer expired)")

            elif entry.state == NeighborState.DELAY:
                if entry.time_in_state >= self.delay_first_probe_time:
                    entry.state = NeighborState.PROBE
                    entry.probes_sent = 1
                    entry.time_in_state = 0.0
                    # Send first unicast NS probe
                    ns = NeighborSolicitation(src_ip=self.local_ip, dst_ip=ip_addr, target_ip=ip_addr, src_mac=self.local_mac)
                    self.transmitted_packets.append(ns.pack())
                    events.append(f"{ip_addr}: DELAY -> PROBE (sent unicast NS probe 1/{self.max_unicast_solicit})")

            elif entry.state == NeighborState.PROBE:
                if entry.time_in_state >= self.retrans_timer:
                    if entry.probes_sent < self.max_unicast_solicit:
                        entry.probes_sent += 1
                        entry.time_in_state = 0.0
                        ns = NeighborSolicitation(src_ip=self.local_ip, dst_ip=ip_addr, target_ip=ip_addr, src_mac=self.local_mac)
                        self.transmitted_packets.append(ns.pack())
                        events.append(f"{ip_addr}: PROBE retransmit ({entry.probes_sent}/{self.max_unicast_solicit})")
                    else:
                        to_delete.append(ip_addr)
                        events.append(f"{ip_addr}: PROBE failed after {self.max_unicast_solicit} probes -> EVICTED")

        for ip_addr in to_delete:
            del self.cache[ip_addr]

        return events


def main() -> None:
    """Automated test suite for Day 73 NDP & Neighbor Cache."""
    print("=== Testing Solicited-Node Multicast & L2 MAC Mapping ===")
    target = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    solicited_ip = compute_solicited_node_multicast(target)
    assert solicited_ip == "ff02::1:ff70:7334", f"Expected ff02::1:ff70:7334, got {solicited_ip}"

    multicast_mac = compute_ethernet_multicast_mac(solicited_ip)
    assert multicast_mac == "33:33:ff:70:73:34", f"Expected 33:33:ff:70:73:34, got {multicast_mac}"
    print(f"  [PASS] Target {target} -> Solicited Multicast {solicited_ip} -> MAC {multicast_mac}")

    print("\n=== Testing NS and NA Packet Serialization & Checksums ===")
    ns = NeighborSolicitation(
        src_ip="fe80::10",
        dst_ip="ff02::1:ff00:20",
        target_ip="2001:db8::20",
        src_mac="00:1a:2b:3c:4d:5e",
    )
    ns_wire = ns.pack()
    assert len(ns_wire) == 32  # 24 bytes header + 8 bytes source L2 option
    parsed_ns = NeighborSolicitation.unpack(ns_wire, src_ip="fe80::10", dst_ip="ff02::1:ff00:20")
    assert parsed_ns.target_ip == "2001:db8::20"
    assert parsed_ns.src_mac == "00:1a:2b:3c:4d:5e"
    print("  [PASS] Neighbor Solicitation serialized and unpacked cleanly.")

    na = NeighborAdvertisement(
        src_ip="2001:db8::20",
        dst_ip="fe80::10",
        target_ip="2001:db8::20",
        router=False,
        solicited=True,
        override=True,
        target_mac="52:54:00:12:34:56",
    )
    na_wire = na.pack()
    assert len(na_wire) == 32
    parsed_na = NeighborAdvertisement.unpack(na_wire, src_ip="2001:db8::20", dst_ip="fe80::10")
    assert parsed_na.target_ip == "2001:db8::20"
    assert parsed_na.target_mac == "52:54:00:12:34:56"
    assert parsed_na.solicited is True
    assert parsed_na.override is True
    print("  [PASS] Neighbor Advertisement serialized and unpacked cleanly.")

    print("\n=== Testing Neighbor Cache 5-State Machine ===")
    engine = NeighborCacheEngine(
        local_ip="fe80::1",
        local_mac="00:11:22:33:44:55",
        base_reachable_time=30.0,
        delay_first_probe_time=5.0,
        max_unicast_solicit=3,
        retrans_timer=1.0,
    )

    # 1. Send packet to unknown host -> INCOMPLETE state
    dest = "2001:db8::100"
    sent, msg = engine.send_packet_to_neighbor(dest)
    assert sent is False
    assert engine.cache[dest].state == NeighborState.INCOMPLETE
    assert len(engine.transmitted_packets) == 1
    print("  [PASS] Unresolved packet generated INCOMPLETE entry and multicast NS.")

    # 2. Receive solicited NA -> REACHABLE state
    na_resp = NeighborAdvertisement(
        src_ip=dest,
        dst_ip="fe80::1",
        target_ip=dest,
        solicited=True,
        override=True,
        target_mac="aa:bb:cc:dd:ee:ff",
    )
    engine.receive_neighbor_advertisement(na_resp)
    assert engine.cache[dest].state == NeighborState.REACHABLE
    assert engine.cache[dest].mac_addr == "aa:bb:cc:dd:ee:ff"
    print("  [PASS] Valid NA moved state INCOMPLETE -> REACHABLE.")

    # 3. Subsequent send succeeds immediately
    sent, _ = engine.send_packet_to_neighbor(dest)
    assert sent is True

    # 4. Advance time 30s -> REACHABLE expires to STALE
    events = engine.advance_time(30.0)
    assert engine.cache[dest].state == NeighborState.STALE
    print("  [PASS] ReachableTime expiry moved state REACHABLE -> STALE.")

    # 5. Outbound packet while STALE moves state to DELAY
    sent, _ = engine.send_packet_to_neighbor(dest)
    assert sent is True
    assert engine.cache[dest].state == NeighborState.DELAY
    print("  [PASS] Outbound packet moved state STALE -> DELAY.")

    # 6. Advance time 5s in DELAY without hints -> PROBE
    events = engine.advance_time(5.0)
    assert engine.cache[dest].state == NeighborState.PROBE
    assert engine.cache[dest].probes_sent == 1
    print("  [PASS] Delay timer expired -> PROBE with unicast NS probe sent.")

    # 7. Upper layer hint (e.g. TCP ACK) restores REACHABLE
    engine.upper_layer_reachability_hint(dest)
    assert engine.cache[dest].state == NeighborState.REACHABLE
    print("  [PASS] Upper-layer reachability hint restored state PROBE -> REACHABLE.")

    # 8. Test Probe exhaustion leading to eviction
    dest2 = "2001:db8::200"
    engine.send_packet_to_neighbor(dest2)
    # Directly set to PROBE to test eviction
    engine.cache[dest2].state = NeighborState.PROBE
    engine.cache[dest2].probes_sent = 1
    engine.cache[dest2].mac_addr = "00:00:00:00:00:01"
    # Retransmit probe 2
    engine.advance_time(1.0)
    assert engine.cache[dest2].probes_sent == 2
    # Retransmit probe 3
    engine.advance_time(1.0)
    assert engine.cache[dest2].probes_sent == 3
    # Fail and evict
    engine.advance_time(1.0)
    assert dest2 not in engine.cache
    print("  [PASS] Probe retransmit exhaustion resulted in neighbor eviction.")

    print("\nALL DAY 73 ICMPV6 NDP TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
