"""
Day 79: IPv6 RA Guard & RFC 4941 Privacy Address Manager
=========================================================
A pure Python standard-library implementation of RFC 6105 / RFC 7113
(IPv6 RA Guard) and RFC 4941 (Privacy Extensions for SLAAC).

Features:
1. Layer-2 switch RA Guard engine with TRUSTED and UNTRUSTED port roles.
2. Ingress filtering of unauthorized ICMPv6 Router Advertisements (Type 134) and Redirects (Type 137).
3. RFC 4941 temporary privacy address generator using keyed entropy and DESYNC_FACTOR jitter.
4. Lifetime decay state machine: PREFERRED -> DEPRECATED -> PURGED with active socket draining.
5. Automated test assertions with 100% pass rate.
"""

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import ipaddress
import random
import struct
import time
from typing import Dict, List, Optional, Set, Tuple


ICMP6_TYPE_RS = 133
ICMP6_TYPE_RA = 134
ICMP6_TYPE_NS = 135
ICMP6_TYPE_NA = 136
ICMP6_TYPE_REDIRECT = 137


class PortRole(Enum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class AddressLifecycleState(Enum):
    PREFERRED = "PREFERRED"
    DEPRECATED = "DEPRECATED"
    PURGED = "PURGED"


@dataclass
class RAGuardViolation:
    """Security alert record logged by RA Guard."""
    port_id: int
    icmp6_type: int
    src_ip: str
    action: str = "DROP"
    timestamp: float = field(default_factory=time.time)


class RAGuardSwitchEngine:
    """Simulates layer-2 switch hardware TCAM RA Guard filtering (RFC 6105 / RFC 7113)."""

    def __init__(self):
        self.ports: Dict[int, PortRole] = {}
        self.violations: List[RAGuardViolation] = []
        self.forwarded_count: int = 0
        self.dropped_count: int = 0

    def configure_port(self, port_id: int, role: PortRole) -> None:
        self.ports[port_id] = role

    def inspect_ingress_frame(self, port_id: int, raw_ipv6_frame: bytes) -> bool:
        """
        Inspects incoming frame at line rate.
        Returns True to FORWARD, False to DROP.
        """
        role = self.ports.get(port_id, PortRole.UNTRUSTED)

        if len(raw_ipv6_frame) < 40:
            self.dropped_count += 1
            return False  # Drop malformed frames

        v_tc_fl, payload_len, next_hdr, hop_limit, src_bytes, dst_bytes = struct.unpack("!IHBB16s16s", raw_ipv6_frame[:40])
        src_ip = str(ipaddress.IPv6Address(src_bytes))

        # Check if packet contains ICMPv6
        if next_hdr == 58:
            if len(raw_ipv6_frame) < 44:
                self.dropped_count += 1
                return False

            icmp_type = raw_ipv6_frame[40]

            # Security Policy: Block RAs (134) and Redirects (137) on UNTRUSTED ports
            if role == PortRole.UNTRUSTED and icmp_type in (ICMP6_TYPE_RA, ICMP6_TYPE_REDIRECT):
                self.dropped_count += 1
                self.violations.append(RAGuardViolation(port_id=port_id, icmp6_type=icmp_type, src_ip=src_ip))
                return False

        self.forwarded_count += 1
        return True


@dataclass
class TemporaryAddressRecord:
    """Tracks an RFC 4941 temporary address lifecycle."""
    ipv6_address: str
    prefix: str
    preferred_lifetime: float
    valid_lifetime: float
    elapsed_time: float = 0.0
    active_socket_count: int = 0

    @property
    def state(self) -> AddressLifecycleState:
        if self.elapsed_time >= self.valid_lifetime:
            return AddressLifecycleState.PURGED
        elif self.elapsed_time >= self.preferred_lifetime:
            return AddressLifecycleState.DEPRECATED
        else:
            return AddressLifecycleState.PREFERRED


class RFC4941PrivacyAddressManager:
    """Manages generation, jitter, rotation, and lifecycle of temporary privacy addresses."""

    def __init__(
        self,
        prefix_str: str,
        permanent_mac: str,
        base_preferred_lft: float = 86400.0,  # 1 day
        base_valid_lft: float = 604800.0,       # 7 days
        max_desync_factor: float = 600.0,
    ):
        self.prefix_network = ipaddress.IPv6Network(prefix_str, strict=False)
        self.permanent_mac = permanent_mac
        self.base_preferred_lft = base_preferred_lft
        self.base_valid_lft = base_valid_lft
        self.max_desync_factor = max_desync_factor
        self.history_seed: bytes = hashlib.sha256(permanent_mac.encode()).digest()
        self.addresses: List[TemporaryAddressRecord] = []

        # Generate initial temporary address
        self.rotate_temporary_address()

    def generate_random_iid(self) -> str:
        """Derives a candidate 64-bit temporary IID using SHA-256 and entropy state."""
        digest = hashlib.sha256(self.history_seed + str(time.time()).encode()).digest()
        self.history_seed = digest[16:]  # Advance state
        iid_octets = bytearray(digest[:8])
        # Clear Universal/Local bit (bit 1 of octet 0) to mark as locally administered
        iid_octets[0] &= ~0x02
        words = struct.unpack("!HHHH", bytes(iid_octets))
        return ":".join(f"{w:04x}" for w in words)

    def rotate_temporary_address(self) -> TemporaryAddressRecord:
        """Generates a new temporary privacy address with DESYNC_FACTOR jitter."""
        desync = random.uniform(0, self.max_desync_factor)
        adj_pref = max(1.0, self.base_preferred_lft - desync)

        iid = self.generate_random_iid()
        addr_bytes = self.prefix_network.network_address.packed[:8] + ipaddress.IPv6Address(f"::{iid}").packed[8:]
        addr_str = str(ipaddress.IPv6Address(addr_bytes))

        record = TemporaryAddressRecord(
            ipv6_address=addr_str,
            prefix=str(self.prefix_network),
            preferred_lifetime=adj_pref,
            valid_lifetime=self.base_valid_lft,
        )
        self.addresses.append(record)
        return record

    def select_source_address_for_new_socket(self) -> str:
        """Selects the newest PREFERRED temporary address for outbound communication."""
        for rec in reversed(self.addresses):
            if rec.state == AddressLifecycleState.PREFERRED:
                rec.active_socket_count += 1
                return rec.ipv6_address
        # Fallback to generating a fresh one
        new_rec = self.rotate_temporary_address()
        new_rec.active_socket_count += 1
        return new_rec.ipv6_address

    def advance_time(self, seconds: float) -> List[str]:
        """Simulates time passing across all addresses."""
        events = []
        needs_new_address = False

        for rec in self.addresses:
            old_state = rec.state
            rec.elapsed_time += seconds
            new_state = rec.state

            if old_state != new_state:
                events.append(f"{rec.ipv6_address}: {old_state.value} -> {new_state.value}")
                if new_state == AddressLifecycleState.DEPRECATED and old_state == AddressLifecycleState.PREFERRED:
                    needs_new_address = True

        # If the preferred address just expired, rotate in a fresh address
        if needs_new_address:
            new_rec = self.rotate_temporary_address()
            events.append(f"Generated fresh temporary address: {new_rec.ipv6_address}")

        # Purge dead addresses with zero active sockets
        self.addresses = [r for r in self.addresses if not (r.state == AddressLifecycleState.PURGED and r.active_socket_count == 0)]
        return events


def main() -> None:
    """Automated test suite for Day 79 RA Guard & Privacy Extensions."""
    print("=== Testing Layer-2 Switch RA Guard Engine ===")
    switch = RAGuardSwitchEngine()
    switch.configure_port(port_id=1, role=PortRole.TRUSTED)    # Connected to Default Gateway
    switch.configure_port(port_id=12, role=PortRole.UNTRUSTED) # Connected to User Laptop

    # 1. Router Advertisement on TRUSTED port 1 -> FORWARD
    ra_pkt = struct.pack("!IHBB16s16sB3s", 6 << 28, 4, 58, 255, b"\x00" * 16, b"\x00" * 16, ICMP6_TYPE_RA, b"\x00" * 3)
    assert switch.inspect_ingress_frame(port_id=1, raw_ipv6_frame=ra_pkt) is True
    assert switch.forwarded_count == 1
    print("  [PASS] Authorized Router Advertisement on TRUSTED port forwarded.")

    # 2. Rogue Router Advertisement on UNTRUSTED port 12 -> DROP & ALERT
    assert switch.inspect_ingress_frame(port_id=12, raw_ipv6_frame=ra_pkt) is False
    assert switch.dropped_count == 1
    assert len(switch.violations) == 1
    assert switch.violations[0].port_id == 12
    assert switch.violations[0].icmp6_type == ICMP6_TYPE_RA
    print("  [PASS] Rogue Router Advertisement on UNTRUSTED port blocked and logged.")

    # 3. Rogue Redirect (Type 137) on UNTRUSTED port 12 -> DROP
    redirect_pkt = struct.pack("!IHBB16s16sB3s", 6 << 28, 4, 58, 255, b"\x00" * 16, b"\x00" * 16, ICMP6_TYPE_REDIRECT, b"\x00" * 3)
    assert switch.inspect_ingress_frame(port_id=12, raw_ipv6_frame=redirect_pkt) is False
    assert len(switch.violations) == 2
    print("  [PASS] Rogue ICMPv6 Redirect on UNTRUSTED port blocked and logged.")

    # 4. Standard Router Solicitation (Type 133) on UNTRUSTED port 12 -> FORWARD
    rs_pkt = struct.pack("!IHBB16s16sB3s", 6 << 28, 4, 58, 255, b"\x00" * 16, b"\x00" * 16, ICMP6_TYPE_RS, b"\x00" * 3)
    assert switch.inspect_ingress_frame(port_id=12, raw_ipv6_frame=rs_pkt) is True
    print("  [PASS] Legitimate Router Solicitation from client port forwarded.")

    print("\n=== Testing RFC 4941 Temporary Privacy Address Manager ===")
    manager = RFC4941PrivacyAddressManager(
        prefix_str="2001:db8:beef::/64",
        permanent_mac="00:1A:2B:3C:4D:5E",
        base_preferred_lft=86400.0,  # 1 day
        base_valid_lft=604800.0,     # 7 days
    )

    initial_addr = manager.addresses[0]
    assert initial_addr.state == AddressLifecycleState.PREFERRED
    print(f"  [PASS] Initial temporary address generated: {initial_addr.ipv6_address}")

    # New socket selects this preferred address
    selected_ip = manager.select_source_address_for_new_socket()
    assert selected_ip == initial_addr.ipv6_address
    assert initial_addr.active_socket_count == 1
    print(f"  [PASS] Outbound socket bound to PREFERRED address: {selected_ip}")

    # Advance time 86,400 seconds (1 day) -> Address becomes DEPRECATED and fresh one is rotated in
    events = manager.advance_time(86400.0)
    assert initial_addr.state == AddressLifecycleState.DEPRECATED
    assert len(manager.addresses) == 2
    fresh_addr = manager.addresses[1]
    assert fresh_addr.state == AddressLifecycleState.PREFERRED
    print(f"  [PASS] Initial address transitioned PREFERRED -> DEPRECATED.")
    print(f"  [PASS] Rotated fresh PREFERRED address: {fresh_addr.ipv6_address}")

    # Subsequent new socket chooses the FRESH address, NOT the deprecated one!
    new_socket_ip = manager.select_source_address_for_new_socket()
    assert new_socket_ip == fresh_addr.ipv6_address
    assert new_socket_ip != initial_addr.ipv6_address
    print("  [PASS] New outgoing socket successfully selected the fresh address.")

    # Close initial socket and advance time past 7 days -> Address becomes PURGED and is cleaned up
    initial_addr.active_socket_count = 0
    manager.advance_time(604800.0)
    assert initial_addr not in manager.addresses
    print("  [PASS] Expired address cleanly purged from kernel address table.")

    print("\nALL DAY 79 RA GUARD & PRIVACY EXTENSION TESTS PASSED CLEANLY (100% SUCCESS)!")


if __name__ == "__main__":
    main()
