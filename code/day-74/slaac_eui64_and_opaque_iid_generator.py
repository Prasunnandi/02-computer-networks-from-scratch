"""
Day 74: SLAAC EUI-64 & RFC 7217 Opaque IID Generator with DAD Engine
=====================================================================
A pure Python standard-library implementation of Stateless Address
Autoconfiguration (RFC 4862, RFC 4291, RFC 7217).

Features:
1. Modified EUI-64 generation with IEEE 802 Universal/Local bit inversion and 0xFFFE insertion.
2. RFC 7217 Semantically Opaque Interface Identifier generation via HMAC-SHA256.
3. Prefix Information Option (PIO) parsing with A (Autonomous) and L (On-link) flag evaluation.
4. Duplicate Address Detection (DAD) state machine simulation with collision handling.
5. Automated test assertions with 100% pass rate.
"""

from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import ipaddress
import struct
from typing import Dict, List, Optional, Tuple


class AddressStatus(Enum):
    TENTATIVE = "TENTATIVE"
    PREFERRED = "PREFERRED"
    DEPRECATED = "DEPRECATED"
    DUPLICATE = "DUPLICATE"


def generate_modified_eui64(mac_str: str) -> str:
    """Converts a 48-bit Ethernet MAC (e.g. 00:1A:2B:3C:4D:5E) into a 64-bit Modified EUI-64 IID."""
    clean_mac = mac_str.replace(":", "").replace("-", "")
    if len(clean_mac) != 12:
        raise ValueError(f"Invalid MAC address length: {mac_str}")

    octets = bytearray.fromhex(clean_mac)
    # 1. Invert Universal/Local (U/L) bit (bit 1 of octet 0)
    octets[0] ^= 0x02

    # 2. Insert 0xFFFE between octet 2 and octet 3
    eui64_bytes = octets[0:3] + b"\xff\xfe" + octets[3:6]

    # Format into standard 4-hex-digit colon-separated blocks
    words = struct.unpack("!HHHH", eui64_bytes)
    return ":".join(f"{w:04x}" for w in words)


def generate_rfc7217_opaque_iid(
    prefix_str: str,
    net_iface: str,
    net_id: str,
    dad_counter: int,
    secret_key: bytes,
) -> str:
    """
    Computes RFC 7217 Semantically Opaque Interface Identifier via HMAC-SHA256.
    IID = Truncate_64(HMAC-SHA256_K(Prefix || Net_Iface || Net_ID || DAD_Counter))
    """
    prefix_network = ipaddress.IPv6Network(prefix_str, strict=False)
    prefix_bytes = prefix_network.network_address.packed[:8]  # First 64 bits

    message = (
        prefix_bytes
        + net_iface.encode("utf-8")
        + net_id.encode("utf-8")
        + struct.pack("!I", dad_counter)
    )

    digest = hmac.new(secret_key, message, hashlib.sha256).digest()
    iid_bytes = digest[:8]

    # RFC 7217 Section 3.3: Set or clear any reserved values if needed, standard allows raw 64-bit IID
    words = struct.unpack("!HHHH", iid_bytes)
    return ":".join(f"{w:04x}" for w in words)


@dataclass
class PrefixInformationOption:
    """Represents an ICMPv6 Router Advertisement Prefix Information Option (RFC 4861)."""
    prefix: str
    prefix_len: int = 64
    on_link: bool = True           # L flag
    autonomous: bool = True        # A flag
    valid_lifetime: int = 2592000  # 30 days
    preferred_lifetime: int = 604800  # 7 days

    def pack(self) -> bytes:
        p_bytes = ipaddress.IPv6Network(self.prefix, strict=False).network_address.packed
        flags = (0x80 if self.on_link else 0) | (0x40 if self.autonomous else 0)
        return struct.pack("!BBBBII4s16s", 3, 4, self.prefix_len, flags, self.valid_lifetime, self.preferred_lifetime, b"\x00" * 4, p_bytes)

    @classmethod
    def unpack(cls, data: bytes) -> "PrefixInformationOption":
        if len(data) < 32:
            raise ValueError("Buffer too short for PIO option (needs 32 bytes)")
        opt_type, opt_len, prefix_len, flags, valid_lft, pref_lft, _, p_bytes = struct.unpack("!BBBBII4s16s", data[:32])
        if opt_type != 3 or opt_len != 4:
            raise ValueError(f"Invalid PIO type/length: type={opt_type}, len={opt_len}")
        on_link = bool(flags & 0x80)
        autonomous = bool(flags & 0x40)
        prefix_str = f"{ipaddress.IPv6Address(p_bytes)}/{prefix_len}"
        return cls(prefix=prefix_str, prefix_len=prefix_len, on_link=on_link, autonomous=autonomous, valid_lifetime=valid_lft, preferred_lifetime=pref_lft)


@dataclass
class SLAACAddressRecord:
    """Tracks a configured SLAAC address and its DAD verification status."""
    address: str
    prefix: str
    iid_type: str  # "EUI64" or "RFC7217"
    status: AddressStatus = AddressStatus.TENTATIVE
    dad_counter: int = 0
    valid_lifetime: int = 2592000
    preferred_lifetime: int = 604800


class SLAACInterfaceEngine:
    """Simulates an operating system SLAAC autoconfiguration engine with DAD verification."""

    def __init__(self, iface_name: str, mac_addr: str, secret_key: Optional[bytes] = None):
        self.iface_name = iface_name
        self.mac_addr = mac_addr
        self.secret_key = secret_key or b"\x12\x34\x56\x78" * 8  # 32-byte key
        self.addresses: Dict[str, SLAACAddressRecord] = {}
        self.dad_probes_sent: List[str] = []

    def configure_link_local(self, use_rfc7217: bool = False, net_id: str = "local") -> str:
        """Configures the mandatory fe80::/64 link-local address."""
        if use_rfc7217:
            iid = generate_rfc7217_opaque_iid("fe80::/64", self.iface_name, net_id, 0, self.secret_key)
            iid_type = "RFC7217"
        else:
            iid = generate_modified_eui64(self.mac_addr)
            iid_type = "EUI64"

        candidate = str(ipaddress.IPv6Address(f"fe80::{iid}"))
        record = SLAACAddressRecord(address=candidate, prefix="fe80::/64", iid_type=iid_type, status=AddressStatus.TENTATIVE)
        self.addresses[candidate] = record
        self._transmit_dad_probe(candidate)
        return candidate

    def process_router_advertisement_pio(
        self,
        pio: PrefixInformationOption,
        net_id: str = "corp-lan",
        use_rfc7217: bool = True,
    ) -> Optional[str]:
        """Processes an incoming RA Prefix Information Option and autoconfigures global address if A=1."""
        if not pio.autonomous:
            return None  # SLAAC disallowed by router (A flag clear)

        prefix_net = ipaddress.IPv6Network(pio.prefix, strict=False)
        prefix_base = str(prefix_net.network_address)

        if use_rfc7217:
            iid = generate_rfc7217_opaque_iid(pio.prefix, self.iface_name, net_id, 0, self.secret_key)
            iid_type = "RFC7217"
        else:
            iid = generate_modified_eui64(self.mac_addr)
            iid_type = "EUI64"

        # Form candidate IPv6 address
        candidate_bytes = prefix_net.network_address.packed[:8] + ipaddress.IPv6Address(f"::{iid}").packed[8:]
        candidate_addr = str(ipaddress.IPv6Address(candidate_bytes))

        record = SLAACAddressRecord(
            address=candidate_addr,
            prefix=pio.prefix,
            iid_type=iid_type,
            status=AddressStatus.TENTATIVE,
            valid_lifetime=pio.valid_lifetime,
            preferred_lifetime=pio.preferred_lifetime,
        )
        self.addresses[candidate_addr] = record
        self._transmit_dad_probe(candidate_addr)
        return candidate_addr

    def _transmit_dad_probe(self, candidate_ip: str) -> None:
        """Simulates transmitting an ICMPv6 NS probe with Source = :: to Solicited-Node Multicast."""
        self.dad_probes_sent.append(candidate_ip)

    def handle_dad_collision(self, candidate_ip: str, net_id: str = "corp-lan") -> Optional[str]:
        """Handles a DAD collision notification (e.g. NA received for tentative IP)."""
        if candidate_ip not in self.addresses:
            return None

        record = self.addresses[candidate_ip]
        if record.iid_type == "EUI64":
            record.status = AddressStatus.DUPLICATE
            return None  # Permanent collision for fixed MAC hardware address

        # RFC 7217: Increment DAD counter and generate new candidate address
        del self.addresses[candidate_ip]
        new_counter = record.dad_counter + 1
        new_iid = generate_rfc7217_opaque_iid(record.prefix, self.iface_name, net_id, new_counter, self.secret_key)

        prefix_net = ipaddress.IPv6Network(record.prefix, strict=False)
        candidate_bytes = prefix_net.network_address.packed[:8] + ipaddress.IPv6Address(f"::{new_iid}").packed[8:]
        new_candidate = str(ipaddress.IPv6Address(candidate_bytes))

        new_record = SLAACAddressRecord(
            address=new_candidate,
            prefix=record.prefix,
            iid_type="RFC7217",
            status=AddressStatus.TENTATIVE,
            dad_counter=new_counter,
            valid_lifetime=record.valid_lifetime,
            preferred_lifetime=record.preferred_lifetime,
        )
        self.addresses[new_candidate] = new_record
        self._transmit_dad_probe(new_candidate)
        return new_candidate

    def complete_dad_success(self, candidate_ip: str) -> None:
        """Called when DAD timer expires without conflict, promoting address to PREFERRED."""
        if candidate_ip in self.addresses:
            self.addresses[candidate_ip].status = AddressStatus.PREFERRED


def main() -> None:
    """Automated test suite for Day 74 SLAAC & IID Generator."""
    print("=== Testing Modified EUI-64 Generation ===")
    mac = "00:1A:2B:3C:4D:5E"
    eui64 = generate_modified_eui64(mac)
    # Expected: 00 -> 02, insert fffe -> 021a:2bff:fe3c:4d5e
    assert eui64 == "021a:2bff:fe3c:4d5e", f"Expected 021a:2bff:fe3c:4d5e, got {eui64}"
    print(f"  [PASS] MAC {mac} -> EUI-64 {eui64} verified.")

    # Test MAC with already set local bit: 02:00:00:00:00:01 -> 0000:00ff:fe00:0001
    mac_local = "02:00:00:00:00:01"
    eui64_local = generate_modified_eui64(mac_local)
    assert eui64_local == "0000:00ff:fe00:0001", f"Got {eui64_local}"
    print("  [PASS] U/L bit flip on locally administered MAC verified.")

    print("\n=== Testing RFC 7217 Semantically Opaque IID Generation ===")
    secret_key = b"SUPER_SECRET_HOST_ENTROPY_KEY_32"
    prefix1 = "2001:db8:1::/64"
    prefix2 = "2001:db8:2::/64"

    iid1 = generate_rfc7217_opaque_iid(prefix1, "eth0", "home-net", 0, secret_key)
    iid2 = generate_rfc7217_opaque_iid(prefix2, "eth0", "home-net", 0, secret_key)
    iid1_repeat = generate_rfc7217_opaque_iid(prefix1, "eth0", "home-net", 0, secret_key)

    # Invariant 1: Stability per prefix
    assert iid1 == iid1_repeat, "RFC 7217 must be deterministic for identical parameters"
    # Invariant 2: Prefix isolation (uncorrelated across different prefixes)
    assert iid1 != iid2, "RFC 7217 must produce completely different IIDs across different prefixes"
    print(f"  [PASS] Deterministic stability verified: {iid1}")
    print(f"  [PASS] Subnet prefix privacy isolation verified: {iid1} != {iid2}")

    print("\n=== Testing PIO Wire Packing and Unpacking ===")
    pio = PrefixInformationOption(prefix="2001:db8:acad::/64", on_link=True, autonomous=True)
    pio_bytes = pio.pack()
    assert len(pio_bytes) == 32
    unpacked_pio = PrefixInformationOption.unpack(pio_bytes)
    assert unpacked_pio.on_link is True
    assert unpacked_pio.autonomous is True
    assert "2001:db8:acad::/64" in unpacked_pio.prefix
    print("  [PASS] PIO wire serialization and flag verification complete.")

    print("\n=== Testing SLAAC Interface Lifecycle & DAD Collision Engine ===")
    engine = SLAACInterfaceEngine(iface_name="eth0", mac_addr=mac, secret_key=secret_key)

    # 1. Configure Link-Local
    ll_addr = engine.configure_link_local(use_rfc7217=False)
    assert ll_addr == "fe80::21a:2bff:fe3c:4d5e"
    assert engine.addresses[ll_addr].status == AddressStatus.TENTATIVE
    engine.complete_dad_success(ll_addr)
    assert engine.addresses[ll_addr].status == AddressStatus.PREFERRED
    print(f"  [PASS] Link-local autoconfiguration and DAD promotion complete: {ll_addr}")

    # 2. Autonomous PIO with RFC 7217
    global_addr = engine.process_router_advertisement_pio(pio, net_id="office-vlan", use_rfc7217=True)
    assert global_addr is not None
    assert engine.addresses[global_addr].status == AddressStatus.TENTATIVE
    print(f"  [PASS] Autonomous global address candidate generated: {global_addr}")

    # 3. Simulate DAD Collision on RFC 7217 candidate
    new_candidate = engine.handle_dad_collision(global_addr, net_id="office-vlan")
    assert new_candidate is not None
    assert new_candidate != global_addr
    assert engine.addresses[new_candidate].dad_counter == 1
    assert engine.addresses[new_candidate].status == AddressStatus.TENTATIVE
    print(f"  [PASS] Collision resolved: DAD counter incremented, new candidate: {new_candidate}")

    # 4. Successful completion of second candidate
    engine.complete_dad_success(new_candidate)
    assert engine.addresses[new_candidate].status == AddressStatus.PREFERRED
    print("  [PASS] Second candidate successfully promoted to PREFERRED.")

    # 5. Autonomous flag disabled (A=0) should yield None
    no_auto_pio = PrefixInformationOption(prefix="2001:db8:static::/64", autonomous=False)
    result = engine.process_router_advertisement_pio(no_auto_pio)
    assert result is None
    print("  [PASS] A=0 correctly prevents autonomous address autoconfiguration.")

    print("\nALL DAY 74 SLAAC & IID GENERATOR TESTS PASSED CLEANLY (100% SUCCESS)!")


if __name__ == "__main__":
    main()
