"""
Day 76: IPv6 Path MTU Discovery (PMTUD) & Packet Fragmentation Engine
======================================================================
A pure Python standard-library implementation of RFC 8201 PMTUD and RFC 8200
IPv6 Fragment Extension Headers (Type 44).

Features:
1. ICMPv6 Packet Too Big (Type 2, Code 0) generator and parser with 32-bit MTU field.
2. 8-octet aligned payload slicing and Fragment Extension Header encoding (13-bit offset, M flag, 32-bit ID).
3. Path MTU cache manager with minimum 1280-byte clamping.
4. Robust fragment reassembly buffer with offset tracking and out-of-order handling.
5. Automated test assertions with 100% pass rate.
"""

from dataclasses import dataclass, field
import ipaddress
import struct
from typing import Dict, List, Optional, Tuple


NEXT_HEADER_TCP = 6
NEXT_HEADER_UDP = 17
NEXT_HEADER_FRAGMENT = 44
NEXT_HEADER_ICMPV6 = 58

IPV6_MIN_MTU = 1280
IPV6_BASE_HDR_LEN = 40
FRAG_HDR_LEN = 8


@dataclass
class PacketTooBigMessage:
    """ICMPv6 Type 2, Code 0: Packet Too Big (RFC 4443)."""
    next_hop_mtu: int
    invoking_packet: bytes

    def pack(self) -> bytes:
        # 1 byte type (2), 1 byte code (0), 2 bytes checksum (0 for test), 4 bytes MTU
        hdr = struct.pack("!BBHI", 2, 0, 0, self.next_hop_mtu)
        # Invoking packet truncated so total ICMPv6 payload does not exceed 1280 - 40 = 1240 bytes
        max_invoking = IPV6_MIN_MTU - IPV6_BASE_HDR_LEN - 8
        trimmed_invoking = self.invoking_packet[:max_invoking]
        return hdr + trimmed_invoking

    @classmethod
    def unpack(cls, data: bytes) -> "PacketTooBigMessage":
        if len(data) < 8:
            raise ValueError("Buffer too short for Packet Too Big header")
        msg_type, code, cksum, mtu = struct.unpack("!BBHI", data[:8])
        if msg_type != 2 or code != 0:
            raise ValueError(f"Invalid PTB type/code: type={msg_type}, code={code}")
        invoking = data[8:]
        return cls(next_hop_mtu=mtu, invoking_packet=invoking)


@dataclass
class FragmentHeader:
    """IPv6 Fragment Extension Header (Header Type 44, 8 bytes)."""
    next_header: int
    fragment_offset: int  # Measured in units of 8 octets (13 bits)
    more_fragments: bool  # M flag (1 bit)
    identification: int   # 32-bit unsigned integer

    def pack(self) -> bytes:
        if not (0 <= self.fragment_offset <= 0x1FFF):
            raise ValueError(f"Fragment offset out of 13-bit range: {self.fragment_offset}")
        offset_m = ((self.fragment_offset & 0x1FFF) << 3) | (1 if self.more_fragments else 0)
        return struct.pack("!BBHI", self.next_header, 0, offset_m, self.identification & 0xFFFFFFFF)

    @classmethod
    def unpack(cls, data: bytes) -> Tuple["FragmentHeader", bytes]:
        if len(data) < 8:
            raise ValueError("Buffer too short for Fragment Header")
        next_hdr, reserved, offset_m, ident = struct.unpack("!BBHI", data[:8])
        frag_offset = (offset_m >> 3) & 0x1FFF
        m_flag = bool(offset_m & 0x01)
        return cls(next_header=next_hdr, fragment_offset=frag_offset, more_fragments=m_flag, identification=ident), data[8:]


@dataclass
class IPv6FragmentedPacket:
    """Wire representation of an individual fragmented IPv6 packet."""
    src_ip: str
    dst_ip: str
    frag_header: FragmentHeader
    payload_chunk: bytes

    def pack(self) -> bytes:
        frag_bytes = self.frag_header.pack()
        full_payload = frag_bytes + self.payload_chunk
        payload_len = len(full_payload)

        # Base header: version (6), next_header = 44 (Fragment)
        v_tc_fl = (6 << 28)
        src_bytes = ipaddress.IPv6Address(self.src_ip).packed
        dst_bytes = ipaddress.IPv6Address(self.dst_ip).packed

        base_bytes = struct.pack("!IHBB16s16s", v_tc_fl, payload_len, NEXT_HEADER_FRAGMENT, 64, src_bytes, dst_bytes)
        return base_bytes + full_payload

    @classmethod
    def unpack(cls, data: bytes) -> "IPv6FragmentedPacket":
        if len(data) < 48:
            raise ValueError("Buffer too short for IPv6 Base + Fragment header")
        v_tc_fl, payload_len, next_hdr, hop_limit, src_bytes, dst_bytes = struct.unpack("!IHBB16s16s", data[:40])
        if next_hdr != NEXT_HEADER_FRAGMENT:
            raise ValueError(f"Expected Next Header 44 (Fragment), got {next_hdr}")

        frag_hdr, chunk_data = FragmentHeader.unpack(data[40:40 + payload_len])
        return cls(
            src_ip=str(ipaddress.IPv6Address(src_bytes)),
            dst_ip=str(ipaddress.IPv6Address(dst_bytes)),
            frag_header=frag_hdr,
            payload_chunk=chunk_data,
        )


class PMTUDiscoveryEngine:
    """Manages Path MTU discovery and packet fragmentation for outbound traffic."""

    def __init__(self, default_link_mtu: int = 1500):
        self.default_link_mtu = default_link_mtu
        self.pmtu_cache: Dict[str, int] = {}
        self.next_ident: int = 0x1000

    def get_pmtu(self, dst_ip: str) -> int:
        return self.pmtu_cache.get(dst_ip, self.default_link_mtu)

    def process_icmpv6_ptb(self, ptb: PacketTooBigMessage, dst_ip: str) -> int:
        """Processes ICMPv6 Packet Too Big and clamps PMTU to at least 1280 octets."""
        new_pmtu = max(ptb.next_hop_mtu, IPV6_MIN_MTU)
        self.pmtu_cache[dst_ip] = new_pmtu
        return new_pmtu

    def fragment_payload(
        self,
        src_ip: str,
        dst_ip: str,
        upper_protocol: int,
        payload: bytes,
    ) -> List[IPv6FragmentedPacket]:
        """Slices an oversized payload into 8-octet aligned fragments."""
        pmtu = self.get_pmtu(dst_ip)
        unfrag_len = IPV6_BASE_HDR_LEN + FRAG_HDR_LEN
        max_chunk = ((pmtu - unfrag_len) // 8) * 8

        if max_chunk <= 0:
            raise ValueError(f"PMTU {pmtu} too small to carry fragment header")

        self.next_ident = (self.next_ident + 1) & 0xFFFFFFFF
        frag_id = self.next_ident

        packets: List[IPv6FragmentedPacket] = []
        bytes_sent = 0
        total_len = len(payload)

        while bytes_sent < total_len:
            rem = total_len - bytes_sent
            this_chunk_len = min(rem, max_chunk)
            more = (bytes_sent + this_chunk_len < total_len)
            offset_8octet = bytes_sent // 8

            chunk_bytes = payload[bytes_sent:bytes_sent + this_chunk_len]
            frag_hdr = FragmentHeader(
                next_header=upper_protocol,
                fragment_offset=offset_8octet,
                more_fragments=more,
                identification=frag_id,
            )
            pkt = IPv6FragmentedPacket(
                src_ip=src_ip,
                dst_ip=dst_ip,
                frag_header=frag_hdr,
                payload_chunk=chunk_bytes,
            )
            packets.append(pkt)
            bytes_sent += this_chunk_len

        return packets


class IPv6ReassemblyEngine:
    """Reassembles fragmented IPv6 packets into complete contiguous payloads."""

    def __init__(self):
        # Key: (src_ip, dst_ip, identification) -> Dict of byte_offset -> chunk
        self.buffers: Dict[Tuple[str, str, int], Dict[int, bytes]] = {}
        self.has_final_fragment: Dict[Tuple[str, str, int], int] = {}  # Stores total expected length

    def receive_fragment(self, pkt: IPv6FragmentedPacket) -> Optional[bytes]:
        """Processes an incoming fragment. Returns reassembled payload when complete, else None."""
        key = (pkt.src_ip, pkt.dst_ip, pkt.frag_header.identification)
        if key not in self.buffers:
            self.buffers[key] = {}

        byte_offset = pkt.frag_header.fragment_offset * 8
        self.buffers[key][byte_offset] = pkt.payload_chunk

        if not pkt.frag_header.more_fragments:
            total_expected = byte_offset + len(pkt.payload_chunk)
            self.has_final_fragment[key] = total_expected

        if key in self.has_final_fragment:
            total_expected = self.has_final_fragment[key]
            # Check if all bytes from 0 to total_expected are present contiguously
            sorted_offsets = sorted(self.buffers[key].keys())
            curr_pos = 0
            reassembled = bytearray()
            for off in sorted_offsets:
                if off == curr_pos:
                    chunk = self.buffers[key][off]
                    reassembled += chunk
                    curr_pos += len(chunk)
                elif off < curr_pos:
                    # Overlapping fragment, take remainder
                    overlap = curr_pos - off
                    chunk = self.buffers[key][off][overlap:]
                    reassembled += chunk
                    curr_pos += len(chunk)

            if curr_pos >= total_expected:
                # Reassembly complete! Clean up state
                del self.buffers[key]
                del self.has_final_fragment[key]
                return bytes(reassembled[:total_expected])

        return None


def main() -> None:
    """Automated test suite for Day 76 PMTUD & Fragmentation Engine."""
    print("=== Testing ICMPv6 Packet Too Big Message Packing & Parsing ===")
    dummy_invoking = b"\x60\x00\x00\x00\x05\xd0\x06\x40" + (b"\xaa" * 100)
    ptb = PacketTooBigMessage(next_hop_mtu=1420, invoking_packet=dummy_invoking)
    ptb_wire = ptb.pack()
    assert len(ptb_wire) == 8 + len(dummy_invoking)

    parsed_ptb = PacketTooBigMessage.unpack(ptb_wire)
    assert parsed_ptb.next_hop_mtu == 1420
    assert parsed_ptb.invoking_packet == dummy_invoking
    print("  [PASS] ICMPv6 Packet Too Big wire serialization and parsing verified.")

    print("\n=== Testing Fragment Header Bitfield Operations ===")
    frag_hdr = FragmentHeader(
        next_header=NEXT_HEADER_TCP,
        fragment_offset=185,  # 185 * 8 = 1480 bytes
        more_fragments=True,
        identification=0xCAFE1234,
    )
    raw_frag = frag_hdr.pack()
    assert len(raw_frag) == 8
    unpacked_frag, rem = FragmentHeader.unpack(raw_frag)
    assert unpacked_frag.next_header == NEXT_HEADER_TCP
    assert unpacked_frag.fragment_offset == 185
    assert unpacked_frag.more_fragments is True
    assert unpacked_frag.identification == 0xCAFE1234
    print("  [PASS] Fragment Header (13-bit offset, M flag, 32-bit ID) verified.")

    print("\n=== Testing PMTUD Update & 8-Byte Aligned Payload Slicing ===")
    pmtud = PMTUDiscoveryEngine(default_link_mtu=1500)
    dest = "2001:db8:cafe::1"
    src = "2001:db8:feed::1"

    # Initial PMTU should be default 1500
    assert pmtud.get_pmtu(dest) == 1500

    # Bottleneck router signals PTB MTU 1400
    new_pmtu = pmtud.process_icmpv6_ptb(ptb=PacketTooBigMessage(next_hop_mtu=1400, invoking_packet=b""), dst_ip=dest)
    assert new_pmtu == 1400
    assert pmtud.get_pmtu(dest) == 1400

    # Unfragmentable header: 40 (Base) + 8 (Frag) = 48.
    # Max chunk: ((1400 - 48) // 8) * 8 = (1352 // 8) * 8 = 1352 bytes.
    large_payload = bytes([i % 256 for i in range(3000)])
    frags = pmtud.fragment_payload(src_ip=src, dst_ip=dest, upper_protocol=NEXT_HEADER_TCP, payload=large_payload)

    # 3000 bytes payload / 1352 chunk size = 3 fragments (1352 + 1352 + 296)
    assert len(frags) == 3
    assert len(frags[0].payload_chunk) == 1352
    assert frags[0].frag_header.fragment_offset == 0
    assert frags[0].frag_header.more_fragments is True

    assert len(frags[1].payload_chunk) == 1352
    assert frags[1].frag_header.fragment_offset == 169  # 1352 / 8 = 169
    assert frags[1].frag_header.more_fragments is True

    assert len(frags[2].payload_chunk) == 296  # 3000 - 2704 = 296
    assert frags[2].frag_header.fragment_offset == 338  # 2704 / 8 = 338
    assert frags[2].frag_header.more_fragments is False
    print("  [PASS] 3000-byte payload sliced into 3 8-octet aligned fragments.")

    print("\n=== Testing End-to-End Fragmentation, Serialization & Reassembly ===")
    reassembly = IPv6ReassemblyEngine()

    # Wire pack all fragments
    wire_packets = [f.pack() for f in frags]

    # Receive out of order: Fragment 2, then Fragment 0, then Fragment 1
    p2 = IPv6FragmentedPacket.unpack(wire_packets[2])
    p0 = IPv6FragmentedPacket.unpack(wire_packets[0])
    p1 = IPv6FragmentedPacket.unpack(wire_packets[1])

    res = reassembly.receive_fragment(p2)
    assert res is None  # Incomplete
    res = reassembly.receive_fragment(p0)
    assert res is None  # Incomplete
    res = reassembly.receive_fragment(p1)
    assert res is not None  # Complete!

    assert len(res) == 3000
    assert res == large_payload
    print("  [PASS] Out-of-order fragment reassembly perfectly reconstructed original 3000-byte stream.")

    print("\n=== Testing Architectural Minimum MTU 1280 Rule ===")
    # If a broken router advertises MTU 1000 (< 1280), engine must clamp to 1280
    clamped = pmtud.process_icmpv6_ptb(ptb=PacketTooBigMessage(next_hop_mtu=1000, invoking_packet=b""), dst_ip="2001:db8:small::1")
    assert clamped == 1280
    assert pmtud.get_pmtu("2001:db8:small::1") == 1280
    print("  [PASS] IPv6 1280-byte architectural minimum MTU enforcement verified.")

    print("\nALL DAY 76 PMTUD & FRAGMENTATION ENGINE TESTS PASSED CLEANLY (100% SUCCESS)!")


if __name__ == "__main__":
    main()
