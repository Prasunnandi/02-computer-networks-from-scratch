"""
Day 72: Fixed 40-Byte IPv6 Header & Extension Chain Parser
===========================================================
A pure standard-library Python engine that constructs, serializes,
walks, and parses the 40-byte invariant IPv6 base header and arbitrary
chains of IPv6 Extension Headers (Hop-by-Hop, Routing, Fragment,
Destination Options) terminating in Upper Layer Protocols (TCP/UDP/ICMPv6).

Meets all constraints: 100% Python standard library, clean dataclasses,
bitfield manipulation, binary wire serialization, and automated tests.
"""

from dataclasses import dataclass, field
import ipaddress
import struct
from typing import Dict, List, Optional, Tuple


# IPv6 Protocol Numbers / Next Header Values (IANA Assigned)
NEXT_HEADER_HOP_BY_HOP = 0
NEXT_HEADER_TCP = 6
NEXT_HEADER_UDP = 17
NEXT_HEADER_ROUTING = 43
NEXT_HEADER_FRAGMENT = 44
NEXT_HEADER_ESP = 50
NEXT_HEADER_AH = 51
NEXT_HEADER_ICMPV6 = 58
NEXT_HEADER_NO_NEXT = 59
NEXT_HEADER_DEST_OPTIONS = 60


@dataclass
class IPv6BaseHeader:
    """Represents the invariant 40-byte IPv6 base header."""
    version: int = 6
    traffic_class: int = 0
    flow_label: int = 0
    payload_length: int = 0
    next_header: int = NEXT_HEADER_TCP
    hop_limit: int = 64
    src_ip: str = "2001:db8::1"
    dst_ip: str = "2001:db8::2"

    def pack(self) -> bytes:
        """Serializes the 40-byte base header into wire binary format."""
        if self.version != 6:
            raise ValueError(f"Invalid IPv6 version: {self.version}")
        if not (0 <= self.traffic_class <= 0xFF):
            raise ValueError(f"Traffic class out of 8-bit range: {self.traffic_class}")
        if not (0 <= self.flow_label <= 0xFFFFF):
            raise ValueError(f"Flow label out of 20-bit range: {self.flow_label}")

        # Combine version (4 bits), traffic class (8 bits), flow label (20 bits) into 32 bits
        v_tc_fl = ((self.version & 0x0F) << 28) | ((self.traffic_class & 0xFF) << 20) | (self.flow_label & 0x0FFFFF)

        src_bytes = ipaddress.IPv6Address(self.src_ip).packed
        dst_bytes = ipaddress.IPv6Address(self.dst_ip).packed

        return struct.pack("!IHBB16s16s", v_tc_fl, self.payload_length, self.next_header, self.hop_limit, src_bytes, dst_bytes)

    @classmethod
    def unpack(cls, data: bytes) -> Tuple["IPv6BaseHeader", bytes]:
        """Unpacks the first 40 bytes into an IPv6BaseHeader instance."""
        if len(data) < 40:
            raise ValueError(f"Buffer too short for IPv6 header: {len(data)} < 40 bytes")

        v_tc_fl, payload_len, next_hdr, hop_limit, src_bytes, dst_bytes = struct.unpack("!IHBB16s16s", data[:40])

        version = (v_tc_fl >> 28) & 0x0F
        traffic_class = (v_tc_fl >> 20) & 0xFF
        flow_label = v_tc_fl & 0x0FFFFF

        if version != 6:
            raise ValueError(f"Parsed header has version {version}, expected 6")

        src_ip = str(ipaddress.IPv6Address(src_bytes))
        dst_ip = str(ipaddress.IPv6Address(dst_bytes))

        header = cls(
            version=version,
            traffic_class=traffic_class,
            flow_label=flow_label,
            payload_length=payload_len,
            next_header=next_hdr,
            hop_limit=hop_limit,
            src_ip=src_ip,
            dst_ip=dst_ip,
        )
        return header, data[40:]


@dataclass
class ExtensionHeader:
    """Base class for IPv6 Extension Headers."""
    header_type: int
    next_header: int
    raw_payload: bytes = b""

    def total_bytes(self) -> int:
        return 2 + len(self.raw_payload)


@dataclass
class FragmentHeader(ExtensionHeader):
    """IPv6 Fragment Extension Header (Header Type 44, Fixed 8 bytes)."""
    fragment_offset: int = 0
    res: int = 0
    more_fragments: bool = False
    identification: int = 0

    def __init__(self, next_header: int, fragment_offset: int = 0, more_fragments: bool = False, identification: int = 0):
        super().__init__(header_type=NEXT_HEADER_FRAGMENT, next_header=next_header)
        self.fragment_offset = fragment_offset
        self.more_fragments = more_fragments
        self.identification = identification

    def pack(self) -> bytes:
        """Fixed 8-byte serialization: Next Header (1), Reserved (1), Offset/Res/M (2), Identification (4)."""
        offset_m = ((self.fragment_offset & 0x1FFF) << 3) | (1 if self.more_fragments else 0)
        return struct.pack("!BBHI", self.next_header, 0, offset_m, self.identification)

    @classmethod
    def unpack_fragment(cls, data: bytes) -> Tuple["FragmentHeader", bytes]:
        if len(data) < 8:
            raise ValueError(f"Buffer too short for Fragment Header: {len(data)} < 8 bytes")
        next_hdr, reserved, offset_m, ident = struct.unpack("!BBHI", data[:8])
        frag_offset = (offset_m >> 3) & 0x1FFF
        m_flag = bool(offset_m & 0x01)
        return cls(next_header=next_hdr, fragment_offset=frag_offset, more_fragments=m_flag, identification=ident), data[8:]


@dataclass
class GenericExtensionHeader(ExtensionHeader):
    """Generic 8-octet unit extension header (Hop-by-Hop 0, Routing 43, Dest Options 60)."""
    hdr_ext_len: int = 0  # Length in 8-octet units, not including the first 8 octets

    def pack(self) -> bytes:
        # Total length must be a multiple of 8 bytes: 2 header bytes + payload = (hdr_ext_len + 1) * 8
        content = self.raw_payload
        total_len = 2 + len(content)
        padded_len = ((total_len + 7) // 8) * 8
        padding_needed = padded_len - total_len
        if padding_needed > 0:
            content = content + (b"\x00" * padding_needed)

        ext_len = (len(content) + 2) // 8 - 1
        return struct.pack("!BB", self.next_header, ext_len) + content

    @classmethod
    def unpack_generic(cls, header_type: int, data: bytes) -> Tuple["GenericExtensionHeader", bytes]:
        if len(data) < 2:
            raise ValueError("Buffer too short for generic extension header")
        next_hdr, ext_len = struct.unpack("!BB", data[:2])
        total_len = (ext_len + 1) * 8
        if len(data) < total_len:
            raise ValueError(f"Buffer shorter than declared extension length: {len(data)} < {total_len}")
        payload = data[2:total_len]
        hdr = cls(header_type=header_type, next_header=next_hdr, raw_payload=payload)
        hdr.hdr_ext_len = ext_len
        return hdr, data[total_len:]


class IPv6PacketParser:
    """Parser and validator for complete IPv6 packets with extension chains."""

    KNOWN_EXTENSION_TYPES = {
        NEXT_HEADER_HOP_BY_HOP: "Hop-by-Hop Options",
        NEXT_HEADER_ROUTING: "Routing",
        NEXT_HEADER_FRAGMENT: "Fragment",
        NEXT_HEADER_DEST_OPTIONS: "Destination Options",
    }

    UPPER_LAYER_NAMES = {
        NEXT_HEADER_TCP: "TCP",
        NEXT_HEADER_UDP: "UDP",
        NEXT_HEADER_ICMPV6: "ICMPv6",
        NEXT_HEADER_NO_NEXT: "No Next Header",
    }

    @classmethod
    def parse_packet(cls, packet_bytes: bytes) -> Dict[str, object]:
        """Walks the IPv6 base header and full extension header chain."""
        base_hdr, remaining = IPv6BaseHeader.unpack(packet_bytes)

        if len(remaining) < base_hdr.payload_length:
            raise ValueError(
                f"Truncated IPv6 packet: payload length {base_hdr.payload_length} > remaining {len(remaining)}"
            )

        # Slice precisely to declared payload length
        payload_data = remaining[:base_hdr.payload_length]

        chain: List[ExtensionHeader] = []
        curr_next_hdr = base_hdr.next_header
        curr_data = payload_data

        while curr_next_hdr in cls.KNOWN_EXTENSION_TYPES:
            ext_type = curr_next_hdr
            if ext_type == NEXT_HEADER_FRAGMENT:
                frag_hdr, curr_data = FragmentHeader.unpack_fragment(curr_data)
                chain.append(frag_hdr)
                curr_next_hdr = frag_hdr.next_header
            else:
                gen_hdr, curr_data = GenericExtensionHeader.unpack_generic(ext_type, curr_data)
                chain.append(gen_hdr)
                curr_next_hdr = gen_hdr.next_header

        return {
            "base_header": base_hdr,
            "extension_chain": chain,
            "upper_layer_protocol": curr_next_hdr,
            "upper_layer_name": cls.UPPER_LAYER_NAMES.get(curr_next_hdr, f"Unknown ({curr_next_hdr})"),
            "upper_layer_payload": curr_data,
        }

    @classmethod
    def assemble_packet(
        cls,
        base_hdr: IPv6BaseHeader,
        extensions: List[ExtensionHeader],
        upper_payload: bytes,
    ) -> bytes:
        """Assembles a valid IPv6 wire packet with linked extension headers."""
        ext_bytes_list: List[bytes] = []

        # Serialize extension chain
        for ext in extensions:
            if isinstance(ext, FragmentHeader):
                ext_bytes_list.append(ext.pack())
            elif isinstance(ext, GenericExtensionHeader):
                ext_bytes_list.append(ext.pack())
            else:
                raise TypeError(f"Unsupported extension header class: {type(ext)}")

        full_payload = b"".join(ext_bytes_list) + upper_payload
        base_hdr.payload_length = len(full_payload)

        # Link base header next_header to the first extension header (or upper layer if no extensions)
        if extensions:
            base_hdr.next_header = extensions[0].header_type
        # Link each extension header's next_header to subsequent or upper layer
        for i in range(len(extensions) - 1):
            extensions[i].next_header = extensions[i + 1].header_type

        # Re-pack extensions if next_header fields changed
        repacked_exts = []
        for ext in extensions:
            if isinstance(ext, FragmentHeader):
                repacked_exts.append(ext.pack())
            elif isinstance(ext, GenericExtensionHeader):
                repacked_exts.append(ext.pack())

        wire_payload = b"".join(repacked_exts) + upper_payload
        base_hdr.payload_length = len(wire_payload)

        return base_hdr.pack() + wire_payload


def main() -> None:
    """Automated verification test suite for IPv6 Header & Extension Chain Parser."""
    print("=== Testing IPv6 Base Header Serialization & Parsing ===")
    base = IPv6BaseHeader(
        version=6,
        traffic_class=0x40,  # DSCP / ECN
        flow_label=0xABCDE,
        payload_length=0,
        next_header=NEXT_HEADER_TCP,
        hop_limit=128,
        src_ip="2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        dst_ip="fe80::1",
    )
    raw_base = base.pack()
    assert len(raw_base) == 40, f"IPv6 base header must be invariant 40 bytes, got {len(raw_base)}"

    parsed_base, remaining = IPv6BaseHeader.unpack(raw_base)
    assert parsed_base.version == 6
    assert parsed_base.traffic_class == 0x40
    assert parsed_base.flow_label == 0xABCDE
    assert parsed_base.hop_limit == 128
    assert parsed_base.src_ip == "2001:db8:85a3::8a2e:370:7334"
    assert parsed_base.dst_ip == "fe80::1"
    assert len(remaining) == 0
    print("  [PASS] Base header 40-byte packing and bitfield unpacking verified.")

    print("\n=== Testing Direct Base -> TCP (No Extensions) ===")
    tcp_payload = b"GET / HTTP/1.1\r\nHost: example.internal\r\n\r\n"
    wire_pkt = IPv6PacketParser.assemble_packet(base, [], tcp_payload)
    assert len(wire_pkt) == 40 + len(tcp_payload)

    parsed = IPv6PacketParser.parse_packet(wire_pkt)
    assert parsed["upper_layer_protocol"] == NEXT_HEADER_TCP
    assert parsed["upper_layer_name"] == "TCP"
    assert len(parsed["extension_chain"]) == 0
    assert parsed["upper_layer_payload"] == tcp_payload
    print("  [PASS] Direct base -> TCP packet parsed successfully.")

    print("\n=== Testing Complex Extension Chain: Hop-by-Hop -> Fragment -> TCP ===")
    hop_by_hop = GenericExtensionHeader(
        header_type=NEXT_HEADER_HOP_BY_HOP,
        next_header=NEXT_HEADER_FRAGMENT,
        raw_payload=b"\x05\x02\x00\x00\x01\x00",  # Router Alert option padded
    )
    frag_hdr = FragmentHeader(
        next_header=NEXT_HEADER_TCP,
        fragment_offset=185,  # 185 * 8 = 1480 bytes offset
        more_fragments=True,
        identification=0xCAFEBABE,
    )

    base2 = IPv6BaseHeader(
        src_ip="2001:db8:1::10",
        dst_ip="2001:db8:2::20",
        hop_limit=64,
    )

    payload_segment = b"FRAGMENTED_TCP_PAYLOAD_CHUNK_DATA_HERE"
    complex_wire = IPv6PacketParser.assemble_packet(base2, [hop_by_hop, frag_hdr], payload_segment)

    parsed_complex = IPv6PacketParser.parse_packet(complex_wire)
    chain = parsed_complex["extension_chain"]
    assert len(chain) == 2, f"Expected 2 extensions, found {len(chain)}"
    assert isinstance(chain[0], GenericExtensionHeader)
    assert chain[0].header_type == NEXT_HEADER_HOP_BY_HOP
    assert isinstance(chain[1], FragmentHeader)
    assert chain[1].fragment_offset == 185
    assert chain[1].more_fragments is True
    assert chain[1].identification == 0xCAFEBABE
    assert parsed_complex["upper_layer_protocol"] == NEXT_HEADER_TCP
    assert parsed_complex["upper_layer_payload"] == payload_segment
    print("  [PASS] Hop-by-Hop -> Fragment -> TCP chain walked and verified.")

    print("\n=== Testing Malformed / Truncated Boundary Violations ===")
    try:
        IPv6BaseHeader.unpack(b"\x60\x00" * 15)  # 30 bytes (< 40)
        assert False, "Should have raised ValueError on truncated base header"
    except ValueError as e:
        assert "Buffer too short" in str(e)

    # Base header declares 100 bytes payload, but wire only provides 20 bytes
    bad_base = IPv6BaseHeader(payload_length=100)
    truncated_wire = bad_base.pack() + (b"\x00" * 20)
    try:
        IPv6PacketParser.parse_packet(truncated_wire)
        assert False, "Should have raised ValueError on payload truncation"
    except ValueError as e:
        assert "Truncated IPv6 packet" in str(e)
    print("  [PASS] Malformed and truncated boundary protections verified.")

    print("\nALL DAY 72 IPV6 EXTENSION CHAIN TESTS PASSED CLEANLY (100% SUCCESS)!")


if __name__ == "__main__":
    main()
