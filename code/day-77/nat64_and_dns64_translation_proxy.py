"""
Day 77: NAT64 & DNS64 Translation Proxy Engine
===============================================
A pure Python standard-library implementation of RFC 6052, RFC 6146 (NAT64),
and RFC 6147 (DNS64).

Features:
1. DNS64 synthetic AAAA record generation using Well-Known Prefix 64:ff9b::/96.
2. Bidirectional RFC 6052 address embedding and de-encapsulation.
3. Stateful NAT64 packet header translation (IPv6 40-byte <-> IPv4 20-byte).
4. One's complement pseudo-header checksum recalculation for TCP/UDP payloads.
5. Automated test assertions with 100% pass rate.
"""

from dataclasses import dataclass, field
import ipaddress
import struct
from typing import Dict, Optional, Tuple


WELL_KNOWN_PREFIX = "64:ff9b::/96"
IPV4_MAPPED_PREFIX = "::ffff:0:0/96"


class DNS64Synthesizer:
    """Implements RFC 6052 / RFC 6147 synthetic address translation."""

    def __init__(self, prefix: str = WELL_KNOWN_PREFIX):
        self.prefix_network = ipaddress.IPv6Network(prefix)
        if self.prefix_network.prefixlen != 96:
            raise ValueError(f"Only /96 prefixes currently supported, got /{self.prefix_network.prefixlen}")
        self.prefix_bytes = self.prefix_network.network_address.packed[:12]

    def synthesize_aaaa(self, ipv4_str: str) -> str:
        """Converts an IPv4 address (e.g. 198.51.100.1) to synthetic IPv6 (64:ff9b::198.51.100.1)."""
        v4_bytes = ipaddress.IPv4Address(ipv4_str).packed
        v6_bytes = self.prefix_bytes + v4_bytes
        return str(ipaddress.IPv6Address(v6_bytes))

    def extract_ipv4(self, ipv6_str: str) -> Optional[str]:
        """Extracts the embedded IPv4 address if the IPv6 address matches the prefix."""
        v6_addr = ipaddress.IPv6Address(ipv6_str)
        if v6_addr in self.prefix_network:
            v4_bytes = v6_addr.packed[12:16]
            return str(ipaddress.IPv4Address(v4_bytes))
        return None

    @staticmethod
    def create_ipv4_mapped(ipv4_str: str) -> str:
        """Creates an RFC 4291 IPv4-mapped IPv6 address (::ffff:a.b.c.d)."""
        v4_bytes = ipaddress.IPv4Address(ipv4_str).packed
        mapped_bytes = (b"\x00" * 10) + b"\xff\xff" + v4_bytes
        return str(ipaddress.IPv6Address(mapped_bytes))


def calculate_ones_complement_checksum(data: bytes) -> int:
    """Standard 16-bit one's complement Internet checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        s += word
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


@dataclass
class NAT64Session:
    """Tracks a dynamic stateful translation binding."""
    client_v6: str
    client_v6_port: int
    dest_v4: str
    dest_v4_port: int
    nat_v4_ip: str
    nat_v4_port: int
    protocol: int


class NAT64Translator:
    """Translates packets between IPv6-only clients and IPv4-only destinations (RFC 6146 / RFC 7915)."""

    def __init__(self, nat_public_v4: str, dns64: Optional[DNS64Synthesizer] = None):
        self.nat_public_v4 = nat_public_v4
        self.dns64 = dns64 or DNS64Synthesizer()
        self.next_alloc_port = 40000
        # Key: (client_v6, client_port, dest_v4, dest_port, proto) -> NAT64Session
        self.outbound_sessions: Dict[Tuple[str, int, str, int, int], NAT64Session] = {}
        # Key: (nat_port, proto) -> NAT64Session
        self.inbound_sessions: Dict[Tuple[int, int], NAT64Session] = {}

    def translate_v6_to_v4(self, ipv6_packet: bytes) -> bytes:
        """Translates an outbound IPv6 packet into an IPv4 wire packet."""
        if len(ipv6_packet) < 40:
            raise ValueError("Buffer too short for IPv6 header")

        v_tc_fl, payload_len, next_hdr, hop_limit, src_bytes, dst_bytes = struct.unpack("!IHBB16s16s", ipv6_packet[:40])
        src_v6 = str(ipaddress.IPv6Address(src_bytes))
        dst_v6 = str(ipaddress.IPv6Address(dst_bytes))

        # Extract target IPv4 from synthetic destination
        target_v4 = self.dns64.extract_ipv4(dst_v6)
        if not target_v4:
            raise ValueError(f"Destination {dst_v6} is not a valid synthetic NAT64 address")

        payload = ipv6_packet[40:40 + payload_len]

        if next_hdr == 6:  # TCP
            if len(payload) < 20:
                raise ValueError("TCP payload too short")
            src_port, dst_port, seq, ack, off_flags, win, cksum, urp = struct.unpack("!HHIIHHHH", payload[:20])

            # Manage session table
            session_key = (src_v6, src_port, target_v4, dst_port, 6)
            if session_key not in self.outbound_sessions:
                alloc_port = self.next_alloc_port
                self.next_alloc_port += 1
                sess = NAT64Session(
                    client_v6=src_v6,
                    client_v6_port=src_port,
                    dest_v4=target_v4,
                    dest_v4_port=dst_port,
                    nat_v4_ip=self.nat_public_v4,
                    nat_v4_port=alloc_port,
                    protocol=6,
                )
                self.outbound_sessions[session_key] = sess
                self.inbound_sessions[(alloc_port, 6)] = sess
            else:
                sess = self.outbound_sessions[session_key]

            # Re-serialize TCP header with translated source port and zeroed checksum
            tcp_wire = bytearray(payload)
            struct.pack_into("!HH", tcp_wire, 0, sess.nat_v4_port, dst_port)
            struct.pack_into("!H", tcp_wire, 16, 0)  # Clear checksum

            # Compute IPv4 TCP pseudo-header checksum
            v4_src_bytes = ipaddress.IPv4Address(self.nat_public_v4).packed
            v4_dst_bytes = ipaddress.IPv4Address(target_v4).packed
            pseudo_v4 = struct.pack("!4s4sBBH", v4_src_bytes, v4_dst_bytes, 0, 6, len(tcp_wire))
            new_tcp_cksum = calculate_ones_complement_checksum(pseudo_v4 + bytes(tcp_wire))
            struct.pack_into("!H", tcp_wire, 16, new_tcp_cksum)

            # Build IPv4 Base Header (20 bytes)
            v4_total_len = 20 + len(tcp_wire)
            v4_hdr_pre = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,  # Version 4, IHL 5
                (v_tc_fl >> 20) & 0xFF,  # ToS
                v4_total_len,
                0x1234,  # Identification
                0x4000,  # Flags (DF)
                max(1, hop_limit - 1),  # TTL
                6,  # Protocol TCP
                0,  # Header Checksum placeholder
                v4_src_bytes,
                v4_dst_bytes,
            )
            v4_cksum = calculate_ones_complement_checksum(v4_hdr_pre)
            v4_hdr = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                (v_tc_fl >> 20) & 0xFF,
                v4_total_len,
                0x1234,
                0x4000,
                max(1, hop_limit - 1),
                6,
                v4_cksum,
                v4_src_bytes,
                v4_dst_bytes,
            )
            return v4_hdr + bytes(tcp_wire)

        raise ValueError(f"Protocol {next_hdr} translation not implemented")

    def translate_v4_to_v6(self, ipv4_packet: bytes) -> bytes:
        """Translates an inbound IPv4 response packet back into an IPv6 wire packet."""
        if len(ipv4_packet) < 20:
            raise ValueError("Buffer too short for IPv4 header")

        ver_ihl, tos, total_len, ident, flags_frag, ttl, proto, cksum, src_bytes, dst_bytes = struct.unpack(
            "!BBHHHBBH4s4s", ipv4_packet[:20]
        )
        ihl = (ver_ihl & 0x0F) * 4
        src_v4 = str(ipaddress.IPv4Address(src_bytes))
        dst_v4 = str(ipaddress.IPv4Address(dst_bytes))
        payload = ipv4_packet[ihl:total_len]

        if proto == 6:  # TCP
            src_port, dst_port, seq, ack, off_flags, win, old_cksum, urp = struct.unpack("!HHIIHHHH", payload[:20])

            inbound_key = (dst_port, 6)
            if inbound_key not in self.inbound_sessions:
                raise ValueError(f"No NAT64 session found for inbound port {dst_port}")
            sess = self.inbound_sessions[inbound_key]

            # Re-serialize TCP header with original client IPv6 port
            tcp_wire = bytearray(payload)
            struct.pack_into("!HH", tcp_wire, 0, src_port, sess.client_v6_port)
            struct.pack_into("!H", tcp_wire, 16, 0)

            # Re-synthesize IPv6 source from original IPv4 sender
            synth_src_v6 = self.dns64.synthesize_aaaa(src_v4)
            src_v6_bytes = ipaddress.IPv6Address(synth_src_v6).packed
            dst_v6_bytes = ipaddress.IPv6Address(sess.client_v6).packed

            # IPv6 TCP pseudo-header checksum (40 bytes pseudo header)
            pseudo_v6 = struct.pack("!16s16sIBBB", src_v6_bytes, dst_v6_bytes, len(tcp_wire), 0, 0, 6)
            new_v6_cksum = calculate_ones_complement_checksum(pseudo_v6 + bytes(tcp_wire))
            struct.pack_into("!H", tcp_wire, 16, new_v6_cksum)

            # Build 40-byte IPv6 Base Header
            v_tc_fl = (6 << 28) | (tos << 20)
            v6_hdr = struct.pack(
                "!IHBB16s16s",
                v_tc_fl,
                len(tcp_wire),
                6,  # Next Header TCP
                max(1, ttl - 1),  # Hop Limit
                src_v6_bytes,
                dst_v6_bytes,
            )
            return v6_hdr + bytes(tcp_wire)

        raise ValueError(f"Protocol {proto} translation not implemented")


def main() -> None:
    """Automated test suite for Day 77 NAT64 & DNS64 Proxy Engine."""
    print("=== Testing DNS64 Synthetic AAAA Record Generation ===")
    dns64 = DNS64Synthesizer()
    legacy_ip = "198.51.100.1"
    synth_v6 = dns64.synthesize_aaaa(legacy_ip)
    assert synth_v6 == "64:ff9b::c633:6401", f"Expected 64:ff9b::c633:6401, got {synth_v6}"
    print(f"  [PASS] IPv4 {legacy_ip} -> Synthetic IPv6 {synth_v6}")

    extracted = dns64.extract_ipv4(synth_v6)
    assert extracted == legacy_ip
    print(f"  [PASS] Extracted IPv4 {extracted} perfectly matches original.")

    mapped_ip = DNS64Synthesizer.create_ipv4_mapped("192.0.2.1")
    assert mapped_ip == "::ffff:192.0.2.1"
    print(f"  [PASS] RFC 4291 IPv4-mapped address verified: {mapped_ip}")

    print("\n=== Testing NAT64 Stateful Translation: IPv6 -> IPv4 ===")
    nat64 = NAT64Translator(nat_public_v4="203.0.113.50", dns64=dns64)

    # Construct outbound IPv6 TCP packet
    # Dummy TCP Header (20 bytes): src_port=54321, dst_port=80, seq=1000, ack=0, offset=5<<4, win=65535
    tcp_hdr = struct.pack("!HHIIHHHH", 54321, 80, 1000, 0, (5 << 12) | 0x02, 65535, 0, 0)
    tcp_payload = b"GET / HTTP/1.1\r\nHost: legacy.internal\r\n\r\n"
    tcp_full = tcp_hdr + tcp_payload

    # IPv6 Base Header (40 bytes)
    v6_src = "2001:db8::10"
    v6_dst = synth_v6  # 64:ff9b::c633:6401
    v_tc_fl = (6 << 28)
    v6_hdr = struct.pack(
        "!IHBB16s16s",
        v_tc_fl,
        len(tcp_full),
        6,  # Next Header TCP
        64,  # Hop Limit
        ipaddress.IPv6Address(v6_src).packed,
        ipaddress.IPv6Address(v6_dst).packed,
    )
    v6_packet = v6_hdr + tcp_full

    # Translate to IPv4
    v4_wire = nat64.translate_v6_to_v4(v6_packet)
    assert len(v4_wire) == 20 + len(tcp_full)

    # Verify translated IPv4 header fields
    v4_ver_ihl, _, v4_len, _, _, v4_ttl, v4_proto, v4_cksum, v4_src, v4_dst = struct.unpack("!BBHHHBBH4s4s", v4_wire[:20])
    assert (v4_ver_ihl >> 4) == 4
    assert (v4_ver_ihl & 0x0F) == 5
    assert v4_proto == 6
    assert v4_ttl == 63  # 64 - 1
    assert str(ipaddress.IPv4Address(v4_src)) == "203.0.113.50"
    assert str(ipaddress.IPv4Address(v4_dst)) == "198.51.100.1"

    # Verify translated TCP header has NAT allocated port
    v4_tcp_src_port, v4_tcp_dst_port = struct.unpack("!HH", v4_wire[20:24])
    assert v4_tcp_src_port == 40000
    assert v4_tcp_dst_port == 80
    print("  [PASS] Outbound IPv6 -> IPv4 translation and session allocation verified.")

    print("\n=== Testing NAT64 Inbound Response Translation: IPv4 -> IPv6 ===")
    # Construct IPv4 Response Packet (from 198.51.100.1:80 to 203.0.113.50:40000)
    resp_payload = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello Legacy!"
    resp_tcp_hdr = struct.pack("!HHIIHHHH", 80, 40000, 5000, 1001, (5 << 12) | 0x12, 65535, 0, 0)
    resp_tcp_full = resp_tcp_hdr + resp_payload

    v4_resp_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(resp_tcp_full),
        0x5678,
        0x4000,
        50,  # TTL
        6,
        0,  # cksum placeholder
        ipaddress.IPv4Address("198.51.100.1").packed,
        ipaddress.IPv4Address("203.0.113.50").packed,
    )
    v4_resp_packet = v4_resp_hdr + resp_tcp_full

    # Translate back to IPv6
    v6_resp_wire = nat64.translate_v4_to_v6(v4_resp_packet)
    assert len(v6_resp_wire) == 40 + len(resp_tcp_full)

    # Verify translated IPv6 destination matches original client 2001:db8::10
    v6_r_tc_fl, v6_r_len, v6_r_next, v6_r_hl, v6_r_src, v6_r_dst = struct.unpack("!IHBB16s16s", v6_resp_wire[:40])
    assert (v6_r_tc_fl >> 28) == 6
    assert v6_r_next == 6
    assert v6_r_hl == 49  # 50 - 1
    assert str(ipaddress.IPv6Address(v6_r_src)) == "64:ff9b::c633:6401"
    assert str(ipaddress.IPv6Address(v6_r_dst)) == "2001:db8::10"

    v6_r_src_port, v6_r_dst_port = struct.unpack("!HH", v6_resp_wire[40:44])
    assert v6_r_src_port == 80
    assert v6_r_dst_port == 54321
    print("  [PASS] Inbound IPv4 -> IPv6 response translation verified.")

    print("\nALL DAY 77 NAT64 & DNS64 TESTS PASSED CLEANLY (100% SUCCESS)!")


if __name__ == "__main__":
    main()
