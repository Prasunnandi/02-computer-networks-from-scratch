"""
IPv6 Address Parser, Canonical Formatter & Scope Classifier
Pure Python standard library implementation modeling 128-bit IPv6 addressing,
RFC 5952 canonical compression/expansion, address scope classification, and solicited-node multicast.
"""

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


class IPv6AddressEngine:
    """Parses, formats, and classifies 128-bit IPv6 addresses following RFC 5952 and RFC 4291."""

    def __init__(self, addr_str: str):
        self.raw_str = addr_str
        self.zone_index: Optional[str] = None
        self.int_val: int = self._parse_to_int(addr_str)

    def _parse_to_int(self, s: str) -> int:
        """Parses an IPv6 text string (including compressed '::' and zone '%') into a 128-bit integer."""
        # Strip and save zone index if present (e.g. fe80::1%eth0)
        if "%" in s:
            s, self.zone_index = s.split("%", 1)

        if "::" in s:
            parts = s.split("::")
            if len(parts) != 2:
                raise ValueError(f"Invalid IPv6 address: multiple '::' occurrences in '{s}'")
            left = parts[0].split(":") if parts[0] else []
            right = parts[1].split(":") if parts[1] else []

            missing_hextets = 8 - (len(left) + len(right))
            if missing_hextets < 1:
                raise ValueError(f"Invalid IPv6 address: too many hextets in '{s}'")

            hextets_str = left + (["0"] * missing_hextets) + right
        else:
            hextets_str = s.split(":")
            if len(hextets_str) != 8:
                raise ValueError(f"Invalid IPv6 address: expected 8 hextets, got {len(hextets_str)} in '{s}'")

        hextets = [int(h, 16) for h in hextets_str]
        res = 0
        for h in hextets:
            if h < 0 or h > 0xFFFF:
                raise ValueError(f"Hextet out of range: 0x{h:x}")
            res = (res << 16) | h
        return res

    @property
    def bytes(self) -> bytes:
        """16-byte raw big-endian representation."""
        return self.int_val.to_bytes(16, byteorder="big")

    @property
    def hextets(self) -> List[int]:
        """List of eight 16-bit integers."""
        b = self.bytes
        return list(struct.unpack("!8H", b))

    def to_expanded_string(self) -> str:
        """Returns fully expanded 39-character representation (e.g. 2001:0db8:...:0001)."""
        return ":".join(f"{h:04x}" for h in self.hextets)

    def to_canonical_string(self) -> str:
        """Formats the address strictly following RFC 5952 canonical rules."""
        hextets = self.hextets

        # 1. Identify all runs of zeroes
        runs: List[Tuple[int, int]] = []  # (start_index, length)
        current_start: Optional[int] = None
        current_len = 0

        for i, h in enumerate(hextets):
            if h == 0:
                if current_start is None:
                    current_start = i
                    current_len = 1
                else:
                    current_len += 1
            else:
                if current_start is not None:
                    runs.append((current_start, current_len))
                    current_start = None
                    current_len = 0
        if current_start is not None:
            runs.append((current_start, current_len))

        # 2. Find longest run of zeroes (must be length >= 2 to compress)
        best_run: Optional[Tuple[int, int]] = None
        max_run_len = 1  # Runs of length 1 are NOT compressed per RFC 5952
        for start, length in runs:
            if length > max_run_len:
                max_run_len = length
                best_run = (start, length)

        # 3. Assemble canonical string
        if best_run is None:
            canonical = ":".join(f"{h:x}" for h in hextets)
        else:
            start, length = best_run
            left_parts = [f"{h:x}" for h in hextets[:start]]
            right_parts = [f"{h:x}" for h in hextets[start + length:]]
            canonical = f"{':'.join(left_parts)}::{':'.join(right_parts)}"

        if self.zone_index:
            canonical += f"%{self.zone_index}"
        return canonical

    def classify_scope(self) -> str:
        """Classifies address scope based on RFC 4291 prefixes."""
        val = self.int_val
        if val == 1:
            return "Loopback (::1/128)"
        if val == 0:
            return "Unspecified (::/128)"

        # Check Multicast (ff00::/8) -> First byte 0xFF
        if (val >> 120) == 0xFF:
            return "Multicast (ff00::/8)"

        # Check Link-Local (fe80::/10) -> First 10 bits 1111 1110 10 (0xFE80..0xFEBF)
        if (val >> 118) == 0x3FA:
            return "Link-Local (fe80::/10)"

        # Check ULA (fc00::/7) -> First 7 bits 1111 110 (0xFC00..0xFDFF)
        if (val >> 121) == 0x7E:
            return "Unique Local (ULA fc00::/7)"

        # Check Global Unicast (2000::/3) -> First 3 bits 001 (0x2000..0x3FFF)
        if (val >> 125) == 0x1:
            return "Global Unicast (GUA 2000::/3)"

        return "Reserved / Other"

    def get_solicited_node_multicast(self) -> str:
        """Derives Solicited-Node Multicast: ff02::1:ffxx:xxxx (last 24 bits of address)."""
        lower_24_bits = self.int_val & 0xFFFFFF
        hextet7 = 0x0001
        hextet8 = 0xFF00 | ((lower_24_bits >> 16) & 0xFF)
        hextet9 = lower_24_bits & 0xFFFF
        return f"ff02::1:ff{lower_24_bits >> 16:02x}:{lower_24_bits & 0xFFFF:04x}"


def main():
    print("[+] Initializing IPv6 Address Parser & RFC 5952 Canonical Formatter...")

    # Test 1: Expansion and Canonical Compression
    raw = "2001:0db8:0000:0000:0008:0800:200c:417a"
    engine = IPv6AddressEngine(raw)
    expanded = engine.to_expanded_string()
    canonical = engine.to_canonical_string()

    print(f"[*] Raw Input : {raw}")
    print(f"[*] Expanded  : {expanded}")
    print(f"[*] Canonical : {canonical}")

    assert expanded == "2001:0db8:0000:0000:0008:0800:200c:417a"
    assert canonical == "2001:db8::8:800:200c:417a"
    assert engine.classify_scope() == "Global Unicast (GUA 2000::/3)"

    # Test 2: Single zero run should NOT be compressed per RFC 5952
    single_zero = "2001:db8:0:1:1:1:1:1"
    e_single = IPv6AddressEngine(single_zero)
    assert e_single.to_canonical_string() == "2001:db8:0:1:1:1:1:1", "Single zero run must not compress to '::'"

    # Test 3: Tie-breaker rule (first longest run is compressed)
    tie_addr = "2001:db8:0:0:1:1:0:0"
    e_tie = IPv6AddressEngine(tie_addr)
    assert e_tie.to_canonical_string() == "2001:db8::1:1:0:0", "Tie-breaker must compress first zero run"

    # Test 4: Link-Local with Zone Index
    ll_addr = "fe80::1ff:fe00:3a10%eth0"
    e_ll = IPv6AddressEngine(ll_addr)
    assert e_ll.classify_scope() == "Link-Local (fe80::/10)"
    assert e_ll.zone_index == "eth0"
    assert e_ll.to_canonical_string() == "fe80::1ff:fe00:3a10%eth0"
    print(f"[+] Link-Local address and zone index validated: {e_ll.to_canonical_string()}")

    # Test 5: Unique Local Address (ULA)
    ula_addr = "fd12:3456:789a:1::42"
    e_ula = IPv6AddressEngine(ula_addr)
    assert e_ula.classify_scope() == "Unique Local (ULA fc00::/7)"

    # Test 6: Solicited-Node Multicast Derivation
    host_addr = IPv6AddressEngine("2001:db8::2aa:ff:fe28:9c5a")
    snm = host_addr.get_solicited_node_multicast()
    print(f"[*] Host GUA Address       : {host_addr.to_canonical_string()}")
    print(f"[*] Derived Solicited-Node : {snm}")
    # Lower 24 bits of 28:9c5a is 289c5a -> ff02::1:ff28:9c5a
    assert "ff02::1:ff28:9c5a" in snm

    print("\n[*] All IPv6 Address Parser & RFC 5952 Canonical Engine assertions passed!")


if __name__ == "__main__":
    main()
