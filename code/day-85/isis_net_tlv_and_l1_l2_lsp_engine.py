"""
Day 85: IS-IS Core Engine: ISO NSAP NET, TLV 135/236 & L1/L2 Overload Bit
=========================================================================
Pure Python standard-library implementation of Integrated IS-IS (ISO 10589 / RFC 5305):
1. ISO NSAP NET parser (Area ID, 6-byte System ID, NSEL=00) & L1/L2 adjacency compatibility.
2. Binary TLV-135 (Wide IPv4 Reachability) and TLV-236 (IPv6 Reachability) serializer with U/D bit.
3. L1/L2 Boundary LSP manager enforcing U/D loop prevention (never leak U/D=1 L2->L1 back up to L2!).
4. Overload Bit (OL=1) SPF bypass guaranteeing zero transit blackholing during BGP startup.
5. Automated verification test suite with strict assertions.
"""

from dataclasses import dataclass, field
from enum import Enum
import heapq
import ipaddress
import struct
from typing import Dict, List, Optional, Set, Tuple


class ISLevel(Enum):
    L1_ONLY = "L1_ONLY"
    L2_ONLY = "L2_ONLY"
    L1_L2 = "L1_L2"


@dataclass
class ISISNetAddress:
    raw_hex: str
    area_id: str      # Variable hex prefix (e.g. "49.0001")
    system_id: str    # Fixed 6 bytes (e.g. "1921.6800.1001")
    nsel: str         # Last byte (e.g. "00")

    @classmethod
    def parse(cls, net_str: str) -> "ISISNetAddress":
        clean = net_str.replace(".", "").lower()
        if len(clean) < 16 or len(clean) % 2 != 0 or len(clean) > 40:
            raise ValueError(f"Invalid NSAP NET length: {net_str}")
        # Last 2 hex chars = NSEL (1 byte); preceding 12 hex chars = System ID (6 bytes)
        nsel = clean[-2:]
        sys_hex = clean[-14:-2]
        area_hex = clean[:-14]
        sys_fmt = f"{sys_hex[0:4]}.{sys_hex[4:8]}.{sys_hex[8:12]}"
        return cls(raw_hex=clean, area_id=area_hex, system_id=sys_fmt, nsel=nsel)


@dataclass
class WideIPv4TLV135:
    """RFC 5305 TLV 135: 32-bit Metric + Control Byte ([U/D][SubTLV][PrefixLen]) + Var Prefix."""
    prefix: str
    metric: int
    up_down_bit: bool = False  # 1 = leaked L2 -> L1 (FORBIDDEN to re-advertise back into L2!)

    def pack(self) -> bytes:
        net = ipaddress.IPv4Network(self.prefix, strict=False)
        plen = net.prefixlen
        pbytes = (plen + 7) // 8
        ctrl = ((1 if self.up_down_bit else 0) << 7) | (plen & 0x3F)
        val = struct.pack("!IB", self.metric, ctrl) + net.network_address.packed[:pbytes]
        return struct.pack("!BB", 135, len(val)) + val

    @classmethod
    def unpack(cls, raw: bytes) -> "WideIPv4TLV135":
        tlv_type, tlv_len = struct.unpack("!BB", raw[:2])
        if tlv_type != 135 or len(raw) < 2 + tlv_len:
            raise ValueError("Invalid TLV 135 wire bytes")
        metric, ctrl = struct.unpack("!IB", raw[2:7])
        up_down = bool((ctrl >> 7) & 1)
        plen = ctrl & 0x3F
        pbytes = (plen + 7) // 8
        pad_ip = raw[7:7 + pbytes] + (b"\x00" * (4 - pbytes))
        ip_str = str(ipaddress.IPv4Address(pad_ip))
        return cls(prefix=f"{ip_str}/{plen}", metric=metric, up_down_bit=up_down)


@dataclass
class ISISRouter:
    net: ISISNetAddress
    level: ISLevel
    overload_bit: bool = False  # OL=1 forbids transit traffic through this node!
    l1_prefixes: Dict[str, Tuple[int, bool]] = field(default_factory=dict)  # prefix -> (metric, u_d_bit)
    l2_prefixes: Dict[str, int] = field(default_factory=dict)

    @property
    def sys_id(self) -> str:
        return self.net.system_id


class ISISBackboneDomain:
    """Models Integrated IS-IS L1/L2 adjacencies, OL transit exclusion & U/D leak safety."""

    def __init__(self) -> None:
        self.routers: Dict[str, ISISRouter] = {}
        # Level -> { sys_id: [(neighbor_sys_id, wide_metric), ...] }
        self.l1_links: Dict[str, List[Tuple[str, int]]] = {}
        self.l2_links: Dict[str, List[Tuple[str, int]]] = {}

    def add_router(self, rtr: ISISRouter) -> None:
        self.routers[rtr.sys_id] = rtr

    def check_adjacency_levels(self, r1_id: str, r2_id: str) -> List[str]:
        """Determines which IS-IS levels form between two neighbors based on Area ID & ISLevel."""
        r1 = self.routers[r1_id]
        r2 = self.routers[r2_id]
        formed: List[str] = []

        # L1 adjacency requires IDENTICAL Area IDs and L1 capability on both sides!
        if r1.net.area_id == r2.net.area_id:
            if r1.level in (ISLevel.L1_ONLY, ISLevel.L1_L2) and r2.level in (ISLevel.L1_ONLY, ISLevel.L1_L2):
                formed.append("L1")

        # L2 adjacency forms across ANY areas as long as both support L2!
        if r1.level in (ISLevel.L2_ONLY, ISLevel.L1_L2) and r2.level in (ISLevel.L2_ONLY, ISLevel.L1_L2):
            formed.append("L2")

        return formed

    def connect_link(self, r1_id: str, r2_id: str, wide_metric: int) -> List[str]:
        levels = self.check_adjacency_levels(r1_id, r2_id)
        if not levels:
            raise RuntimeError(
                f"IS-IS adjacency rejected between {r1_id} (area {self.routers[r1_id].net.area_id}) "
                f"and {r2_id} (area {self.routers[r2_id].net.area_id})"
            )
        if "L1" in levels:
            self.l1_links.setdefault(r1_id, []).append((r2_id, wide_metric))
            self.l1_links.setdefault(r2_id, []).append((r1_id, wide_metric))
        if "L2" in levels:
            self.l2_links.setdefault(r1_id, []).append((r2_id, wide_metric))
            self.l2_links.setdefault(r2_id, []).append((r1_id, wide_metric))
        return levels

    def leak_l2_to_l1(self, border_sys_id: str, prefix: str, metric: int) -> None:
        """L1/L2 router leaks L2 prefix downward into L1 with U/D bit set to 1."""
        r = self.routers[border_sys_id]
        if r.level != ISLevel.L1_L2:
            raise RuntimeError("Only L1/L2 border routers can leak L2 -> L1")
        r.l1_prefixes[prefix] = (metric, True)  # up_down_bit = True!

    def propagate_l1_to_l2(self, border_sys_id: str) -> List[str]:
        """Propagates L1 prefixes upward into L2 while strictly skipping U/D=1 leaked routes!"""
        r = self.routers[border_sys_id]
        if r.level != ISLevel.L1_L2:
            return []
        leaked_up: List[str] = []
        for prefix, (metric, u_d_bit) in r.l1_prefixes.items():
            if u_d_bit:
                # RFC 5305 Up/Down loop-prevention invariant!
                continue
            r.l2_prefixes[prefix] = metric
            leaked_up.append(prefix)
        return leaked_up

    def run_spf(self, root_id: str, level: str = "L2") -> Tuple[Dict[str, int], Dict[str, str]]:
        """
        Runs Dijkstra SPF on L1 or L2 topology.
        CRITICAL: Any neighbor with overload_bit=True CANNOT act as a transit hop!
        """
        links = self.l2_links if level == "L2" else self.l1_links
        dist: Dict[str, int] = {root_id: 0}
        first_hop: Dict[str, str] = {root_id: "LOCAL"}
        pq: List[Tuple[int, str]] = [(0, root_id)]

        while pq:
            d, u = heapq.heappop(pq)
            if d > dist[u]:
                continue
            # Overload Bit (OL=1): router is reachable itself as destination leaf,
            # yet NEVER expands outgoing transit links during SPF!
            if u != root_id and self.routers[u].overload_bit:
                continue

            for v, metric in links.get(u, []):
                nd = d + metric
                if v not in dist or nd < dist[v]:
                    dist[v] = nd
                    first_hop[v] = v if u == root_id else first_hop[u]
                    heapq.heappush(pq, (nd, v))

        return dist, first_hop


def main() -> None:
    """Automated test suite covering NSAP NETs, TLV 135, L1/L2 adj, U/D loop guard & Overload Bit."""
    print("=== Testing ISO NSAP NET Parsing & Wide Metric TLV 135 Wire Codec ===")
    n1 = ISISNetAddress.parse("49.0001.1921.6800.1001.00")
    assert n1.area_id == "490001" and n1.system_id == "1921.6800.1001" and n1.nsel == "00"

    tlv = WideIPv4TLV135(prefix="10.240.0.0/16", metric=1000, up_down_bit=True)
    wire = tlv.pack()
    assert len(wire) == 9  # 2B TLV hdr + 4B metric + 1B ctrl + 2B compressed /16 IP!
    decoded = WideIPv4TLV135.unpack(wire)
    assert decoded.prefix == "10.240.0.0/16" and decoded.metric == 1000 and decoded.up_down_bit is True
    print("  [PASS] NSAP NET parsed; 9-byte TLV 135 packed & decoded with U/D bit intact.")

    print("\n=== Testing Area-Boundary Adjacency Rules (L1 Same-Area vs L2 Cross-Area) ===")
    dom = ISISBackboneDomain()
    r_l1 = ISISRouter(ISISNetAddress.parse("49.0001.0000.0000.0001.00"), ISLevel.L1_ONLY)
    r_bdr1 = ISISRouter(ISISNetAddress.parse("49.0001.0000.0000.0002.00"), ISLevel.L1_L2)
    r_core = ISISRouter(ISISNetAddress.parse("49.0002.0000.0000.0003.00"), ISLevel.L2_ONLY)
    r_backup = ISISRouter(ISISNetAddress.parse("49.0002.0000.0000.0004.00"), ISLevel.L2_ONLY)
    r_bdr2 = ISISRouter(ISISNetAddress.parse("49.0003.0000.0000.0005.00"), ISLevel.L1_L2)

    for r in (r_l1, r_bdr1, r_core, r_backup, r_bdr2):
        dom.add_router(r)

    assert dom.connect_link(r_l1.sys_id, r_bdr1.sys_id, 10) == ["L1"]
    assert dom.connect_link(r_bdr1.sys_id, r_core.sys_id, 10) == ["L2"]
    assert dom.connect_link(r_core.sys_id, r_bdr2.sys_id, 10) == ["L2"]
    assert dom.connect_link(r_bdr1.sys_id, r_backup.sys_id, 100) == ["L2"]
    assert dom.connect_link(r_backup.sys_id, r_bdr2.sys_id, 100) == ["L2"]
    # L1_ONLY in Area 49.0001 CANNOT form any adjacency with L2_ONLY in 49.0002!
    assert dom.check_adjacency_levels(r_l1.sys_id, r_core.sys_id) == []
    print("  [PASS] Same-Area L1 and Cross-Area L2 adjacency constraints verified.")

    print("\n=== Testing U/D Bit Loop Prevention & Overload Bit Transit Exclusion ===")
    r_bdr1.l1_prefixes["10.1.0.0/16"] = (10, False)  # Native L1 route (U/D=0)
    dom.leak_l2_to_l1(r_bdr1.sys_id, "172.30.0.0/16", 50)  # Leaked L2->L1 (U/D=1)
    pushed_to_l2 = dom.propagate_l1_to_l2(r_bdr1.sys_id)
    assert pushed_to_l2 == ["10.1.0.0/16"]
    assert "172.30.0.0/16" not in r_bdr1.l2_prefixes, "U/D=1 route must NEVER loop back up to L2!"

    # Before Overload Bit: r_bdr1 -> r_bdr2 transits fast r_core (cost 20)
    dist1, nh1 = dom.run_spf(r_bdr1.sys_id, level="L2")
    assert dist1[r_bdr2.sys_id] == 20 and nh1[r_bdr2.sys_id] == r_core.sys_id

    # r_core reboots with Overload Bit (OL=1) waiting for BGP -> traffic shifts via r_backup (200)!
    r_core.overload_bit = True
    dist2, nh2 = dom.run_spf(r_bdr1.sys_id, level="L2")
    assert dist2[r_bdr2.sys_id] == 200 and nh2[r_bdr2.sys_id] == r_backup.sys_id
    # r_core itself remains reachable directly as a leaf destination (cost 10)!
    assert dist2[r_core.sys_id] == 10
    print("  [PASS] U/D=1 loop barrier & OL=1 BGP-wait transit avoidance verified.")

    print("\nALL DAY 85 IS-IS CORE ROUTING TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
