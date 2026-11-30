"""
Day 78: OSPFv3 LSA & MP-BGP Routing Table Engine
=================================================
A pure Python standard-library implementation of OSPFv3 (RFC 5340) and
Multiprotocol BGP (RFC 4760).

Features:
1. OSPFv3 Link-LSA (Type 0x0008) and Intra-Area-Prefix-LSA (Type 0x2009) binary serialization.
2. Decoupled Dijkstra Shortest Path First (SPF) graph calculation over 32-bit Router IDs.
3. Partial Route Calculation (PRC) attaching IPv6 prefixes as leaves to the SPF tree.
4. MP-BGP MP_REACH_NLRI (Attribute 14) wire encoder and decoder with dual Next-Hops (Global + Link-Local).
5. Automated test assertions with 100% pass rate.
"""

from dataclasses import dataclass, field
import heapq
import ipaddress
import struct
from typing import Dict, List, Optional, Set, Tuple


# OSPFv3 LSA Function Codes (RFC 5340)
LSA_TYPE_ROUTER = 0x2001
LSA_TYPE_NETWORK = 0x2002
LSA_TYPE_INTER_AREA_PREFIX = 0x2003
LSA_TYPE_LINK = 0x0008
LSA_TYPE_INTRA_AREA_PREFIX = 0x2009

# MP-BGP Constants (RFC 4760)
BGP_ATTR_MP_REACH_NLRI = 14
BGP_AFI_IPV6 = 2
BGP_SAFI_UNICAST = 1


@dataclass
class OSPFv3LinkLSA:
    """OSPFv3 Link-LSA (Type 0x0008): Link-scoped, advertises Link-Local IP and prefixes."""
    router_priority: int
    link_local_ip: str
    prefixes: List[str]  # Subnet prefixes (e.g. ["2001:db8:1::/64"])

    def pack(self, router_id: str = "1.1.1.1") -> bytes:
        r_id_bytes = ipaddress.IPv4Address(router_id).packed
        ll_bytes = ipaddress.IPv6Address(self.link_local_ip).packed

        pref_payload = bytearray()
        for p in self.prefixes:
            net = ipaddress.IPv6Network(p, strict=False)
            # Prefix encoding: PrefixLen (1), PrefixOptions (1), Metric (2), Prefix (variable)
            p_bytes = net.network_address.packed
            pref_payload += struct.pack("!BBH16s", net.prefixlen, 0, 0, p_bytes)

        body = struct.pack("!IB16sI", 0, self.router_priority, ll_bytes, len(self.prefixes)) + bytes(pref_payload)
        # LSA Header (20 bytes): Age (2), Type (2), LinkStateID (4), AdvRouter (4), Seq (4), Cksum (2), Len (2)
        lsa_len = 20 + len(body)
        hdr = struct.pack("!HHI4sIHH", 0, LSA_TYPE_LINK, 1, r_id_bytes, 0x80000001, 0, lsa_len)
        return hdr + body

    @classmethod
    def unpack(cls, data: bytes) -> "OSPFv3LinkLSA":
        if len(data) < 44:
            raise ValueError("Buffer too short for Link-LSA")
        age, lsa_type, ls_id, adv_rtr, seq, cksum, lsa_len = struct.unpack("!HHI4sIHH", data[:20])
        if lsa_type != LSA_TYPE_LINK:
            raise ValueError(f"Expected LSA type 0x0008, got 0x{lsa_type:04x}")

        rtr_pri, ll_bytes, num_prefixes = struct.unpack("!B16sI", data[24:48][:24-3])  # Slice body
        ll_ip = str(ipaddress.IPv6Address(data[25:41]))
        num_pref = struct.unpack("!I", data[41:45])[0]

        prefixes = []
        offset = 45
        for _ in range(num_pref):
            plen, popt, metric, p_bytes = struct.unpack("!BBH16s", data[offset:offset + 20])
            prefixes.append(f"{ipaddress.IPv6Address(p_bytes)}/{plen}")
            offset += 20

        return cls(router_priority=data[24], link_local_ip=ll_ip, prefixes=prefixes)


@dataclass
class IntraAreaPrefixLSA:
    """OSPFv3 Intra-Area-Prefix-LSA (Type 0x2009): Area-scoped prefix announcement."""
    ref_ls_type: int
    ref_link_state_id: int
    ref_adv_router: str
    prefixes: List[Tuple[str, int]]  # List of (Prefix, Metric)

    def pack(self) -> bytes:
        r_bytes = ipaddress.IPv4Address(self.ref_adv_router).packed
        body = struct.pack("!HHI4s", len(self.prefixes), self.ref_ls_type, self.ref_link_state_id, r_bytes)
        for p_str, metric in self.prefixes:
            net = ipaddress.IPv6Network(p_str, strict=False)
            body += struct.pack("!BBH16s", net.prefixlen, 0, metric, net.network_address.packed)

        lsa_len = 20 + len(body)
        hdr = struct.pack("!HHI4sIHH", 0, LSA_TYPE_INTRA_AREA_PREFIX, 1, r_bytes, 0x80000001, 0, lsa_len)
        return hdr + body


@dataclass
class MPReachNLRI:
    """Multiprotocol BGP MP_REACH_NLRI Attribute (Attribute Type 14)."""
    afi: int = BGP_AFI_IPV6
    safi: int = BGP_SAFI_UNICAST
    next_hop_global: str = "2001:db8:1::1"
    next_hop_link_local: Optional[str] = "fe80::1"
    prefixes: List[str] = field(default_factory=list)

    def pack(self) -> bytes:
        nh_global_bytes = ipaddress.IPv6Address(self.next_hop_global).packed
        nh_bytes = nh_global_bytes
        if self.next_hop_link_local:
            nh_bytes += ipaddress.IPv6Address(self.next_hop_link_local).packed

        nlri_bytes = bytearray()
        for p in self.prefixes:
            net = ipaddress.IPv6Network(p, strict=False)
            # Prefix length (1 byte) + ceil(prefixlen / 8) bytes
            needed_bytes = (net.prefixlen + 7) // 8
            p_slice = net.network_address.packed[:needed_bytes]
            nlri_bytes += bytes([net.prefixlen]) + p_slice

        attr_val = struct.pack("!HBB", self.afi, self.safi, len(nh_bytes)) + nh_bytes + b"\x00" + bytes(nlri_bytes)
        # BGP Path Attribute Header: Flag (0x80 Optional Non-Transitive), Type 14, Length (1 byte)
        return struct.pack("!BBB", 0x80, BGP_ATTR_MP_REACH_NLRI, len(attr_val)) + attr_val

    @classmethod
    def unpack(cls, data: bytes) -> "MPReachNLRI":
        if len(data) < 7:
            raise ValueError("Buffer too short for MP_REACH_NLRI")
        flag, attr_type, attr_len = struct.unpack("!BBB", data[:3])
        if attr_type != BGP_ATTR_MP_REACH_NLRI:
            raise ValueError(f"Expected BGP attribute 14, got {attr_type}")

        afi, safi, nh_len = struct.unpack("!HBB", data[3:7])
        offset = 7
        global_nh = str(ipaddress.IPv6Address(data[offset:offset + 16]))
        offset += 16

        ll_nh = None
        if nh_len >= 32:
            ll_nh = str(ipaddress.IPv6Address(data[offset:offset + 16]))
            offset += 16

        # Skip 1-byte reserved
        offset += 1

        prefixes = []
        while offset < len(data):
            plen = data[offset]
            offset += 1
            needed_bytes = (plen + 7) // 8
            p_slice = data[offset:offset + needed_bytes]
            offset += needed_bytes
            full_16 = p_slice + (b"\x00" * (16 - len(p_slice)))
            prefixes.append(f"{ipaddress.IPv6Address(full_16)}/{plen}")

        return cls(afi=afi, safi=safi, next_hop_global=global_nh, next_hop_link_local=ll_nh, prefixes=prefixes)


class OSPFv3RoutingEngine:
    """Decoupled OSPFv3 Shortest Path First (SPF) & Routing Table Engine."""

    def __init__(self, root_router_id: str):
        self.root_router_id = root_router_id
        # Graph G = (V, E): router_id -> list of (neighbor_router_id, metric, outgoing_interface)
        self.adjacencies: Dict[str, List[Tuple[str, int, str]]] = {}
        # Prefix Map: router_id -> list of (Prefix, Metric)
        self.attached_prefixes: Dict[str, List[Tuple[str, int]]] = {}
        # Computed Routing Table: Prefix -> (NextHopRouter, NextHopInterface, TotalCost)
        self.routing_table: Dict[str, Tuple[str, str, int]] = {}

    def add_link(self, rtr_a: str, rtr_b: str, cost: int, iface: str) -> None:
        self.adjacencies.setdefault(rtr_a, []).append((rtr_b, cost, iface))
        self.adjacencies.setdefault(rtr_b, []).append((rtr_a, cost, iface))

    def add_intra_area_prefix_lsa(self, lsa: IntraAreaPrefixLSA) -> None:
        self.attached_prefixes.setdefault(lsa.ref_adv_router, []).extend(lsa.prefixes)

    def run_decoupled_spf(self) -> None:
        """
        Step 1: Compute shortest path tree over physical router topology G=(V, E) using Dijkstra.
        Step 2: Execute Partial Route Calculation (PRC) attaching prefixes to compute final FIB routes.
        """
        # Distances: router_id -> (cost, next_hop_router, next_hop_iface)
        dist: Dict[str, Tuple[int, str, str]] = {self.root_router_id: (0, "DIRECT", "lo")}
        pq: List[Tuple[int, str]] = [(0, self.root_router_id)]

        while pq:
            current_cost, u = heapq.heappop(pq)
            if current_cost > dist[u][0]:
                continue

            for neighbor, link_cost, iface in self.adjacencies.get(u, []):
                new_cost = current_cost + link_cost
                if neighbor not in dist or new_cost < dist[neighbor][0]:
                    # Determine next-hop router from root
                    nh_rtr = neighbor if u == self.root_router_id else dist[u][1]
                    nh_iface = iface if u == self.root_router_id else dist[u][2]
                    dist[neighbor] = (new_cost, nh_rtr, nh_iface)
                    heapq.heappush(pq, (new_cost, neighbor))

        # Partial Route Calculation (PRC): Iterate through prefixes attached to each router
        self.routing_table.clear()
        for rtr_id, prefix_list in self.attached_prefixes.items():
            if rtr_id in dist:
                rtr_cost, nh_rtr, nh_iface = dist[rtr_id]
                for prefix, prefix_metric in prefix_list:
                    total_metric = rtr_cost + prefix_metric
                    if prefix not in self.routing_table or total_metric < self.routing_table[prefix][2]:
                        self.routing_table[prefix] = (nh_rtr, nh_iface, total_metric)


def main() -> None:
    """Automated test suite for Day 78 OSPFv3 & MP-BGP Routing Engine."""
    print("=== Testing OSPFv3 Link-LSA (Type 8) Serialization & Parsing ===")
    link_lsa = OSPFv3LinkLSA(
        router_priority=1,
        link_local_ip="fe80::1",
        prefixes=["2001:db8:1::/64", "2001:db8:2::/64"],
    )
    raw_lsa = link_lsa.pack(router_id="1.1.1.1")
    assert len(raw_lsa) > 40
    unpacked_lsa = OSPFv3LinkLSA.unpack(raw_lsa)
    assert unpacked_lsa.link_local_ip == "fe80::1"
    assert len(unpacked_lsa.prefixes) == 2
    assert "2001:db8:1::/64" in unpacked_lsa.prefixes[0]
    print("  [PASS] OSPFv3 Link-LSA binary serialization and unpack verified.")

    print("\n=== Testing MP-BGP MP_REACH_NLRI (Attribute 14) Encoding & Decoding ===")
    mp_reach = MPReachNLRI(
        afi=BGP_AFI_IPV6,
        safi=BGP_SAFI_UNICAST,
        next_hop_global="2001:db8:dead::1",
        next_hop_link_local="fe80::feed",
        prefixes=["2001:db8:acad::/48", "2001:db8:cafe::/64"],
    )
    wire_attr = mp_reach.pack()
    unpacked_mp = MPReachNLRI.unpack(wire_attr)
    assert unpacked_mp.afi == 2
    assert unpacked_mp.safi == 1
    assert unpacked_mp.next_hop_global == "2001:db8:dead::1"
    assert unpacked_mp.next_hop_link_local == "fe80::feed"
    assert len(unpacked_mp.prefixes) == 2
    assert "2001:db8:acad::/48" in unpacked_mp.prefixes
    assert "2001:db8:cafe::/64" in unpacked_mp.prefixes
    print("  [PASS] MP-BGP MP_REACH_NLRI dual next-hops and prefix decoding verified.")

    print("\n=== Testing Decoupled OSPFv3 SPF & Partial Route Calculation (PRC) ===")
    # Topology:
    # Router 1.1.1.1 (Root) <--- cost 10 ---> Router 2.2.2.2 <--- cost 20 ---> Router 3.3.3.3
    engine = OSPFv3RoutingEngine(root_router_id="1.1.1.1")
    engine.add_link("1.1.1.1", "2.2.2.2", cost=10, iface="eth0")
    engine.add_link("2.2.2.2", "3.3.3.3", cost=20, iface="eth1")

    # Intra-Area-Prefix-LSA: Router 3.3.3.3 announces 2001:db8:300::/64 with metric 5
    lsa3 = IntraAreaPrefixLSA(
        ref_ls_type=LSA_TYPE_ROUTER,
        ref_link_state_id=0,
        ref_adv_router="3.3.3.3",
        prefixes=[("2001:db8:300::/64", 5)],
    )
    # Router 2.2.2.2 announces 2001:db8:200::/64 with metric 2
    lsa2 = IntraAreaPrefixLSA(
        ref_ls_type=LSA_TYPE_ROUTER,
        ref_link_state_id=0,
        ref_adv_router="2.2.2.2",
        prefixes=[("2001:db8:200::/64", 2)],
    )

    engine.add_intra_area_prefix_lsa(lsa3)
    engine.add_intra_area_prefix_lsa(lsa2)

    # Execute decoupled SPF
    engine.run_decoupled_spf()

    # Route to 2001:db8:200::/64 -> Cost = 10 (link) + 2 (metric) = 12, Next-hop = 2.2.2.2 via eth0
    assert "2001:db8:200::/64" in engine.routing_table
    nh_rtr, nh_if, cost = engine.routing_table["2001:db8:200::/64"]
    assert nh_rtr == "2.2.2.2"
    assert nh_if == "eth0"
    assert cost == 12
    print(f"  [PASS] Route 2001:db8:200::/64 -> NH: {nh_rtr} (Cost: {cost})")

    # Route to 2001:db8:300::/64 -> Cost = 10 + 20 + 5 = 35, Next-hop = 2.2.2.2 via eth0
    assert "2001:db8:300::/64" in engine.routing_table
    nh_rtr3, nh_if3, cost3 = engine.routing_table["2001:db8:300::/64"]
    assert nh_rtr3 == "2.2.2.2"
    assert cost3 == 35
    print(f"  [PASS] Route 2001:db8:300::/64 -> NH: {nh_rtr3} (Cost: {cost3})")

    print("\nALL DAY 78 OSPFv3 & MP-BGP ROUTING ENGINE TESTS PASSED CLEANLY (100% SUCCESS)!")


if __name__ == "__main__":
    main()
