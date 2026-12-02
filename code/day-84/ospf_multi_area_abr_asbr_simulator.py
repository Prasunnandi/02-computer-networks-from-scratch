"""
Day 84: OSPF Multi-Area Design: Area 0 Backbone, ABR Summary, NSSA & ASBR Engine
================================================================================
Pure Python standard-library simulator of Multi-Area OSPFv2 (RFC 2328 / RFC 3101):
1. Multi-Area LSDB enforcing Area 0 Backbone star invariant & ABR split-horizon rule.
2. Area Border Router (ABR) translating Area 10 Type 1 -> Area 0 Type 3 Summaries & Totally Stubby pruning.
3. NSSA Type 7 -> Global Type 5 ASBR translation with Forwarding Address reachability check!
4. Strict RFC 2328 Section 16.4 Path Preference Engine: O > O IA > E1 > E2 (seed, internal).
5. Automated verification test suite with strict assertions.
"""

from dataclasses import dataclass, field
from enum import Enum, IntEnum
import heapq
from typing import Dict, List, Optional, Set, Tuple


class AreaType(Enum):
    BACKBONE = "BACKBONE"
    STANDARD = "STANDARD"
    STUB = "STUB"
    TOTALLY_STUBBY = "TOTALLY_STUBBY"
    NSSA = "NSSA"


class RouteTier(IntEnum):
    INTRA_O = 1     # Highest preference
    INTER_OIA = 2
    EXT_E1 = 3
    EXT_E2 = 4      # Lowest preference


@dataclass
class MultiAreaRoute:
    prefix: str
    tier: RouteTier
    internal_cost: int
    external_seed: int = 0
    origin_area: int = 0
    next_hop: str = ""
    forwarding_addr: Optional[str] = None

    def rank_key(self) -> Tuple[int, int, int]:
        if self.tier == RouteTier.EXT_E2:
            return (int(self.tier), self.external_seed, self.internal_cost)
        return (int(self.tier), self.internal_cost + self.external_seed, 0)


@dataclass
class ExternalLSA:
    lsa_type: int          # 5 = Global External, 7 = NSSA External
    prefix: str
    asbr_rid: str
    metric_type: str       # "E1" or "E2"
    seed_cost: int
    p_bit: bool = True     # Propagate Type 7 -> Type 5 at ABR
    forwarding_addr: Optional[str] = None


class MultiAreaOSPFNetwork:
    """Simulates Area 0 Backbone, Non-Backbone Spoke Areas, ABRs, and ASBRs."""

    def __init__(self) -> None:
        self.area_types: Dict[int, AreaType] = {0: AreaType.BACKBONE}
        # area_id -> { router_id: [(neighbor_rid, cost), ...] }
        self.area_graphs: Dict[int, Dict[str, List[Tuple[str, int]]]] = {0: {}}
        # area_id -> { router_id: [(stub_prefix, cost), ...] }
        self.intra_prefixes: Dict[int, Dict[str, List[Tuple[str, int]]]] = {0: {}}
        # area_id -> { prefix: (origin_abr, cost) }
        self.type3_summaries: Dict[int, Dict[str, Tuple[str, int]]] = {0: {}}
        self.type7_lsas: Dict[int, List[ExternalLSA]] = {}
        self.type5_lsas: List[ExternalLSA] = []

    def create_area(self, area_id: int, area_type: AreaType) -> None:
        if area_id == 0 and area_type != AreaType.BACKBONE:
            raise ValueError("Area 0 MUST be BACKBONE")
        self.area_types[area_id] = area_type
        self.area_graphs.setdefault(area_id, {})
        self.intra_prefixes.setdefault(area_id, {})
        self.type3_summaries.setdefault(area_id, {})
        if area_type == AreaType.NSSA:
            self.type7_lsas.setdefault(area_id, [])

    def add_link(self, area_id: int, r1: str, r2: str, cost: int) -> None:
        self.area_graphs[area_id].setdefault(r1, []).append((r2, cost))
        self.area_graphs[area_id].setdefault(r2, []).append((r1, cost))

    def add_stub_prefix(self, area_id: int, router_id: str, prefix: str, cost: int) -> None:
        self.intra_prefixes[area_id].setdefault(router_id, []).append((prefix, cost))

    def inject_external(self, area_id: int, ext: ExternalLSA) -> None:
        atype = self.area_types[area_id]
        if atype in (AreaType.STUB, AreaType.TOTALLY_STUBBY):
            raise RuntimeError(f"Area {area_id} ({atype.value}) strictly forbids ASBR redistribution!")
        if atype == AreaType.NSSA:
            if ext.lsa_type != 7:
                raise RuntimeError("NSSA area accepts Type 7 LSAs only")
            self.type7_lsas.setdefault(area_id, []).append(ext)
        else:
            if ext.lsa_type != 5:
                raise RuntimeError("Standard/Backbone area injects Type 5 Global External LSAs")
            self.type5_lsas.append(ext)

    def _dijkstra(self, area_id: int, root_rid: str) -> Dict[str, int]:
        dist: Dict[str, int] = {root_rid: 0}
        pq: List[Tuple[int, str]] = [(0, root_rid)]
        graph = self.area_graphs.get(area_id, {})
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist[u]:
                continue
            for v, cost in graph.get(u, []):
                nd = d + cost
                if v not in dist or nd < dist[v]:
                    dist[v] = nd
                    heapq.heappush(pq, (nd, v))
        return dist

    def run_abr_flooding(self, abr_rid: str, attached_areas: List[int]) -> None:
        """
        Executes ABR responsibilities:
        1. Verify Area 0 Backbone rule (split-horizon across areas).
        2. Generate Type 3 Summaries from attached non-backbone areas into Area 0 and vice versa.
        3. Enforce Totally Stubby pruning (default 0.0.0.0/0 ONLY!).
        4. Translate Type 7 NSSA LSAs with P-bit=1 into global Type 5 LSAs!
        """
        if 0 not in attached_areas:
            raise RuntimeError(
                f"Discontiguous Area 0 error: ABR {abr_rid} bridges non-backbone areas {attached_areas} without Area 0!"
            )

        # 1. Inject Intra-area prefixes of non-backbone areas -> Area 0 as Type 3 Summaries
        for area_id in attached_areas:
            if area_id == 0:
                continue
            dist_local = self._dijkstra(area_id, abr_rid)
            for rtr, plist in self.intra_prefixes[area_id].items():
                if rtr not in dist_local:
                    continue
                for prefix, pcost in plist:
                    tot = dist_local[rtr] + pcost
                    cur = self.type3_summaries[0].get(prefix)
                    if cur is None or tot < cur[1]:
                        self.type3_summaries[0][prefix] = (abr_rid, tot)

            # 2. Translate Type 7 (P-bit=1) -> Type 5 Global External
            if self.area_types[area_id] == AreaType.NSSA:
                for t7 in self.type7_lsas.get(area_id, []):
                    if t7.p_bit:
                        translated = ExternalLSA(
                            lsa_type=5,
                            prefix=t7.prefix,
                            asbr_rid=abr_rid,
                            metric_type=t7.metric_type,
                            seed_cost=t7.seed_cost,
                            forwarding_addr=t7.forwarding_addr,
                        )
                        self.type5_lsas.append(translated)

        # 3. Propagate Area 0 intra + Type 3 summaries into attached non-backbone areas
        dist_a0 = self._dijkstra(0, abr_rid)
        a0_routes: Dict[str, int] = {}
        for rtr, plist in self.intra_prefixes[0].items():
            if rtr in dist_a0:
                for prefix, pcost in plist:
                    a0_routes[prefix] = min(a0_routes.get(prefix, 10**9), dist_a0[rtr] + pcost)
        for prefix, (other_abr, cost_from_other) in self.type3_summaries[0].items():
            if other_abr != abr_rid and other_abr in dist_a0:
                a0_routes[prefix] = min(a0_routes.get(prefix, 10**9), dist_a0[other_abr] + cost_from_other)

        for area_id in attached_areas:
            if area_id == 0:
                continue
            atype = self.area_types[area_id]
            if atype in (AreaType.STUB, AreaType.TOTALLY_STUBBY):
                self.type3_summaries[area_id]["0.0.0.0/0"] = (abr_rid, 1)
            if atype != AreaType.TOTALLY_STUBBY:
                for prefix, tot in a0_routes.items():
                    self.type3_summaries[area_id][prefix] = (abr_rid, tot)

    def resolve_router_table(self, router_rid: str, area_id: int) -> Dict[str, MultiAreaRoute]:
        """Computes final O > O IA > E1 > E2 routing table including Forwarding Address checks."""
        dist = self._dijkstra(area_id, router_rid)
        candidates: Dict[str, List[MultiAreaRoute]] = {}

        # A. Intra-Area (O)
        for rtr, plist in self.intra_prefixes.get(area_id, {}).items():
            if rtr in dist:
                for prefix, pcost in plist:
                    candidates.setdefault(prefix, []).append(
                        MultiAreaRoute(prefix, RouteTier.INTRA_O, dist[rtr] + pcost, 0, area_id, rtr)
                    )

        # B. Inter-Area Type 3 Summaries (O IA)
        for prefix, (abr, abrcost) in self.type3_summaries.get(area_id, {}).items():
            if abr in dist:
                candidates.setdefault(prefix, []).append(
                    MultiAreaRoute(prefix, RouteTier.INTER_OIA, dist[abr] + abrcost, 0, 0, abr)
                )

        # C. External Type 5 / Type 7 (E1 / E2) - suppressed in STUB/TOTALLY_STUBBY!
        atype = self.area_types[area_id]
        reachable_prefixes = set(candidates.keys())

        if atype not in (AreaType.STUB, AreaType.TOTALLY_STUBBY):
            ext_pool = self.type7_lsas.get(area_id, []) if atype == AreaType.NSSA else self.type5_lsas
            for ext in ext_pool:
                # Forwarding Address Check! If FA is specified, FA prefix MUST be reachable in area!
                if ext.forwarding_addr:
                    if not any(ext.forwarding_addr in p or p.startswith(ext.forwarding_addr.rsplit(".", 1)[0]) for p in reachable_prefixes):
                        continue  # FA unreachable -> OSPF drops external route silently!
                if ext.asbr_rid in dist:
                    tier = RouteTier.EXT_E1 if ext.metric_type == "E1" else RouteTier.EXT_E2
                    candidates.setdefault(ext.prefix, []).append(
                        MultiAreaRoute(ext.prefix, tier, dist[ext.asbr_rid], ext.seed_cost, area_id, ext.asbr_rid, ext.forwarding_addr)
                    )

        winners: Dict[str, MultiAreaRoute] = {}
        for prefix, opts in candidates.items():
            winners[prefix] = min(opts, key=lambda r: r.rank_key())
        return winners


def main() -> None:
    """Automated test suite covering Area 0 rule, Totally Stubby LSDB, NSSA 7->5 & O>OIA>E1>E2."""
    net = MultiAreaOSPFNetwork()
    net.create_area(10, AreaType.TOTALLY_STUBBY)
    net.create_area(20, AreaType.NSSA)

    # Backbone Area 0: ABR1 (1.1.1.1) ---10--- Core (0.0.0.1) ---10--- ABR2 (2.2.2.2)
    net.add_link(0, "1.1.1.1", "0.0.0.1", 10)
    net.add_link(0, "0.0.0.1", "2.2.2.2", 10)
    net.add_stub_prefix(0, "0.0.0.1", "10.0.0.0/24", 1)

    # Area 10 (Totally Stubby): Branch1 (10.10.10.1) ---5--- ABR1 (1.1.1.1)
    net.add_link(10, "10.10.10.1", "1.1.1.1", 5)
    net.add_stub_prefix(10, "10.10.10.1", "10.10.1.0/24", 1)

    # Area 20 (NSSA): ASBR20 (20.20.20.1) ---5--- ABR2 (2.2.2.2)
    net.add_link(20, "20.20.20.1", "2.2.2.2", 5)
    net.add_stub_prefix(20, "20.20.20.1", "10.20.1.0/24", 1)

    print("=== Testing Stub Guard & NSSA Type 7 -> Type 5 Translation ===")
    try:
        net.inject_external(10, ExternalLSA(5, "192.0.2.0/24", "10.10.10.1", "E2", 20))
        assert False, "Totally Stubby area must block external redistribution"
    except RuntimeError as e:
        assert "strictly forbids" in str(e)

    # Inject valid NSSA Type 7 LSA with reachable FA 10.20.1.5 + unreachable FA 198.51.100.5!
    net.inject_external(20, ExternalLSA(7, "172.16.0.0/16", "20.20.20.1", "E2", 20, p_bit=True, forwarding_addr="10.20.1.5"))
    net.inject_external(20, ExternalLSA(7, "198.51.100.0/24", "20.20.20.1", "E2", 20, p_bit=True, forwarding_addr="198.51.100.5"))

    net.run_abr_flooding("1.1.1.1", [0, 10])
    net.run_abr_flooding("2.2.2.2", [0, 20])
    print("  [PASS] Totally Stubby blocked ASBR; ABR2 translated Type 7 -> Type 5 into Area 0.")

    print("\n=== Testing Totally Stubby Minimal LSDB vs Area 0 Forwarding Address Check ===")
    rib_branch10 = net.resolve_router_table("10.10.10.1", area_id=10)
    # Totally Stubby sees ONLY local intra-area 10.10.1.0/24 + single summary default 0.0.0.0/0!
    assert set(rib_branch10.keys()) == {"10.10.1.0/24", "0.0.0.0/0"}
    assert rib_branch10["0.0.0.0/0"].tier == RouteTier.INTER_OIA

    rib_core = net.resolve_router_table("0.0.0.1", area_id=0)
    assert "10.10.1.0/24" in rib_core and rib_core["10.10.1.0/24"].tier == RouteTier.INTER_OIA
    assert "172.16.0.0/16" in rib_core and rib_core["172.16.0.0/16"].tier == RouteTier.EXT_E2
    assert "198.51.100.0/24" not in rib_core, "Unreachable Forwarding Address must discard Type 5 route!"
    print("  [PASS] Totally Stubby minimal table & unreachable Forwarding Address suppression verified.")

    print("\n=== Testing Strict OSPF Section 16.4 Precedence (O > O IA > E1 > E2) ===")
    # Inject E1 + high-cost Intra-Area candidate for same prefix 10.0.0.0/24 on Core
    net.add_stub_prefix(0, "0.0.0.1", "10.0.0.0/24", 999)  # Terrible Intra-Area cost 999!
    net.inject_external(0, ExternalLSA(5, "10.0.0.0/24", "0.0.0.1", "E1", 5))
    rib_core2 = net.resolve_router_table("0.0.0.1", area_id=0)
    assert rib_core2["10.0.0.0/24"].tier == RouteTier.INTRA_O  # Intra-Area ALWAYS wins!

    # Compare E1 vs E2 directly on prefix 203.0.113.0/24
    net.inject_external(0, ExternalLSA(5, "203.0.113.0/24", "2.2.2.2", "E2", 1))
    net.inject_external(0, ExternalLSA(5, "203.0.113.0/24", "1.1.1.1", "E1", 50))
    rib_core3 = net.resolve_router_table("0.0.0.1", area_id=0)
    assert rib_core3["203.0.113.0/24"].tier == RouteTier.EXT_E1  # E1 (total 60) beats E2 (seed 1)!
    print("  [PASS] RFC 2328 Section 16.4 precedence (O > O IA > E1 > E2) verified.")

    print("\nALL DAY 84 OSPF MULTI-AREA DESIGN TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
