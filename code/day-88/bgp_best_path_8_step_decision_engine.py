"""
Day 88: BGP 8-Step Best Path Decision Algorithm, Deterministic-MED & Hot-Potato Engine
======================================================================================
Pure Python standard-library implementation of the full BGP Best Path cascade:
1. Weight -> LOCAL_PREF -> Local-Orig -> AS_PATH len -> ORIGIN -> MED -> eBGP>iBGP -> IGP Cost -> Tie.
2. Neighbor Reachability Pre-Filter (ignoring invalid/unresolvable NEXT_HOP candidates).
3. Exact reproduction of RFC arrival-order MED intransitivity (Rock-Paper-Scissors bug).
4. deterministic-med grouping solver choosing an arrival-order-invariant Best Path.
5. BGP ECMP (maximum-paths) multi-path equality matcher & Hot-Potato exit verification.
"""

from dataclasses import dataclass, field
from enum import IntEnum
import ipaddress
from typing import Dict, List, Optional, Set, Tuple


class OriginRank(IntEnum):
    IGP = 0
    EGP = 1
    INCOMPLETE = 2


@dataclass
class BGPCandidatePath:
    peer_label: str
    prefix: str
    next_hop: str
    weight: int = 0                 # Step 0 (Highest wins)
    local_pref: int = 100           # Step 1 (Highest wins)
    is_local_orig: bool = False     # Step 2 (True wins)
    as_path: List[int] = field(default_factory=list)  # Step 3 (Shortest wins)
    origin: OriginRank = OriginRank.IGP               # Step 4 (Lowest wins)
    med: int = 0                    # Step 5 (Lowest wins within same first ASN)
    is_ebgp: bool = True            # Step 6 (eBGP beats iBGP)
    igp_cost_to_nh: int = 10        # Step 7 (Lowest IGP cost = Hot Potato!)
    ebgp_age_seconds: int = 0       # Step 8a (Oldest eBGP wins)
    router_id: str = "1.1.1.1"      # Step 8b (Lowest BGP RID wins)
    peer_ip: str = "10.0.0.1"       # Step 8c (Lowest Peer IP wins)

    @property
    def neighbor_as(self) -> int:
        return self.as_path[0] if self.as_path else 0

    @property
    def as_len(self) -> int:
        return len(self.as_path)


def compare_two_paths(a: BGPCandidatePath, b: BGPCandidatePath, always_compare_med: bool = False) -> int:
    """Returns -1 if a beats b, +1 if b beats a, 0 if identical through Step 8."""
    if a.weight != b.weight:
        return -1 if a.weight > b.weight else 1
    if a.local_pref != b.local_pref:
        return -1 if a.local_pref > b.local_pref else 1
    if a.is_local_orig != b.is_local_orig:
        return -1 if a.is_local_orig else 1
    if a.as_len != b.as_len:
        return -1 if a.as_len < b.as_len else 1
    if a.origin != b.origin:
        return -1 if a.origin < b.origin else 1

    # Step 5: Compare MED strictly within identical first-neighbor AS unless always_compare_med
    if always_compare_med or (a.neighbor_as == b.neighbor_as):
        if a.med != b.med:
            return -1 if a.med < b.med else 1

    if a.is_ebgp != b.is_ebgp:
        return -1 if a.is_ebgp else 1
    if a.igp_cost_to_nh != b.igp_cost_to_nh:
        return -1 if a.igp_cost_to_nh < b.igp_cost_to_nh else 1

    # Step 8a: If both eBGP, oldest path wins (prevents flapping unless age equal)
    if a.is_ebgp and b.is_ebgp and a.ebgp_age_seconds != b.ebgp_age_seconds:
        return -1 if a.ebgp_age_seconds > b.ebgp_age_seconds else 1

    # Step 8b/c: Lowest Router ID then Lowest Peer IP
    rid_a = int(ipaddress.IPv4Address(a.router_id))
    rid_b = int(ipaddress.IPv4Address(b.router_id))
    if rid_a != rid_b:
        return -1 if rid_a < rid_b else 1

    pip_a = int(ipaddress.IPv4Address(a.peer_ip))
    pip_b = int(ipaddress.IPv4Address(b.peer_ip))
    if pip_a != pip_b:
        return -1 if pip_a < pip_b else 1

    return 0


class BGPBestPathEngine:
    """Executes Naive Sequential, Deterministic-MED, and ECMP Multipath selection."""

    def __init__(self, reachable_next_hops: Set[str]):
        self.reachable_next_hops = reachable_next_hops

    def filter_valid(self, paths: List[BGPCandidatePath]) -> List[BGPCandidatePath]:
        return [p for p in paths if p.next_hop in self.reachable_next_hops]

    def select_naive_sequential(self, paths: List[BGPCandidatePath]) -> BGPCandidatePath:
        """Classic RFC sequential comparison (susceptible to arrival-order MED cycles!)."""
        valid = self.filter_valid(paths)
        if not valid:
            raise ValueError("No valid reachable candidates")
        best = valid[0]
        for cand in valid[1:]:
            if compare_two_paths(cand, best, always_compare_med=False) < 0:
                best = cand
        return best

    def select_deterministic_med(self, paths: List[BGPCandidatePath]) -> BGPCandidatePath:
        """
        Implements `bgp deterministic-med`:
        1. Group paths by first neighbor ASN (`AS_PATH[0]`).
        2. Pick internal champion inside each AS group (so MED compares cleanly!).
        3. Compare champions across distinct AS groups -> 100% invariant to arrival order!
        """
        valid = self.filter_valid(paths)
        if not valid:
            raise ValueError("No valid reachable candidates")

        by_as: Dict[int, List[BGPCandidatePath]] = {}
        for p in valid:
            by_as.setdefault(p.neighbor_as, []).append(p)

        as_champions: List[BGPCandidatePath] = []
        for asn, grp in by_as.items():
            champ = grp[0]
            for c in grp[1:]:
                if compare_two_paths(c, champ, always_compare_med=False) < 0:
                    champ = c
            as_champions.append(champ)

        winner = as_champions[0]
        for champ in as_champions[1:]:
            if compare_two_paths(champ, winner, always_compare_med=False) < 0:
                winner = champ
        return winner

    def select_ecmp_multipath(
        self, paths: List[BGPCandidatePath], max_paths: int = 4, as_path_relax: bool = False
    ) -> List[BGPCandidatePath]:
        """Selects Best Path plus all ECMP candidates tying Steps 0 through 7."""
        best = self.select_deterministic_med(paths)
        valid = self.filter_valid(paths)

        ecmp = [best]
        for p in valid:
            if p is best:
                continue
            ties_steps_0_to_7 = (
                p.weight == best.weight
                and p.local_pref == best.local_pref
                and p.is_local_orig == best.is_local_orig
                and p.as_len == best.as_len
                and (as_path_relax or p.as_path == best.as_path)
                and p.origin == best.origin
                and (p.neighbor_as != best.neighbor_as or p.med == best.med)
                and p.is_ebgp == best.is_ebgp
                and p.igp_cost_to_nh == best.igp_cost_to_nh
            )
            if ties_steps_0_to_7 and len(ecmp) < max_paths:
                ecmp.append(p)
        return ecmp


def main() -> None:
    """Automated verification suite covering all 8 Steps, MED cycle paradox, Hot Potato & ECMP."""
    reach = {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}
    engine = BGPBestPathEngine(reach)

    print("=== Testing Strict 8-Step Precedence Cascade ===")
    p_localpref = BGPCandidatePath("LocalPref200", "203.0.113.0/24", "10.0.0.1", local_pref=200, as_path=[174, 1, 2, 3])
    p_short_as = BGPCandidatePath("ShortAS1", "203.0.113.0/24", "10.0.0.2", local_pref=100, as_path=[3356])
    p_weight = BGPCandidatePath("Weight500", "203.0.113.0/24", "10.0.0.3", weight=500, local_pref=50, as_path=[1, 2, 3, 4])

    assert engine.select_deterministic_med([p_localpref, p_short_as]).peer_label == "LocalPref200"
    assert engine.select_deterministic_med([p_weight, p_localpref, p_short_as]).peer_label == "Weight500"
    print("  [PASS] Step 0 (Weight) > Step 1 (LOCAL_PREF) > Step 3 (AS_PATH length) verified.")

    print("\n=== Testing Unreachable NEXT_HOP Pre-Filter ===")
    p_dead_nh = BGPCandidatePath("DeadBestWeight", "203.0.113.0/24", "192.0.2.99", weight=65000)
    assert engine.select_deterministic_med([p_dead_nh, p_short_as]).peer_label == "ShortAS1"
    print("  [PASS] Unreachable NEXT_HOP disqualified cleanly despite Weight=65000.")

    print("\n=== Testing Rock-Paper-Scissors Arrival-Order MED Intransitivity vs Deterministic-MED ===")
    # A > B (skip MED, RID 2 < 3), B > C (skip MED, RID 3 < 4), YET C > A (same AS 3356, MED 5 < 100)!
    A = BGPCandidatePath("A-AS3356-MED100", "8.8.0.0/16", "10.0.0.1", as_path=[3356, 15169], med=100, is_ebgp=True, ebgp_age_seconds=50, router_id="1.1.1.2")
    B = BGPCandidatePath("B-AS174-MED10",   "8.8.0.0/16", "10.0.0.2", as_path=[174, 15169],  med=10,  is_ebgp=True, ebgp_age_seconds=50, router_id="1.1.1.3")
    C = BGPCandidatePath("C-AS3356-MED5",   "8.8.0.0/16", "10.0.0.3", as_path=[3356, 15169], med=5,   is_ebgp=True, ebgp_age_seconds=50, router_id="1.1.1.4")

    naive_abc = engine.select_naive_sequential([A, B, C]).peer_label
    naive_bca = engine.select_naive_sequential([B, C, A]).peer_label
    assert naive_abc != naive_bca, f"Expected arrival order paradox! Got {naive_abc} == {naive_bca}"

    # Deterministic-MED picks identical champion (B) regardless of EVERY permutation!
    det_1 = engine.select_deterministic_med([A, B, C]).peer_label
    det_2 = engine.select_deterministic_med([B, C, A]).peer_label
    det_3 = engine.select_deterministic_med([C, A, B]).peer_label
    assert det_1 == det_2 == det_3 == "B-AS174-MED10"
    print(f"  [PASS] Naive flip ({naive_abc} vs {naive_bca}) cured by Deterministic-MED ({det_1}).")

    print("\n=== Testing Step 7 Hot-Potato Routing & Strict ECMP Multipath ===")
    west_exit = BGPCandidatePath("West-POP", "1.1.1.0/24", "10.0.0.1", as_path=[3356], is_ebgp=False, igp_cost_to_nh=5, router_id="10.1.0.2")
    east_exit = BGPCandidatePath("East-POP", "1.1.1.0/24", "10.0.0.2", as_path=[3356], is_ebgp=False, igp_cost_to_nh=85, router_id="10.1.0.1")
    west_ecmp = BGPCandidatePath("West-POP-2", "1.1.1.0/24", "10.0.0.3", as_path=[3356], is_ebgp=False, igp_cost_to_nh=5, router_id="10.1.0.9")

    assert engine.select_deterministic_med([east_exit, west_exit]).peer_label == "West-POP"
    ecmp_set = engine.select_ecmp_multipath([east_exit, west_exit, west_ecmp], max_paths=4)
    assert [p.peer_label for p in ecmp_set] == ["West-POP", "West-POP-2"]
    print("  [PASS] Step 7 Hot-Potato picked IGP cost 5; ECMP installed 2 equal-cost West exits.")

    print("\nALL DAY 88 BGP 8-STEP DECISION ALGORITHM TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
