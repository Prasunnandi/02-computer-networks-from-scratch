"""
Day 89: BGP Route Reflector (RFC 4456) & Confederation (RFC 5065) Engine
========================================================================
Pure Python standard-library simulator of large-scale iBGP architectures:
1. Session scaling calculator comparing N(N-1)/2 full-mesh vs hierarchical Route Reflection.
2. Exact RFC 4456 Route Reflector forwarding table (eBGP, Client, Non-Client rules).
3. ORIGINATOR_ID & CLUSTER_LIST loop prevention + first-RR initialization semantics.
4. RFC 5065 AS Confederation Member-AS loop checking & AS_CONFED_SEQUENCE external stripping.
5. Automated verification test suite with strict assertions.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class RRPeerRole(Enum):
    EBGP = "EBGP"
    IBGP_CLIENT = "IBGP_CLIENT"
    IBGP_NON_CLIENT = "IBGP_NON_CLIENT"


@dataclass
class ReflectedRoute:
    prefix: str
    as_path: List[int]
    confed_seq: List[int] = field(default_factory=list)
    next_hop: str = "10.0.0.1"
    originator_id: Optional[str] = None
    cluster_list: List[str] = field(default_factory=list)
    local_pref: int = 100
    med: int = 0


def compute_ibgp_session_count(n_pes: int, n_clusters: int = 0, rrs_per_cluster: int = 2) -> Tuple[int, int]:
    """Returns (flat_full_mesh_sessions, redundant_rr_architecture_sessions)."""
    flat = (n_pes * (n_pes - 1)) // 2
    total_rrs = n_clusters * rrs_per_cluster
    if total_rrs == 0 or n_pes <= total_rrs:
        return flat, flat
    rr_mesh = (total_rrs * (total_rrs - 1)) // 2
    client_sessions = (n_pes - total_rrs) * rrs_per_cluster
    return flat, rr_mesh + client_sessions


class RouteReflectorNode:
    """Implements RFC 4456 Route Reflection rules, Cluster List & Originator ID loop guards."""

    def __init__(self, bgp_id: str, cluster_id: str, local_asn: int):
        self.bgp_id = bgp_id
        self.cluster_id = cluster_id
        self.local_asn = local_asn
        self.peers: Dict[str, RRPeerRole] = {}  # peer_bgp_id -> RRPeerRole

    def add_peer(self, peer_bgp_id: str, role: RRPeerRole) -> None:
        self.peers[peer_bgp_id] = role

    def accept_incoming(self, route: ReflectedRoute, sender_role: RRPeerRole) -> Tuple[bool, str]:
        if sender_role == RRPeerRole.EBGP:
            if self.local_asn in route.as_path:
                return False, "Dropped eBGP update: AS_PATH contains own ASN"
            return True, "Accepted from eBGP"

        # RFC 4456 Loop Guards for iBGP updates
        if route.originator_id == self.bgp_id:
            return False, f"Dropped RR update: ORIGINATOR_ID matches self ({self.bgp_id})"
        if self.cluster_id in route.cluster_list:
            return False, f"Dropped RR update: CLUSTER_LIST already contains {self.cluster_id}"
        return True, "Accepted from iBGP"

    def reflect_to_peers(
        self, route: ReflectedRoute, sender_bgp_id: str
    ) -> Dict[str, ReflectedRoute]:
        """Executes RFC 4456 Section 6 Client/Non-Client reflection matrix."""
        src_role = self.peers[sender_bgp_id]
        accepted, _ = self.accept_incoming(route, src_role)
        if not accepted:
            return {}

        deliveries: Dict[str, ReflectedRoute] = {}
        for dst_id, dst_role in self.peers.items():
            if dst_id == sender_bgp_id:
                continue  # Never bounce straight back to immediate sender

            # RFC 4456 Reflection Matrix:
            # Non-Client -> Client ONLY (NEVER Non-Client -> Non-Client!)
            if src_role == RRPeerRole.IBGP_NON_CLIENT and dst_role != RRPeerRole.IBGP_CLIENT:
                continue

            if dst_role == RRPeerRole.EBGP:
                # Strip RR internal attributes (Originator ID + Cluster List) before eBGP egress!
                deliveries[dst_id] = ReflectedRoute(
                    prefix=route.prefix,
                    as_path=[self.local_asn] + list(route.as_path),
                    next_hop=self.bgp_id,
                    originator_id=None,
                    cluster_list=[],
                )
            else:
                # Reflecting into iBGP (Client <-> Client/Non-Client)
                if src_role == RRPeerRole.EBGP:
                    # Originating border router does NOT attach RR cluster tags yet
                    deliveries[dst_id] = ReflectedRoute(
                        prefix=route.prefix,
                        as_path=list(route.as_path),
                        next_hop=route.next_hop,
                        originator_id=route.originator_id,
                        cluster_list=list(route.cluster_list),
                    )
                else:
                    # iBGP -> iBGP reflection! Set ORIGINATOR_ID ONLY IF unset, prepend own CLUSTER_ID!
                    orig = route.originator_id if route.originator_id is not None else sender_bgp_id
                    deliveries[dst_id] = ReflectedRoute(
                        prefix=route.prefix,
                        as_path=list(route.as_path),
                        next_hop=route.next_hop,
                        originator_id=orig,
                        cluster_list=[self.cluster_id] + list(route.cluster_list),
                        local_pref=route.local_pref,
                        med=route.med,
                    )

        return deliveries


class ConfederationMemberNode:
    """Implements RFC 5065 AS Confederations (AS_CONFED_SEQUENCE + eBGP external stripping)."""

    def __init__(self, member_asn: int, public_confed_id: int):
        self.member_asn = member_asn
        self.public_confed_id = public_confed_id

    def receive_confed_ebgp(self, route: ReflectedRoute) -> bool:
        # Reject loop if own private Member-ASN already present in confed_seq
        return self.member_asn not in route.confed_seq

    def export_route(self, route: ReflectedRoute, peer_public_asn: int, is_confed_peer: bool) -> ReflectedRoute:
        if is_confed_peer:
            # Crosses internal sub-AS border: prepend Member-ASN into AS_CONFED_SEQUENCE,
            # PRESERVING LOCAL_PREF, MED & NEXT_HOP!
            return ReflectedRoute(
                prefix=route.prefix,
                as_path=list(route.as_path),
                confed_seq=[self.member_asn] + list(route.confed_seq),
                next_hop=route.next_hop,
                local_pref=route.local_pref,
                med=route.med,
            )
        else:
            # Real External eBGP peer! Strip entire AS_CONFED_SEQUENCE & prepend true public Confed ID!
            return ReflectedRoute(
                prefix=route.prefix,
                as_path=[self.public_confed_id] + list(route.as_path),
                confed_seq=[],
                next_hop="203.0.113.1",
            )


def main() -> None:
    """Automated test suite covering RR scaling, Client/Non-Client Matrix, Loops & Confederations."""
    print("=== Testing N(N-1)/2 Full-Mesh vs Route Reflector Scaling Collapse ===")
    flat_sessions, rr_sessions = compute_ibgp_session_count(n_pes=1000, n_clusters=5, rrs_per_cluster=2)
    assert flat_sessions == 499_500
    assert rr_sessions == 2_025
    print(f"  [PASS] 1,000-router iBGP mesh shrunk from {flat_sessions:,} down to {rr_sessions:,} sessions!")

    print("\n=== Testing RFC 4456 Route Reflector Matrix & ORIGINATOR_ID / CLUSTER_LIST Guards ===")
    rr1 = RouteReflectorNode(bgp_id="10.0.0.100", cluster_id="10.0.0.100", local_asn=65100)
    rr1.add_peer("1.1.1.1", RRPeerRole.IBGP_CLIENT)
    rr1.add_peer("2.2.2.2", RRPeerRole.IBGP_CLIENT)
    rr1.add_peer("10.0.0.200", RRPeerRole.IBGP_NON_CLIENT)  # Peer RR2
    rr1.add_peer("10.0.0.201", RRPeerRole.IBGP_NON_CLIENT)  # Peer RR3
    rr1.add_peer("203.0.113.9", RRPeerRole.EBGP)

    # 1. Client 1.1.1.1 sends iBGP update -> RR1 reflects to BOTH Clients (2.2.2.2) AND Non-Clients (RR2, RR3)!
    r_from_c1 = ReflectedRoute("198.51.100.0/24", as_path=[3356], next_hop="1.1.1.1")
    out_from_c1 = rr1.reflect_to_peers(r_from_c1, sender_bgp_id="1.1.1.1")
    assert set(out_from_c1.keys()) == {"2.2.2.2", "10.0.0.200", "10.0.0.201", "203.0.113.9"}
    assert out_from_c1["2.2.2.2"].originator_id == "1.1.1.1"
    assert out_from_c1["2.2.2.2"].cluster_list == ["10.0.0.100"]
    # Real eBGP peer MUST NOT see internal RR ORIGINATOR_ID / CLUSTER_LIST!
    assert out_from_c1["203.0.113.9"].originator_id is None and out_from_c1["203.0.113.9"].cluster_list == []

    # 2. Non-Client RR2 sends update -> RR1 reflects ONLY to Clients (1.1.1.1, 2.2.2.2), BLOCKS Non-Client RR3!
    r_from_rr2 = ReflectedRoute("192.0.2.0/24", as_path=[174], originator_id="3.3.3.3", cluster_list=["10.0.0.200"])
    out_from_rr2 = rr1.reflect_to_peers(r_from_rr2, sender_bgp_id="10.0.0.200")
    assert "1.1.1.1" in out_from_rr2 and "2.2.2.2" in out_from_rr2
    assert "10.0.0.201" not in out_from_rr2, "Non-Client -> Non-Client reflection forbidden!"
    # Multi-tier RR preserves original ORIGINATOR_ID=3.3.3.3 while prepending own Cluster ID!
    assert out_from_rr2["1.1.1.1"].originator_id == "3.3.3.3"
    assert out_from_rr2["1.1.1.1"].cluster_list == ["10.0.0.100", "10.0.0.200"]

    # 3. Shared Cluster ID Loop Guard & Originator Loop Guard
    bad_orig = ReflectedRoute("1.2.3.0/24", [174], originator_id="10.0.0.100")
    assert rr1.accept_incoming(bad_orig, RRPeerRole.IBGP_NON_CLIENT)[0] is False
    bad_cluster = ReflectedRoute("1.2.3.0/24", [174], originator_id="5.5.5.5", cluster_list=["10.0.0.100"])
    assert rr1.accept_incoming(bad_cluster, RRPeerRole.IBGP_NON_CLIENT)[0] is False
    print("  [PASS] Client/Non-Client matrix, eBGP RR stripping & loop prevention verified.")

    print("\n=== Testing RFC 5065 AS Confederation Member-AS Stripping ===")
    sub_65001 = ConfederationMemberNode(member_asn=65001, public_confed_id=65100)
    internal_r = ReflectedRoute("203.0.113.0/24", as_path=[3356], local_pref=250, med=40)
    to_65002 = sub_65001.export_route(internal_r, peer_public_asn=65002, is_confed_peer=True)
    assert to_65002.confed_seq == [65001] and to_65002.local_pref == 250 and to_65002.med == 40

    to_ext_isp = sub_65001.export_route(to_65002, peer_public_asn=174, is_confed_peer=False)
    assert to_ext_isp.confed_seq == [] and to_ext_isp.as_path == [65100, 3356]
    print("  [PASS] Private AS_CONFED_SEQUENCE preserved internally and stripped before public eBGP.")

    print("\nALL DAY 89 BGP ROUTE REFLECTOR & CONFEDERATION TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
