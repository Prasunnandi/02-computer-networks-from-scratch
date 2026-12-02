"""
Day 90: IXP Shared Route Server, RPKI ROV & Gao-Rexford Valley-Free Engine
=========================================================================
Pure Python standard-library simulator of Internet Exchange & Peering Security:
1. Shared Layer-2 IXP Route Server (MLPA) enforcing Transparent AS_PATH & Next-Hop preservation.
2. RPKI Route Origin Validation (RFC 6811 ROV): VALID vs NOT_FOUND vs INVALID (ASN / MaxLen hijack!).
3. Gao-Rexford Valley-Free Economics Engine (LOCAL_PREF Customer=200 > Peer=150 > Provider=100).
4. Transitive Route Leak Prevention + RFC 9234 OTC (Only-To-Customer) + max-prefix teardown.
5. Automated verification test suite with strict assertions.
"""

from dataclasses import dataclass, field
from enum import Enum
import ipaddress
from typing import Dict, List, Optional, Set, Tuple


class RPKIState(Enum):
    VALID = "VALID"
    NOT_FOUND = "NOT_FOUND"
    INVALID = "INVALID"


class PeerRelation(Enum):
    CUSTOMER = "CUSTOMER"
    PEER = "PEER"
    PROVIDER = "PROVIDER"


REL_LOCAL_PREF = {
    PeerRelation.CUSTOMER: 200,
    PeerRelation.PEER: 150,
    PeerRelation.PROVIDER: 100,
}


@dataclass
class RPKIVRP:
    """Validated ROA Payload (covering prefix, min/max prefix length, authorized origin ASN)."""
    prefix: str
    max_length: int
    origin_asn: int

    def covers(self, target_prefix: str) -> bool:
        roa_net = ipaddress.IPv4Network(self.prefix, strict=False)
        tgt_net = ipaddress.IPv4Network(target_prefix, strict=False)
        return tgt_net.subnet_of(roa_net)


class RPKIValidator:
    """Executes RFC 6811 Route Origin Validation against a cached ROA set."""

    def __init__(self, vrps: List[RPKIVRP]):
        self.vrps = vrps

    def validate(self, prefix: str, origin_asn: int) -> RPKIState:
        tgt_plen = ipaddress.IPv4Network(prefix, strict=False).prefixlen
        covered = False
        for vrp in self.vrps:
            if vrp.covers(prefix):
                covered = True
                if vrp.origin_asn == origin_asn and tgt_plen <= vrp.max_length:
                    return RPKIState.VALID
        return RPKIState.INVALID if covered else RPKIState.NOT_FOUND


@dataclass
class PeeringAnnouncement:
    prefix: str
    as_path: List[int]
    next_hop: str
    learned_from_asn: int
    learned_rel: PeerRelation
    otc_asn: Optional[int] = None  # RFC 9234 Only-To-Customer marker


class IXPRouteServer:
    """
    Simulates a transparent Layer-2 IXP Route Server (MLPA):
    - Drops RPKI_INVALID routes automatically.
    - Does NOT prepend its own ASN onto AS_PATH (Transparent Mode!).
    - Preserves original member NEXT_HOP IP directly across the shared L2 switch!
    """

    def __init__(self, rs_asn: int, ixp_lan_cidr: str, rpki: RPKIValidator):
        self.rs_asn = rs_asn
        self.ixp_lan = ipaddress.IPv4Network(ixp_lan_cidr, strict=False)
        self.rpki = rpki
        self.members: Dict[int, str] = {}            # member_asn -> member_ixp_ip
        self.irr_filters: Dict[int, Set[str]] = {}    # member_asn -> authorized prefixes (AS-SET)

    def register_member(self, asn: int, ixp_ip: str, allowed_prefixes: Set[str]) -> None:
        if ipaddress.IPv4Address(ixp_ip) not in self.ixp_lan:
            raise ValueError(f"{ixp_ip} outside IXP Peering LAN {self.ixp_lan}")
        self.members[asn] = ixp_ip
        self.irr_filters[asn] = set(allowed_prefixes)

    def relay_announcement(
        self, sender_asn: int, route: PeeringAnnouncement
    ) -> Tuple[str, Dict[int, PeeringAnnouncement]]:
        """Validates member prefix against RPKI + IRR + AS_PATH spoofing and reflects cleanly."""
        if not route.as_path or route.as_path[0] != sender_asn:
            return "REJECT_SPOOFED_FIRST_AS", {}

        if route.prefix not in self.irr_filters.get(sender_asn, set()):
            return "REJECT_IRR_FILTER", {}

        origin_asn = route.as_path[-1]
        if self.rpki.validate(route.prefix, origin_asn) == RPKIState.INVALID:
            return "REJECT_RPKI_INVALID", {}

        # Transparent Route Server relay to all OTHER IXP members:
        # Preserves exact as_path (NO rs_asn prepended!) AND preserves sender's direct L2 NEXT_HOP!
        relays: Dict[int, PeeringAnnouncement] = {}
        for target_asn in self.members:
            if target_asn == sender_asn or target_asn in route.as_path:
                continue
            relays[target_asn] = PeeringAnnouncement(
                prefix=route.prefix,
                as_path=list(route.as_path),
                next_hop=self.members[sender_asn],
                learned_from_asn=sender_asn,
                learned_rel=PeerRelation.PEER,
            )
        return "ACCEPTED", relays


class ValleyFreeASPolicyEngine:
    """Enforces Gao-Rexford economics, RFC 9234 OTC & max-prefix session safeguards."""

    def __init__(self, own_asn: int):
        self.own_asn = own_asn
        self.max_prefix_limits: Dict[int, int] = {}
        self.received_counts: Dict[int, int] = {}
        self.shutdown_peers: Set[int] = set()

    def set_max_prefix(self, peer_asn: int, limit: int) -> None:
        self.max_prefix_limits[peer_asn] = limit

    def ingest_route(self, route: PeeringAnnouncement, my_rel_to_sender: PeerRelation) -> Tuple[bool, int, Optional[int]]:
        """
        Applies:
        1. Max-prefix session overflow protection.
        2. RFC 9234 OTC leak detection (Provider/Peer ingress carrying foreign OTC is a ROUTE LEAK!).
        3. Gao-Rexford LOCAL_PREF assignment (Customer=200 > Peer=150 > Provider=100).
        """
        if route.learned_from_asn in self.shutdown_peers:
            return False, 0, None

        cnt = self.received_counts.get(route.learned_from_asn, 0) + 1
        self.received_counts[route.learned_from_asn] = cnt
        limit = self.max_prefix_limits.get(route.learned_from_asn)
        if limit is not None and cnt > limit:
            self.shutdown_peers.add(route.learned_from_asn)
            return False, 0, None

        # RFC 9234 OTC ingress leak check: if Peer/Provider sends route already tagged OTC by someone else -> LEAK!
        if my_rel_to_sender in (PeerRelation.PEER, PeerRelation.PROVIDER) and route.otc_asn is not None:
            return False, 0, None

        # Tag OTC on egress later or locally when learning from Provider/Peer
        new_otc = route.learned_from_asn if my_rel_to_sender in (PeerRelation.PEER, PeerRelation.PROVIDER) else None
        return True, REL_LOCAL_PREF[my_rel_to_sender], new_otc

    @staticmethod
    def allow_export(learned_from_rel: PeerRelation, export_to_rel: PeerRelation, route_otc: Optional[int] = None) -> bool:
        """
        Enforces Gao-Rexford Valley-Free Export Matrix:
        - Export ONLY if learned from CUSTOMER OR exported TO CUSTOMER!
        - RFC 9234 OTC further blocks exporting any OTC-tagged route to Providers/Peers!
        """
        if route_otc is not None and export_to_rel != PeerRelation.CUSTOMER:
            return False
        return (learned_from_rel == PeerRelation.CUSTOMER) or (export_to_rel == PeerRelation.CUSTOMER)


def main() -> None:
    """Automated test suite covering RPKI ROV, Transparent IXP RS, Gao-Rexford & Leak Guards."""
    print("=== Testing RFC 6811 RPKI Route Origin Validation (ROV) ===")
    rpki = RPKIValidator([
        RPKIVRP("198.51.100.0/22", max_length=24, origin_asn=13335),
    ])
    assert rpki.validate("198.51.100.0/24", 13335) == RPKIState.VALID
    assert rpki.validate("198.51.100.0/24", 64999) == RPKIState.INVALID     # Wrong Origin ASN hijack!
    assert rpki.validate("198.51.100.128/25", 13335) == RPKIState.INVALID   # Specific /25 exceeds maxLen /24!
    assert rpki.validate("203.0.113.0/24", 65000) == RPKIState.NOT_FOUND    # Uncovered prefix space
    print("  [PASS] RPKI ROV caught Origin-ASN hijack and MaxLength sub-prefix de-aggregation.")

    print("\n=== Testing Transparent IXP Route Server (MLPA) & Spoof/RPKI Filtering ===")
    rs = IXPRouteServer(rs_asn=6695, ixp_lan_cidr="198.51.100.0/24", rpki=rpki)
    rs.register_member(13335, "198.51.100.10", {"198.51.100.0/24", "198.51.100.128/25"})
    rs.register_member(3320, "198.51.100.20", {"192.0.2.0/24"})

    # 1. Valid CDN route passes RPKI + IRR -> relayed WITHOUT RS ASN 6695 in AS_PATH & direct L2 NEXT_HOP!
    ok_ann = PeeringAnnouncement("198.51.100.0/24", [13335], "198.51.100.10", 13335, PeerRelation.PEER)
    st, relays = rs.relay_announcement(13335, ok_ann)
    assert st == "ACCEPTED" and 3320 in relays
    assert relays[3320].as_path == [13335], "Transparent RS MUST NOT prepend its own ASN 6695!"
    assert relays[3320].next_hop == "198.51.100.10", "Direct L2 data-plane bypass preserves sender IP!"

    # 2. Sub-prefix exceeding RPKI MaxLen dropped cleanly even if listed in member IRR!
    bad_len = PeeringAnnouncement("198.51.100.128/25", [13335], "198.51.100.10", 13335, PeerRelation.PEER)
    st_bad, _ = rs.relay_announcement(13335, bad_len)
    assert st_bad == "REJECT_RPKI_INVALID"
    print("  [PASS] IXP Route Server relayed direct L2 Next-Hop transparently & blocked RPKI hijack.")

    print("\n=== Testing Gao-Rexford Economics, RFC 9234 OTC & Max-Prefix Shutdown ===")
    isp = ValleyFreeASPolicyEngine(own_asn=3320)
    isp.set_max_prefix(peer_asn=65500, limit=2)

    # Check revenue-ordered LOCAL_PREF: Customer (200) > Peer (150) > Provider (100)
    ok_c, lp_c, otc_c = isp.ingest_route(PeeringAnnouncement("10.1.0.0/16", [65100], "10.0.0.1", 65100, PeerRelation.CUSTOMER), PeerRelation.CUSTOMER)
    ok_p, lp_p, otc_p = isp.ingest_route(ok_ann, PeerRelation.PEER)
    ok_t, lp_t, otc_t = isp.ingest_route(PeeringAnnouncement("8.8.8.0/24", [3356, 15169], "10.0.0.9", 3356, PeerRelation.PROVIDER), PeerRelation.PROVIDER)
    assert lp_c > lp_p > lp_t and otc_c is None and otc_p == 13335 and otc_t == 3356

    # Valley-Free export rules: NEVER leak Provider/Peer routes to another Provider/Peer!
    assert isp.allow_export(PeerRelation.CUSTOMER, PeerRelation.PROVIDER, otc_c) is True
    assert isp.allow_export(PeerRelation.CUSTOMER, PeerRelation.PEER, otc_c) is True
    assert isp.allow_export(PeerRelation.PEER, PeerRelation.PROVIDER, otc_p) is False
    assert isp.allow_export(PeerRelation.PROVIDER, PeerRelation.PEER, otc_t) is False
    assert isp.allow_export(PeerRelation.PROVIDER, PeerRelation.CUSTOMER, otc_t) is True

    # Max-prefix limit (2 prefixes max for AS 65500 -> 3rd route shuts down peer!)
    assert isp.ingest_route(PeeringAnnouncement("1.0.0.0/24", [65500], "1.1.1.1", 65500, PeerRelation.CUSTOMER), PeerRelation.CUSTOMER)[0] is True
    assert isp.ingest_route(PeeringAnnouncement("2.0.0.0/24", [65500], "1.1.1.1", 65500, PeerRelation.CUSTOMER), PeerRelation.CUSTOMER)[0] is True
    assert isp.ingest_route(PeeringAnnouncement("3.0.0.0/24", [65500], "1.1.1.1", 65500, PeerRelation.CUSTOMER), PeerRelation.CUSTOMER)[0] is False
    assert 65500 in isp.shutdown_peers
    print("  [PASS] Gao-Rexford leak prevention, RFC 9234 OTC & max-prefix teardown verified.")

    print("\nALL DAY 90 IXP PEERING & BGP SECURITY TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
