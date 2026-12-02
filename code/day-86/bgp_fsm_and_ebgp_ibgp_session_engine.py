"""
Day 86: BGP-4 OPEN Codec (AS_TRANS 32-Bit ASN), 6-State FSM & eBGP/iBGP Engine
===============================================================================
Pure Python standard-library implementation of RFC 4271 & RFC 6793 BGP sessions:
1. 19-byte BGP Common Header + OPEN Message + Capability 65 (32-bit ASN & AS_TRANS=23456).
2. 6-State BGP FSM (Idle -> Connect -> Active -> OpenSent -> OpenConfirm -> Established).
3. Symmetric TCP collision tie-breaking using highest 32-bit BGP Identifier.
4. eBGP TTL=1 / ebgp-multihop check vs iBGP Split-Horizon & next-hop-self rewrite engine.
5. Automated verification test suite with strict assertions.
"""

from dataclasses import dataclass, field
from enum import Enum
import ipaddress
import struct
from typing import Dict, List, Optional, Set, Tuple


BGP_MARKER = b"\xFF" * 16
BGP_AS_TRANS = 23456

BGP_MSG_OPEN = 1
BGP_MSG_UPDATE = 2
BGP_MSG_NOTIFICATION = 3
BGP_MSG_KEEPALIVE = 4


class BGPFSMState(Enum):
    IDLE = "Idle"
    CONNECT = "Connect"
    ACTIVE = "Active"
    OPEN_SENT = "OpenSent"
    OPEN_CONFIRM = "OpenConfirm"
    ESTABLISHED = "Established"


@dataclass
class BGPOpenMessage:
    """RFC 4271 OPEN Message supporting RFC 6793 4-Octet ASNs via Capability 65."""
    my_asn: int
    hold_time: int
    bgp_id: str
    version: int = 4

    def pack(self) -> bytes:
        wire_as16 = BGP_AS_TRANS if self.my_asn > 65535 else self.my_asn
        bgp_id_bytes = ipaddress.IPv4Address(self.bgp_id).packed
        # Capability 65 TLV: opt_type=2, opt_len=6, cap_code=65, cap_len=4, 32-bit ASN
        cap65 = struct.pack("!BBBBI", 2, 6, 65, 4, self.my_asn)
        body = struct.pack("!BHH4sB", self.version, wire_as16, self.hold_time, bgp_id_bytes, len(cap65)) + cap65
        hdr = struct.pack("!16sHB", BGP_MARKER, 19 + len(body), BGP_MSG_OPEN)
        return hdr + body

    @classmethod
    def unpack(cls, raw: bytes) -> "BGPOpenMessage":
        if len(raw) < 29:
            raise ValueError("Buffer too short for BGP OPEN")
        marker, total_len, msg_type = struct.unpack("!16sHB", raw[:19])
        if marker != BGP_MARKER or msg_type != BGP_MSG_OPEN:
            raise ValueError("Invalid BGP marker or message type")

        ver, wire_as16, hold, bgp_id_b, opt_len = struct.unpack("!BHH4sB", raw[19:29])
        true_asn = wire_as16
        opts = raw[29:29 + opt_len]
        idx = 0
        while idx + 2 <= len(opts):
            otype, olen = opts[idx], opts[idx + 1]
            idx += 2
            if otype == 2 and olen >= 6:
                cap_code, cap_len = opts[idx], opts[idx + 1]
                if cap_code == 65 and cap_len == 4:
                    true_asn = struct.unpack("!I", opts[idx + 2:idx + 6])[0]
            idx += olen

        return cls(
            my_asn=true_asn,
            hold_time=hold,
            bgp_id=str(ipaddress.IPv4Address(bgp_id_b)),
            version=ver,
        )


@dataclass
class BGPRouteEntry:
    prefix: str
    as_path: List[int]
    next_hop: str
    learned_via: str  # "EBGP" or "IBGP" or "LOCAL"


class BGPRouterNode:
    """Models eBGP TTL=1/multihop, iBGP Split-Horizon, next-hop-self & collision resolution."""

    def __init__(self, router_name: str, local_asn: int, bgp_id: str, loopback_ip: str):
        self.router_name = router_name
        self.local_asn = local_asn
        self.bgp_id = bgp_id
        self.loopback_ip = loopback_ip
        self.sessions: Dict[str, BGPFSMState] = {}
        self.effective_hold_times: Dict[str, int] = {}
        self.rib: Dict[str, BGPRouteEntry] = {}

    def connect_session(
        self,
        peer_open: BGPOpenMessage,
        hop_distance: int = 1,
        ebgp_multihop: int = 1,
        local_hold_time: int = 90,
    ) -> Tuple[BGPFSMState, str]:
        """Simulates BGP FSM handshake validating TTL, Version, HoldTime & Collision."""
        is_ebgp = (peer_open.my_asn != self.local_asn)
        # RFC 4271 TTL = 1 security check for eBGP loopback peering!
        if is_ebgp and hop_distance > ebgp_multihop:
            self.sessions[peer_open.bgp_id] = BGPFSMState.ACTIVE
            return BGPFSMState.ACTIVE, f"Stuck Active/Connect: eBGP hop {hop_distance} exceeds ebgp-multihop {ebgp_multihop}"

        if peer_open.version != 4:
            self.sessions[peer_open.bgp_id] = BGPFSMState.IDLE
            return BGPFSMState.IDLE, "NOTIFICATION: Unsupported BGP Version"

        eff_hold = min(local_hold_time, peer_open.hold_time)
        if eff_hold in (1, 2):
            self.sessions[peer_open.bgp_id] = BGPFSMState.IDLE
            return BGPFSMState.IDLE, "NOTIFICATION: Unacceptable Hold Time (1 or 2s forbidden)"

        self.effective_hold_times[peer_open.bgp_id] = eff_hold
        self.sessions[peer_open.bgp_id] = BGPFSMState.ESTABLISHED
        return BGPFSMState.ESTABLISHED, f"Established ({'eBGP' if is_ebgp else 'iBGP'}, hold={eff_hold}s)"

    @staticmethod
    def resolve_open_collision(local_bgp_id: str, peer_bgp_id: str) -> str:
        """RFC 4271 Section 6.8: Higher 32-bit BGP Identifier wins dual-TCP collision."""
        l_int = int(ipaddress.IPv4Address(local_bgp_id))
        p_int = int(ipaddress.IPv4Address(peer_bgp_id))
        return "KEEP_OUTBOUND" if l_int > p_int else "KEEP_INBOUND_CLOSE_OUTBOUND"

    def receive_update(self, route: BGPRouteEntry, igp_reachable_ips: Set[str]) -> bool:
        """Processes eBGP AS_PATH loop check and iBGP NEXT_HOP accessibility verification."""
        if route.learned_via == "EBGP":
            if self.local_asn in route.as_path:
                return False  # AS_PATH loop detection dropped route cleanly!
        # Next-hop reachability check (critical for iBGP without next-hop-self!)
        if route.next_hop not in igp_reachable_ips:
            return False  # Next-hop inaccessible -> cannot install into FIB!
        self.rib[route.prefix] = route
        return True

    def advertise_to_peer(
        self,
        route: BGPRouteEntry,
        peer_is_ebgp: bool,
        egress_ip: str,
        next_hop_self: bool = False,
    ) -> Optional[BGPRouteEntry]:
        """Applies RFC 4271 Split-Horizon & NEXT_HOP / AS_PATH update rules cleanly."""
        if not peer_is_ebgp:
            # iBGP Split-Horizon Rule: NEVER re-advertise an iBGP-learned route to another iBGP peer!
            if route.learned_via == "IBGP":
                return None
            nh = self.loopback_ip if next_hop_self else route.next_hop
            # iBGP does NOT touch AS_PATH!
            return BGPRouteEntry(route.prefix, list(route.as_path), nh, "IBGP")
        else:
            # eBGP prepends own ASN and rewrites NEXT_HOP to own egress WAN IP
            return BGPRouteEntry(route.prefix, [self.local_asn] + list(route.as_path), egress_ip, "EBGP")


def main() -> None:
    """Automated test suite covering 32-bit ASNs, FSM TTL/HoldTime, Collision, Split-Horizon & next-hop-self."""
    print("=== Testing RFC 6793 BGP OPEN Wire Encoding (AS_TRANS 23456 + Cap 65) ===")
    op4 = BGPOpenMessage(my_asn=4200000100, hold_time=90, bgp_id="10.255.0.1")
    wire = op4.pack()
    assert wire[:16] == BGP_MARKER
    # Verify wire 16-bit field holds AS_TRANS = 23456
    assert struct.unpack("!H", wire[20:22])[0] == BGP_AS_TRANS
    decoded = BGPOpenMessage.unpack(wire)
    assert decoded.my_asn == 4200000100 and decoded.bgp_id == "10.255.0.1" and decoded.hold_time == 90
    print("  [PASS] 4-octet ASN 4200000100 packed with AS_TRANS & decoded via Capability 65.")

    print("\n=== Testing eBGP Loopback TTL=1 Stall, HoldTime Negotiation & Collision ===")
    edge_a = BGPRouterNode("Edge-A", local_asn=65100, bgp_id="10.1.1.1", loopback_ip="10.1.1.1")
    isp_open = BGPOpenMessage(my_asn=3356, hold_time=180, bgp_id="203.0.113.1")

    # Loopback peering across 2 hops WITHOUT ebgp-multihop fails cleanly into ACTIVE!
    st_bad, _ = edge_a.connect_session(isp_open, hop_distance=2, ebgp_multihop=1)
    assert st_bad == BGPFSMState.ACTIVE

    # Enabling ebgp-multihop 2 negotiates min(90, 180) = 90s HoldTime & reaches Established!
    st_ok, _ = edge_a.connect_session(isp_open, hop_distance=2, ebgp_multihop=2, local_hold_time=90)
    assert st_ok == BGPFSMState.ESTABLISHED
    assert edge_a.effective_hold_times["203.0.113.1"] == 90
    assert BGPRouterNode.resolve_open_collision("10.1.1.1", "203.0.113.1") == "KEEP_INBOUND_CLOSE_OUTBOUND"
    print("  [PASS] eBGP TTL=1 failure reproduced; ebgp-multihop & Open collision tie-break verified.")

    print("\n=== Testing iBGP Split Horizon & next-hop-self Fix ===")
    edge_b = BGPRouterNode("Edge-B", local_asn=65100, bgp_id="10.1.1.2", loopback_ip="10.1.1.2")
    edge_c = BGPRouterNode("Edge-C", local_asn=65100, bgp_id="10.1.1.3", loopback_ip="10.1.1.3")
    internal_igp = {"10.1.1.1", "10.1.1.2", "10.1.1.3"}  # Notice ISP WAN IP 198.51.100.2 is NOT in IGP!

    # Edge-A learns prefix over eBGP from ISP 3356 with WAN next-hop 198.51.100.2
    ext_route = BGPRouteEntry("8.8.8.0/24", [3356, 15169], next_hop="198.51.100.2", learned_via="EBGP")
    assert edge_a.receive_update(ext_route, {"198.51.100.2"}) is True

    # Loop detection: drop any eBGP route containing own ASN 65100
    looped = BGPRouteEntry("1.2.3.0/24", [3356, 65100, 174], next_hop="198.51.100.2", learned_via="EBGP")
    assert edge_a.receive_update(looped, {"198.51.100.2"}) is False

    # Case 1: Edge-A forwards to Edge-B WITHOUT next-hop-self -> Edge-B rejects inaccessible next-hop!
    adv_no_nhs = edge_a.advertise_to_peer(ext_route, peer_is_ebgp=False, egress_ip="10.1.1.1", next_hop_self=False)
    assert adv_no_nhs is not None and adv_no_nhs.next_hop == "198.51.100.2"
    assert edge_b.receive_update(adv_no_nhs, internal_igp) is False

    # Case 2: Edge-A forwards WITH next-hop-self -> Edge-B installs route cleanly (preserving AS_PATH)!
    adv_nhs = edge_a.advertise_to_peer(ext_route, peer_is_ebgp=False, egress_ip="10.1.1.1", next_hop_self=True)
    assert adv_nhs is not None and adv_nhs.next_hop == "10.1.1.1" and adv_nhs.as_path == [3356, 15169]
    assert edge_b.receive_update(adv_nhs, internal_igp) is True

    # Case 3: iBGP Split-Horizon forbids Edge-B from forwarding iBGP route onward to Edge-C!
    assert edge_b.advertise_to_peer(edge_b.rib["8.8.8.0/24"], peer_is_ebgp=False, egress_ip="10.1.1.2") is None
    print("  [PASS] AS_PATH loop guard, next-hop-self & iBGP Split-Horizon rules verified.")

    print("\nALL DAY 86 BGP AUTONOMOUS SYSTEMS & EBGP/IBGP TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
