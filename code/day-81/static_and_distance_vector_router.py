"""
Day 81: Layer-3 RIB/FIB Longest Prefix Match, AD & Distance Vector Engine
========================================================================
Pure Python standard-library implementation of foundational L3 routing internals:
1. Control-plane RIB vs Data-plane FIB compiling with Administrative Distance tie-breaking.
2. Floating Static Route preemption & Longest Prefix Match (LPM) override verification.
3. Bitwise CIDR Longest Prefix Match lookup engine handling /0.. /32 overlapping prefixes.
4. Unguarded Distance Vector simulator demonstrating Count-to-Infinity ping-pong divergence.
5. Automated verification test suite with strict assertions.
"""

from dataclasses import dataclass, field
import ipaddress
from typing import Dict, List, Optional, Tuple


ADMIN_DIST_DEFAULT = {
    "CONNECTED": 0,
    "STATIC": 1,
    "EBGP": 20,
    "OSPF": 110,
    "ISIS": 115,
    "RIP": 120,
    "IBGP": 200,
    "FLOATING_STATIC": 250,
}


@dataclass
class RIBEntry:
    prefix: str             # CIDR string, e.g. "10.20.4.0/24"
    protocol: str
    next_hop: str
    out_iface: str
    admin_dist: int
    metric: int = 0

    def network_int(self) -> Tuple[int, int, int]:
        net = ipaddress.IPv4Network(self.prefix, strict=False)
        mask_int = int(net.netmask)
        addr_int = int(net.network_address)
        return addr_int, mask_int, net.prefixlen


class Layer3Router:
    """Models a Linux/Enterprise router with multi-protocol RIB and LPM FIB."""

    def __init__(self, router_name: str):
        self.router_name = router_name
        self.rib: List[RIBEntry] = []
        self.fib: List[RIBEntry] = []  # Best winning entry per unique CIDR prefix

    def add_route(self, entry: RIBEntry) -> None:
        self.rib.append(entry)
        self.compile_fib()

    def remove_protocol_routes(self, prefix: str, protocol: str) -> None:
        self.rib = [r for r in self.rib if not (r.prefix == prefix and r.protocol == protocol)]
        self.compile_fib()

    def compile_fib(self) -> None:
        """
        Arbitrates identical prefixes inside RIB strictly by lowest Administrative Distance,
        breaking ties by lowest internal protocol metric.
        """
        best_by_prefix: Dict[str, RIBEntry] = {}
        for r in self.rib:
            cur = best_by_prefix.get(r.prefix)
            if cur is None or (r.admin_dist, r.metric) < (cur.admin_dist, cur.metric):
                best_by_prefix[r.prefix] = r
        # Sort FIB descending by prefix length so longest match appears naturally
        self.fib = sorted(best_by_prefix.values(), key=lambda e: e.network_int()[2], reverse=True)

    def lookup_fib(self, dst_ip_str: str) -> Optional[RIBEntry]:
        """Executes Longest Prefix Match (LPM) lookup regardless of Administrative Distance."""
        dst_int = int(ipaddress.IPv4Address(dst_ip_str))
        best: Optional[RIBEntry] = None
        best_plen = -1

        for entry in self.fib:
            net_int, mask_int, plen = entry.network_int()
            if (dst_int & mask_int) == (net_int & mask_int):
                if plen > best_plen:
                    best = entry
                    best_plen = plen
        return best


class NaiveDVNode:
    """Unguarded Distance Vector router illustrating Count-to-Infinity when links drop."""

    def __init__(self, name: str):
        self.name = name
        # dest_subnet -> (cost, next_hop_name)
        self.table: Dict[str, Tuple[int, Optional[str]]] = {}
        self.neighbors: Dict[str, int] = {}  # neighbor_name -> link_cost

    def receive_vector(self, sender_name: str, sender_vector: Dict[str, int]) -> None:
        link_cost = self.neighbors[sender_name]
        for dst, adv_cost in sender_vector.items():
            candidate_cost = link_cost + adv_cost
            curr = self.table.get(dst)
            # If sender IS our existing next-hop, we MUST absorb worse cost!
            if curr is not None and curr[1] == sender_name:
                self.table[dst] = (candidate_cost, sender_name)
            elif curr is None or candidate_cost < curr[0]:
                self.table[dst] = (candidate_cost, sender_name)


def simulate_count_to_infinity(rounds: int = 8) -> List[Tuple[int, int, int]]:
    """Simulates mutual loop inflation between A <-> B when A loses direct subnet X."""
    a = NaiveDVNode("R1")
    b = NaiveDVNode("R2")
    a.neighbors["R2"] = 1
    b.neighbors["R1"] = 1

    # Converged state targeting subnet X directly attached to R1
    a.table["10.99.0.0/24"] = (1, "DIRECT")
    b.table["10.99.0.0/24"] = (2, "R1")

    # R1's link to X drops! Before R1 tells R2, R2 sends stale vector (cost 2) to R1!
    del a.table["10.99.0.0/24"]
    history: List[Tuple[int, int, int]] = []

    for r in range(1, rounds + 1):
        # R2 advertises stale cost to R1
        b_vec = {k: v[0] for k, v in b.table.items()}
        a.receive_vector("R2", b_vec)
        # R1 advertises newly corrupted cost back to R2
        a_vec = {k: v[0] for k, v in a.table.items()}
        b.receive_vector("R1", a_vec)
        history.append((r, a.table["10.99.0.0/24"][0], b.table["10.99.0.0/24"][0]))

    return history


def main() -> None:
    """Automated test suite covering AD tie-breaking, LPM override, floating statics & Count-to-Infinity."""
    print("=== Testing Administrative Distance vs Longest Prefix Match (LPM) ===")
    router = Layer3Router("edge-gw1")
    router.add_route(RIBEntry("0.0.0.0/0", "STATIC", "192.168.1.1", "eth0", admin_dist=1))
    router.add_route(RIBEntry("10.20.4.0/24", "RIP", "10.0.0.3", "eth1", admin_dist=120, metric=2))
    router.add_route(RIBEntry("10.20.4.0/24", "OSPF", "10.0.0.2", "eth2", admin_dist=110, metric=20))
    router.add_route(RIBEntry("10.20.4.64/26", "RIP", "10.0.0.9", "eth3", admin_dist=120, metric=3))

    # 1. Identical /24 prefix: OSPF (AD 110) must beat RIP (AD 120)
    win_24 = router.lookup_fib("10.20.4.12")
    assert win_24 is not None and win_24.protocol == "OSPF" and win_24.next_hop == "10.0.0.2"
    print("  [PASS] Same /24 prefix selected OSPF (AD 110) over RIP (AD 120).")

    # 2. Longer /26 RIP route (AD 120) beats BOTH /24 OSPF (AD 110) and /0 Static (AD 1)!
    win_lpm = router.lookup_fib("10.20.4.77")
    assert win_lpm is not None and win_lpm.prefix == "10.20.4.64/26" and win_lpm.next_hop == "10.0.0.9"
    print("  [PASS] Longest Prefix Match (/26) unconditionally superseded AD (120 > 110 > 1).")

    print("\n=== Testing Floating Static Preemption & Asymmetric Mask Incident ===")
    # Install primary eBGP /24 (AD 20) + identical-mask floating static /24 (AD 250)
    router.add_route(RIBEntry("172.16.50.0/24", "EBGP", "203.0.113.1", "eth0", admin_dist=20))
    router.add_route(RIBEntry("172.16.50.0/24", "FLOATING_STATIC", "10.9.9.1", "tun0", admin_dist=250))

    assert router.lookup_fib("172.16.50.10").protocol == "EBGP"
    # Primary eBGP fails -> Floating static takes over cleanly!
    router.remove_protocol_routes("172.16.50.0/24", "EBGP")
    assert router.lookup_fib("172.16.50.10").protocol == "FLOATING_STATIC"
    # Primary eBGP restores -> Preempts floating static cleanly!
    router.add_route(RIBEntry("172.16.50.0/24", "EBGP", "203.0.113.1", "eth0", admin_dist=20))
    assert router.lookup_fib("172.16.50.10").protocol == "EBGP"

    # Now reproduce asymmetric /25 floating mask bug -> hijacks AD 20 permanently!
    router.add_route(RIBEntry("172.16.50.0/25", "FLOATING_STATIC", "10.9.9.1", "tun0", admin_dist=250))
    assert router.lookup_fib("172.16.50.10").protocol == "FLOATING_STATIC"
    print("  [PASS] Floating static failover & asymmetric /25 LPM hijack verified.")

    print("\n=== Testing Distance Vector Count-to-Infinity Divergence ===")
    trace = simulate_count_to_infinity(rounds=6)
    # Every round inflates metric toward infinity monotonically!
    for rnd, cost_a, cost_b in trace:
        assert cost_b == cost_a + 1
    assert trace[-1][1] > trace[0][1] and trace[-1][2] == 14
    print(f"  [PASS] Count-to-Infinity divergence verified across 6 rounds: final costs {trace[-1][1:]}.")

    print("\nALL DAY 81 ROUTING CONCEPTS TESTS PASSED (100% SUCCESS)!")


if __name__ == "__main__":
    main()
