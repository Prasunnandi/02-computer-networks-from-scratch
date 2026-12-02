# Day 81 Lab: Layer-3 RIB/FIB Longest Prefix Match, AD & Distance Vector Router

## 1. What Are We Building & Why Does It Matter?

Inside every enterprise router and the Linux kernel lies a crucial boundary: the **Control Plane (RIB)** collects competing routes from Static configurations, RIP, OSPF, IS-IS, and BGP, while the **Data Plane (FIB)** executes nanosecond **Longest Prefix Match (LPM)** lookups on every arriving IP packet. Misunderstanding the exact precedence between LPM and **Administrative Distance (AD)** leads to real production outages where backup VPN tunnels permanently hijack primary fiber links—and unguarded Distance Vector updates spiral into **Count-to-Infinity** routing loops.

In this lab, we implement a Python Layer-3 routing engine with multi-protocol RIB arbitration, bitwise CIDR LPM lookup, floating static preemption testing, and an unguarded Distance Vector simulator reproducing Count-to-Infinity divergence.

---

## 2. Python Concepts for Beginners

### A. Bitwise Masking Over 32-Bit Integers Using `ipaddress`

Converting IPv4 addresses into plain 32-bit integers via `int(ipaddress.IPv4Address(...))` makes prefix inclusion checks fast and transparent:

```python
import ipaddress

net = ipaddress.IPv4Network("10.20.4.64/26", strict=False)
dst = int(ipaddress.IPv4Address("10.20.4.77"))

if (dst & int(net.netmask)) == int(net.network_address):
    print("Destination falls inside /26 subnet!")
```

### B. Multi-Key Tuple Sorting for TIE-Breaking

When two protocols advertise the exact same `/24` prefix, we pick the minimum `(admin_dist, metric)` tuple. Python compares tuples element-by-element automatically:

```python
if (new.admin_dist, new.metric) < (curr.admin_dist, curr.metric):
    best = new
```

### C. Descending Sort Ordering in FIB Tables

Sorting `self.fib` by descending prefix length (`reverse=True`) places `/32` host routes first, `/26` subnets next, and the `0.0.0.0/0` default route strictly last.

---

## 3. Step-by-Step Code Walkthrough

1. **`RIBEntry` & `Layer3Router.compile_fib()`**:
   - Collects routes tagged with `admin_dist` (Static=1, eBGP=20, OSPF=110, RIP=120, Floating Static=250).
   - Arbitrates identical CIDR strings strictly by lowest `(admin_dist, metric)` before compiling the active FIB list.

2. **`Layer3Router.lookup_fib()`**:
   - Evaluates `(dst_int & mask_int) == (net_int & mask_int)` across FIB entries, selecting whichever matching route has the largest prefix length—confirming how a `/26` RIP route (`AD=120`) beats a `/0` Static route (`AD=1`).

3. **Floating Static & Asymmetric Mask Test**:
   - Simulates `eBGP` failing over to a `/24` `AD=250` backup tunnel and restoring cleanly—then proves how changing the backup route to `/25` permanently hijacks primary traffic.

4. **`NaiveDVNode` & `simulate_count_to_infinity()`**:
   - Reproduces the classic 2-node Bellman-Ford rumor loop (`A <-> B`) after direct subnet `10.99.0.0/24` drops, inflating hop counts monotonically round after round (`2 -> 4 -> 6 -> ... -> 14`).

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-81/static_and_distance_vector_router.py
```

### Expected Output

```text
=== Testing Administrative Distance vs Longest Prefix Match (LPM) ===
  [PASS] Same /24 prefix selected OSPF (AD 110) over RIP (AD 120).
  [PASS] Longest Prefix Match (/26) unconditionally superseded AD (120 > 110 > 1).

=== Testing Floating Static Preemption & Asymmetric Mask Incident ===
  [PASS] Floating static failover & asymmetric /25 LPM hijack verified.

=== Testing Distance Vector Count-to-Infinity Divergence ===
  [PASS] Count-to-Infinity divergence verified across 6 rounds: final costs (13, 14).

ALL DAY 81 ROUTING CONCEPTS TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `ipaddress.NetmaskValueError` or `ValueError` on Host Bits Set
- **Cause**: Passing an unmasked IP like `"10.20.4.77/24"` into `IPv4Network` without `strict=False`.
- **Fix**: Pass `strict=False` when parsing potentially unaligned prefixes so `ipaddress` clears host bits automatically.

### B. `AttributeError: 'NoneType' object has no attribute 'protocol'`
- **Cause**: Calling `.protocol` directly on `lookup_fib()` output when no route (not even `0.0.0.0/0`) matched.
- **Fix**: Check `winner is not None` (or return explicit ICMP Network Unreachable drop response) when no default route exists.

### C. Wrong Tie-Breaker Precedence Between AD and Metric
- **Cause**: Checking `metric` before `admin_dist` when comparing RIP (`metric=2`, `AD=120`) vs OSPF (`metric=20`, `AD=110`).
- **Fix**: Never compare metrics across distinct protocols (`hop count != OSPF bandwidth cost`); compare `admin_dist` **first**!

---

## 6. Beginner Exercises & Challenges

1. **Equal-Cost Multi-Path (ECMP) Support**:
   Modify `compile_fib()` to store a *list* of winning `RIBEntry` instances whenever two routes from the same protocol tie on both `admin_dist` and `metric`, and hash `(src_ip, dst_ip)` modulo `len(paths)` during packet lookup.

2. **Compressed Binary Radix Trie (`fib_trie`)**:
   Replace the linear FIB scan in `lookup_fib()` with an explicit 32-level binary Trie so LPM executes in worst-case $\mathcal{O}(32)$ bit tests regardless of having 1,000,000 routes!

3. **Recursive Next-Hop Resolution**:
   Allow `RIBEntry` to point `next_hop="10.5.5.5"` (an indirect BGP router rather than an attached subnet) and recursively run `lookup_fib("10.5.5.5")` to resolve the actual egress interface `eth0`.
