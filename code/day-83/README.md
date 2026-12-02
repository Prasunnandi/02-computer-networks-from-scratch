# Day 83 Lab: OSPFv2 LSDB, Non-Preemptive DR & ECMP Dijkstra SPF

## 1. What Are We Building & Why Does It Matter?

**OSPFv2 (RFC 2328)** solves Distance Vector's routing-by-rumor blindness by synchronizing a complete Link-State Database (LSDB) across every router in an area and running **Dijkstra's Shortest Path First (SPF)** algorithm independently. Yet real-world OSPF deployments routinely break when interface MTUs mismatch during `EXSTART` negotiation, when legacy `100 Mbps` reference bandwidth causes `1G` and `10G` trunks to tie at `cost=1`, or when engineers misunderstand non-preemptive Designated Router (DR) elections.

In this lab, we implement authentic OSPFv2 internals in pure Python: computing RFC 2328 Fletcher-16 LSA checksums (`c0 == 0` and `c1 == 0 mod 255`), validating the `INIT -> 2-WAY -> EXSTART -> FULL` state machine, modeling non-preemptive DR/BDR failover, and executing Equal-Cost Multi-Path (ECMP) Dijkstra SPF over a diamond graph.

---

## 2. Python Concepts for Beginners

### A. Min-Heap Priority Queues with `heapq`

Dijkstra's algorithm always expands the unvisited node with minimum cumulative cost. Python's standard `heapq` pops `(cost, router_id)` tuples in $\mathcal{O}(\log V)$ time:

```python
import heapq

pq = [(0, "1.1.1.1")]
cost, node = heapq.heappop(pq)
```

### B. Tuple-Based IPv4 Router-ID Sorting

When breaking DR election ties by highest Router ID (`"10.0.0.1"` vs `"2.2.2.2"`), alphabetical string comparison fails (`"2"` > `"10"`!). Splitting `"10.0.0.1".split(".")` into an integer tuple `(10, 0, 0, 1)` compares IP addresses accurately.

### C. Combining Equal-Cost Next Hops Using Python `set`

When two equal-cost paths converge at destination `"4.4.4.4"` (cost `15` via `"2.2.2.2"` and cost `15` via `"3.3.3.3"`), storing next-hops in a Python `set` deduplicates ECMP routes cleanly (`next_hops["4.4.4.4"].update(nhs_via_u)`).

---

## 3. Step-by-Step Code Walkthrough

1. **`ospf_fletcher16()` & `RouterLSA`**:
   - Packs a 20-byte LSA Common Header + link records and solves the modulo-255 Fletcher-16 checksum skipping the mutable `ls_age` field (`bytes[0..1]`), guaranteeing both running sums `c0` and `c1` equal `0 mod 255` upon verification.

2. **`elect_dr_bdr()`**:
   - Excludes priority-0 `DROTHER` routers, sorts candidates by `(priority, numeric_rid)` descending, and strictly preserves incumbent DR/BDR even if a higher-priority router boots later.

3. **`OSPFNeighborFSM.negotiate_adjacency()`**:
   - Reproduces the classic `MTU 1500 != MTU 9000` `EXSTART` adjacency stall before advancing cleanly to `FULL`.

4. **`OSPFAreaLSDB.run_dijkstra_spf()`**:
   - Traverses Type 1 Router-LSAs and Stub networks (`10.40.0.0`), merging equal-cost paths into ECMP next-hop lists (`["2.2.2.2", "3.3.3.3"]`).

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-83/ospfv2_lsa_database_and_dijkstra_spf.py
```

### Expected Output

```text
=== Testing Reference Bandwidth Cost Discrimination ===
  [PASS] Reference-bandwidth tuning cleanly distinguishes 1G (100) vs 10G (10).

=== Testing Fletcher-16 LSA Checksum & Non-Preemptive DR Election ===
  [PASS] Fletcher-16 checksum mod-255 invariant & non-preemptive DR promotion verified.

=== Testing OSPF Adjacency FSM & MTU EXSTART Stall ===
  [PASS] EXSTART MTU mismatch trapped; FULL reached once MTUs aligned.

=== Testing ECMP Dijkstra SPF Graph Convergence ===
  [PASS] ECMP Dijkstra SPF converged cleanly with dual equal-cost paths [2.2.2.2, 3.3.3.3].

ALL DAY 83 OSPF DIJKSTRA SPF & LSA TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. String Comparison Trap in Router-ID Sorting
- **Cause**: Writing `max(["10.0.0.1", "9.9.9.9"])` compares ASCII `"9" > "1"` rather than `10 > 9`.
- **Fix**: Parse IP strings into integer tuples (`tuple(int(x) for x in rid.split("."))`) or use `ipaddress.IPv4Address`.

### B. `c0 != 0` Failure in Fletcher-16 Verification
- **Cause**: Including the first 2 bytes (`ls_age`) in the Fletcher-16 checksum loop.
- **Fix**: Slice strictly from byte index `2` (`lsa_bytes[2:]`) because routers increment `ls_age` continuously while holding LSAs in the LSDB!

### C. Stale Duplicate Entries in Priority Queue
- **Cause**: Processing outdated higher-cost tuples popped from `heapq` after a better path already settled node `u`.
- **Fix**: Keep the early return guard `if d > dist[u]: continue`.

---

## 6. Beginner Exercises & Challenges

1. **Add Type 2 Network-LSA Modeling Broadcast Segments**:
   Represent multi-access Ethernet segments via explicit pseudo-node vertices (`DR_IP`) with cost `c(router -> transit) = interface_cost` and `c(transit -> router) = 0`.

2. **Simulate LSA MaxAge (3600s) Premature Flushing**:
   Add an `ls_age` increment tick to `OSPFAreaLSDB` that removes expired `3600`-second LSAs and automatically triggers a fresh `run_dijkstra_spf()` failover.

3. **Benchmark Incremental SPF vs Full SPF**:
   Generate a 100-node scale-free graph and measure how many fewer vertices get relaxed when updating only one stub leaf (`link_type = 3`) vs modifying a core link (`link_type = 1`).
