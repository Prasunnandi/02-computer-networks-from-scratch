# Day 88 Lab: BGP 8-Step Best Path Algorithm & Deterministic-MED Engine

## 1. What Are We Building & Why Does It Matter?

When a core router holds multiple BGP paths to the same internet destination, it selects **one single Best Path** by evaluating an immutable lexicographic cascade (`Weight` $\to$ `LOCAL_PREF` $\to$ Local Origin $\to$ `AS_PATH` Length $\to$ `ORIGIN` $\to$ `MED` $\to$ `eBGP > iBGP` $\to$ IGP Cost to `NEXT_HOP` $\to$ Tie-Breakers). Remarkably, two subtle flaws trip up production networks daily:
1. Default RFC `MED` comparison only compares routes from the *same* neighbor AS—creating non-transitive Rock-Paper-Scissors cycles where TCP arrival order swaps the Best Path!
2. Placing `LOCAL_PREF` overrides casually on regional ingress peers (`Step 1`) overrides `Step 7` (**Hot-Potato Routing**), dragging traffic cross-country unnecessarily.

In this lab, we implement the full BGP decision tree in Python, reproduce the arrival-order MED cycle paradox cleanly, solve it via `bgp deterministic-med`, verify Hot-Potato Step 7 tie-breaking, and build an ECMP `maximum-paths` filter.

---

## 2. Python Concepts for Beginners

### A. Pre-Filtering Unreachable Paths Before Ranking

Before comparing `Weight` or `LOCAL_PREF`, a BGP daemon removes any candidate whose `next_hop` fails IGP/RIB resolution. A clean list comprehension `[p for p in paths if p.next_hop in reachable]` guarantees dead gateways never enter Step 0.

### B. Grouping Candidates by First Neighbor ASN (`by_as`)

To implement `bgp deterministic-med`, we partition candidate routes into buckets keyed by `p.neighbor_as` (`AS_PATH[0]`), select one internal winner per bucket (so MED comparisons happen strictly inside identical ASes), and run a final tournament across AS champions—yielding a result 100% independent of list input order!

### C. Negative / Positive Custom Comparator Functions

Returning `-1` (`a` wins), `+1` (`b` wins), or `0` (tie) mirrors C `qsort` / kernel comparison semantics cleanly across Steps 0–8.

---

## 3. Step-by-Step Code Walkthrough

1. **`compare_two_paths()`**:
   - Evaluates the exact cascade top-to-bottom: Weight (`>`), `LOCAL_PREF` (`>`), Local Origin (`True`), `AS_PATH` Length (`<`), `ORIGIN` (`<`), `MED` (`<` only when `neighbor_as` matches unless `always_compare_med=True`), `eBGP > iBGP`, IGP Cost to `NEXT_HOP` (`<`), Oldest eBGP (`>`), Lowest `router_id` (`<`), Lowest `peer_ip` (`<`).

2. **`BGPBestPathEngine.select_naive_sequential()`**:
   - Compares paths sequentially in list order, demonstrating mathematically how list `[A, B, C]` selects a *different* Best Path than `[B, C, A]` under non-transitive MED!

3. **`BGPBestPathEngine.select_deterministic_med()`**:
   - Eliminates the cycle completely by electing each neighbor AS's MED champion first, selecting `B-AS174-MED10` identically across every permutation.

4. **`select_ecmp_multipath()`**:
   - Retains secondary routes tying Steps 0–7 strictly up to `max_paths = 4`, excluding `East-POP` (`igp_cost=85`) while balancing across both `igp_cost=5` West exits.

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-88/bgp_best_path_8_step_decision_engine.py
```

### Expected Output

```text
=== Testing Strict 8-Step Precedence Cascade ===
  [PASS] Step 0 (Weight) > Step 1 (LOCAL_PREF) > Step 3 (AS_PATH length) verified.

=== Testing Unreachable NEXT_HOP Pre-Filter ===
  [PASS] Unreachable NEXT_HOP disqualified cleanly despite Weight=65000.

=== Testing Rock-Paper-Scissors Arrival-Order MED Intransitivity vs Deterministic-MED ===
  [PASS] Naive flip (C-AS3356-MED5 vs A-AS3356-MED100) cured by Deterministic-MED (B-AS174-MED10).

=== Testing Step 7 Hot-Potato Routing & Strict ECMP Multipath ===
  [PASS] Step 7 Hot-Potato picked IGP cost 5; ECMP installed 2 equal-cost West exits.

ALL DAY 88 BGP 8-STEP DECISION ALGORITHM TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `ValueError: No valid reachable candidates`
- **Cause**: All candidate paths had `next_hop` IPs missing from `reachable_next_hops`.
- **Fix**: Ensure eBGP neighbors' WAN links or iBGP `next-hop-self` loopback IPs exist in the internal IGP table.

### B. `IndexError` Accessing `as_path[0]` on Locally Originated Routes
- **Cause**: Reading `as_path[0]` directly when `is_local_orig == True` (locally originated routes have empty `as_path = []`).
- **Fix**: Guard cleanly inside the property getter (`self.as_path[0] if self.as_path else 0`).

### C. Accidental Multipath Eligibility Across Different `AS_PATH` Sequences
- **Cause**: Enabling ECMP whenever two paths have the same *length* (`len == 2`) rather than identical AS lists (`[3356, 15169]` vs `[174, 15169]`).
- **Fix**: Check `p.as_path == best.as_path` by default, allowing divergence only when `as_path_relax=True`.

---

## 6. Beginner Exercises & Challenges

1. **Add BGP Cost Community (Step 7.5 Pre-Tiebreak) & `ORIGINATOR_ID` / `CLUSTER_LIST` Tie-Breakers**:
   Extend `BGPCandidatePath` with optional Route Reflector fields (`originator_id`, `cluster_list`) evaluated strictly before `peer_ip` in Step 8.

2. **Test `always-compare-med` vs `deterministic-med` Differences**:
   Write a test comparing `[A, B, C]` under `always_compare_med=True` vs `deterministic_med` and inspect why ISPs disagree on which path wins when comparing `AS 174` MEDs directly against `AS 3356` MEDs!

3. **Benchmark `Add-Path (RFC 7911)` Path-ID Export**:
   Modify the engine to export top-$K$ best distinct next-hop paths tagged with unique 32-bit `path_id` tokens instead of discarding runner-up routes before iBGP advertisement.
