# Day 84 Lab: OSPF Multi-Area ABR/ASBR, Totally Stubby & NSSA Engine

## 1. What Are We Building & Why Does It Matter?

Scaling OSPF across enterprise campuses requires splitting a flat network into a central **Backbone (`Area 0`)** surrounded by **Area Border Routers (ABRs)**. Real-world multi-area incidents happen when engineers break the Area 0 transit rule, push thousands of external routes into constrained remote branches instead of configuring **Totally Stubby Areas**, or overlook NSSA Type-7-to-Type-5 **Forwarding Address (FA)** filtering rules that silently drop redistributed routes across Area 0.

In this lab, we implement a Python Multi-Area OSPFv2 simulator supporting Area 0 Backbone enforcement, ABR Type 3 summarization, Totally Stubby pruning (`0.0.0.0/0` only), NSSA Type 7 $\to$ Type 5 translation with FA reachability validation, and RFC 2328's strict `O > O IA > E1 > E2` path preference engine.

---

## 2. Python Concepts for Beginners

### A. Ranking Heterogeneous Routes Using Tuple Precedence (`IntEnum`)

Instead of writing nested `if/elif` trees to enforce `O > O IA > E1 > E2` route selection, returning a sortable tuple `(tier_int, primary_metric, tie_breaker)` lets Python's built-in `min(routes, key=lambda r: r.rank_key())` pick the exact winner in one line!

```python
class RouteTier(IntEnum):
    INTRA_O = 1
    INTER_OIA = 2
    EXT_E1 = 3
    EXT_E2 = 4
```

### B. Multi-Level Dictionary Aggregations (`setdefault`)

When collecting candidate routes for the same CIDR prefix across Intra-Area (`O`), Inter-Area (`O IA`), and External (`E1`/`E2`) pools, `candidates.setdefault(prefix, []).append(...)` safely appends without `KeyError` checks.

### C. Validating Structural Constraints Explicitly with Exceptions

Enforcing network design invariants—such as throwing `RuntimeError` when an ABR bridges two non-backbone areas without touching Area 0, or when an ASBR attempts injection inside a Stub area—makes topological bugs immediately visible.

---

## 3. Step-by-Step Code Walkthrough

1. **`MultiAreaOSPFNetwork.create_area()` & `inject_external()`**:
   - Registers Backbone, Standard, Stub, Totally Stubby, and NSSA areas while blocking illegal Type 5 external redistribution inside Stub/Totally Stubby branches.

2. **`MultiAreaOSPFNetwork.run_abr_flooding()`**:
   - Verifies that every ABR maintains an active Area 0 attachment.
   - Summarizes non-backbone prefixes into Area 0 as Type 3 LSAs, translates NSSA Type 7 (`P-bit=1`) LSAs into Area 0 Type 5 LSAs (preserving `forwarding_addr`), and prunes Area 10 Totally Stubby tables down to `0.0.0.0/0`.

3. **`MultiAreaOSPFNetwork.resolve_router_table()`**:
   - Combines local `O`, `O IA`, and `E1`/`E2` candidates per prefix, suppresses Type 5 routes whose non-zero `forwarding_addr` is unreachable in the area LSDB, and breaks ties strictly via `O > O IA > E1 > E2`.

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-84/ospf_multi_area_abr_asbr_simulator.py
```

### Expected Output

```text
=== Testing Stub Guard & NSSA Type 7 -> Type 5 Translation ===
  [PASS] Totally Stubby blocked ASBR; ABR2 translated Type 7 -> Type 5 into Area 0.

=== Testing Totally Stubby Minimal LSDB vs Area 0 Forwarding Address Check ===
  [PASS] Totally Stubby minimal table & unreachable Forwarding Address suppression verified.

=== Testing Strict OSPF Section 16.4 Precedence (O > O IA > E1 > E2) ===
  [PASS] RFC 2328 Section 16.4 precedence (O > O IA > E1 > E2) verified.

ALL DAY 84 OSPF MULTI-AREA DESIGN TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `RuntimeError: Discontiguous Area 0 error`
- **Cause**: Calling `run_abr_flooding("abr", [10, 20])` without attaching Area `0`.
- **Fix**: Connect every ABR to Backbone Area `0` (or add a Virtual Link transit bridge over Area `10`).

### B. Missing Redistributed Routes (`198.51.100.0/24 not in rib_core`)
- **Cause**: A Type 5 LSA carried a non-zero `forwarding_addr` belonging to an unadvertised DMZ `/30` subnet filtered from Area 0 summaries.
- **Fix**: Advertise the `forwarding_addr` subnet into the NSSA/Area 0 summary ranges so ABRs and core routers can resolve next-hop reachability!

### C. Incorrect `E1` vs `E2` Ordering
- **Cause**: Comparing `external_seed` directly against `E1` total cost (`1 < 60`) without checking `RouteTier` first.
- **Fix**: Check `RouteTier.EXT_E1 (3) < RouteTier.EXT_E2 (4)` **first** so `E1` always beats `E2` per RFC 2328!

---

## 6. Beginner Exercises & Challenges

1. **Add CIDR Route Summarization (`area <id> range`) at ABRs**:
   Implement prefix aggregation inside `run_abr_flooding()` so four contiguous `/24` subnets in Area 20 (`10.20.0.0/24 .. 10.20.3.0/24`) collapse into a single Area 0 Type 3 `10.20.0.0/22` Summary LSA using the worst-case component metric.

2. **Simulate Emergency Virtual Link Repair**:
   Create an `add_virtual_link(abr_from, abr_to, transit_area)` bridge allowing a disconnected Area 0 island to pass Area 0 LSAs across transit Area 50 cleanly.

3. **Compare NSSA Type 7 Translator Election When Dual ABRs Exist**:
   Attach two ABRs (`ABR-A` `2.2.2.2` and `ABR-B` `9.9.9.9`) to NSSA Area 20 and automatically grant Type 7 $\to$ Type 5 translation exclusively to the highest Router ID (`9.9.9.9`) to prevent duplicate Type 5 floods!
