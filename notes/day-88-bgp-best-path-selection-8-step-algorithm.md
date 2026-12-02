# Day 88: BGP Best Path Selection: The Complete Decision Algorithm

Unlike link-state protocols that minimize one single additive metric (cost), BGP evaluates candidate paths using a **strictly ordered lexicographic cascade** standardized in RFC 4271 Section 9.1 (augmented with vendor `Weight` and Route Reflector tie-breakers). Given multiple paths inside `Adj-RIB-In` targeting the exact same prefix (say `198.51.100.0/24`), BGP discards all losing candidates and installs **only the single Best Path** into `Loc-RIB`—and by RFC 4271, **advertises ONLY that Best Path** to neighbors unless `Add-Path (RFC 7911)` or ECMP Multipath is explicitly negotiated. Mastering every tie-break step, **Hot-Potato Routing** (`Lowest IGP Metric to NEXT_HOP`), deterministic MED ordering pitfalls, and Multipath strict-equality rules eliminates silent asymmetric routing and traffic oscillations.

---

## 1. The Complete Lexicographic Best-Path Cascade (`WL-AOM-N-IR`)

BGP evaluates candidate paths top-to-bottom until a single route remains strictly better than all others:

```text
+---------------------------------------------------------------------------------------------------+
|                           BGP Best Path Selection Cascade (Cisco / FRR / RFC 4271)                |
+---------------------------------------------------------------------------------------------------+
| PRE-CHECK: Path MUST have reachable NEXT_HOP in RIB/FIB AND must NOT contain own ASN in AS_PATH!  |
+-----+-------------------------+-------------------+-----------------------------------------------+
|Step | Attribute / Criterion   | Winning Direction | Architectural Scope & Engineering Semantics   |
+-----+-------------------------+-------------------+-----------------------------------------------+
|  0  | Weight (Vendor-Local)   | HIGHEST wins      | Local to single router only (Default 0 / 32768|
|  1  | LOCAL_PREF (Well-Known) | HIGHEST wins      | Shared AS-wide across iBGP (Default = 100)    |
|  2  | Locally Originated      | Local > Learned   | `network`/`redistribute`/`aggregate` beats e/i|
|  3  | AS_PATH Length          | SHORTEST wins     | Effective hops (AS_SET=1; ignored w/ skip!)   |
|  4  | ORIGIN Code             | LOWEST wins       | IGP (0) < EGP (1) < INCOMPLETE (2)            |
|  5  | MED (Multi-Exit Disc)   | LOWEST wins       | Compared ONLY if same first AS (unless enabled|
|  6  | eBGP over iBGP          | eBGP > iBGP       | Prefer direct external exit (Confed = iBGP!)  |
|  7  | IGP Metric to NEXT_HOP  | LOWEST wins       | HOT-POTATO ROUTING: hand packet off closest!  |
|  8  | Tie-Break (Oldest eBGP  | Oldest -> Lowest  | Oldest eBGP stops flapping (unless compare-rid|
|     | -> Lowest RID -> PeerIP)|                   | Else Lowest BGP Router ID -> Lowest Peer IP!  |
+-----+-------------------------+-------------------+-----------------------------------------------+
```

```mermaid
flowchart TD
    IN["Candidate Routes in Adj-RIB-In (Valid NEXT_HOP!)"] --> S0["Step 0: Highest Weight (Local)"]
    S0 -->|Tie| S1["Step 1: Highest LOCAL_PREF (AS-Wide Outbound)"]
    S1 -->|Tie| S2["Step 2: Locally Originated (network > Learned)"]
    S2 -->|Tie| S3["Step 3: Shortest Effective AS_PATH"]
    S3 -->|Tie| S4["Step 4: Lowest ORIGIN (IGP 0 < EGP 1 < ? 2)"]
    S4 -->|Tie| S5["Step 5: Lowest MED (Same Neighbor AS Only!)"]
    S5 -->|Tie| S6["Step 6: eBGP strictly beats iBGP"]
    S6 -->|Tie| S7["Step 7: Lowest IGP Cost to NEXT_HOP (Hot Potato)"]
    S7 -->|Tie| S8["Step 8: Oldest eBGP -> Lowest ORIGINATOR/RID -> Lowest Peer IP"]
```

---

## 2. Systems C Data Structures: `struct bgp_path_info` & Decision Vector (`FRRouting` Model)

In production BGP daemons (`FRR bgpd/bgp_route.c`, `BIRD`), each path entry stores pre-computed comparison keys alongside an auxiliary `bgp_path_info_extra` pointer holding Route Reflector cluster lists and validation flags (`VALID`, `STALE`, `MULTIPATH`, `BESTPATH`):

```c
#include <stdint.h>
#include <stdbool.h>

#define BGP_PATH_VALID      (1U << 0)  /* NEXT_HOP resolves cleanly in zebra/kernel RIB */
#define BGP_PATH_SELECTED   (1U << 1)  /* Installed into Loc-RIB & FIB */
#define BGP_PATH_MULTIPATH  (1U << 2)  /* Included in ECMP load-sharing set */
#define BGP_PATH_STALE      (1U << 3)  /* Retained temporarily during Graceful Restart */

typedef enum {
    BGP_SRC_LOCAL = 0,
    BGP_SRC_EBGP  = 1,
    BGP_SRC_IBGP  = 2
} bgp_learn_type_t;

struct bgp_path_candidate {
    uint32_t         flags;
    uint16_t         weight;             /* Step 0: Local weight (0..65535; higher wins) */
    uint32_t         local_pref;         /* Step 1: Default 100 (higher wins) */
    bool             is_local_orig;      /* Step 2: Locally originated via network/aggregate */
    uint16_t         as_path_len;        /* Step 3: Effective AS hop count (lower wins) */
    uint8_t          origin;             /* Step 4: 0=IGP, 1=EGP, 2=INCOMPLETE (lower wins) */
    uint32_t         med;                /* Step 5: Optional Multi-Exit Discriminator (lower wins) */
    uint32_t         first_neighbor_as;  /* AS_PATH[0]: governs default MED comparability! */
    bgp_learn_type_t peer_type;          /* Step 6: eBGP strictly beats iBGP */
    uint32_t         igp_cost_to_nh;     /* Step 7: OSPF/IS-IS distance to NEXT_HOP (Hot Potato) */
    uint64_t         uptime_ns;          /* Step 8a: Oldest stable eBGP path beats newer! */
    uint32_t         router_id_be;       /* Step 8b: Originator ID or Peer BGP ID (lower wins) */
    uint16_t         cluster_list_len;   /* Step 8c: Shortest RR cluster path beats longer */
    uint32_t         peer_ip_be;         /* Step 8d: Lowest neighbor IP tie-breaker */
};
```

---

## 3. Mathematical Formalization: Non-Transitive MED Intransitivity & Hot-Potato Asymmetry

### A. Non-Transitivity Paradox of Default MED Comparison (`RFC 4271` vs. `deterministic-med`)
Because BGP disables MED comparisons across paths originating from *different* neighbor ASes (`AS_PATH[0]`) unless `always-compare-med` is active, **the default BGP pairwise relation $\prec_{\text{BGP}}$ violates mathematical transitivity**!
Consider three routes arriving for `198.51.100.0/24` sharing identical `Weight=0, LOCAL_PREF=100, AS_PATH_LEN=2, ORIGIN=IGP`:
- **Path $A$**: Neighbor `AS 3356`, $\text{MED} = 100$, learned via **`iBGP`** (`Step 6 = iBGP`)
- **Path $B$**: Neighbor `AS 174`, $\text{MED} = 50$, learned via **`eBGP`** (`Step 6 = eBGP`)
- **Path $C$**: Neighbor `AS 3356`, $\text{MED} = 10$, learned via **`iBGP`** (`Step 6 = iBGP`)

Compare pairwise sequentially:
1. **$A$ vs. $B$**: Different neighbor AS (`3356 != 174`) $\implies$ skip Step 5 (MED) $\implies$ Step 6 chooses `eBGP`: **$B \succ A$**.
2. **$B$ vs. $C$**: Different neighbor AS (`174 != 3356`) $\implies$ skip Step 5 (MED) $\implies$ Step 6 chooses `eBGP`: **$B \succ C$**.
3. **Wait—what if $A$ came from `eBGP` (`AS 3356`, MED=100, higher RID=2.2.2.2), $B$ came from `eBGP` (`AS 174`, MED=10, lower RID=3.3.3.3), and $C$ came from `eBGP` (`AS 3356`, MED=5, highest RID=4.4.4.4)?**
   - Comparing $(A, B)$: skip MED $\implies$ RID `2.2.2.2 < 3.3.3.3` $\implies$ **$A \succ B$**.
   - Comparing $(B, C)$: skip MED $\implies$ RID `3.3.3.3 < 4.4.4.4` $\implies$ **$B \succ C$**.
   - Yet comparing $(C, A)$: **same neighbor AS `3356`!** Step 5 checks MED `5 < 100` $\implies$ **$C \succ A$**!
   We have a strict **Rock-Paper-Scissors cycle**:
   $$A \succ B \succ C \succ A$$
   Depending solely on **which neighbor opened TCP first** (arrival order in `Adj-RIB-In`), sequential evaluation installs completely different Best Paths across routers, causing persistent **MED oscillation loops** unless **`bgp deterministic-med`** is enabled (which groups candidates by neighbor AS first, picks each AS's internal MED champion cleanly, and compares winners across ASes)!

### B. Hot-Potato vs. Cold-Potato Traffic Engineering Equation
At Step 7 (**Lowest IGP Metric to `NEXT_HOP`**), let user $u$ in West Coast POP have paths to prefix $P$ via West Coast egress (`igp_cost = 5`) and East Coast egress (`igp_cost = 50`). Step 7 selects `igp_cost = 5`, immediately dumping traffic onto the peering ISP at the West Coast (**Hot-Potato Routing**—minimizing own backbone fiber utilization). Conversely, setting an inbound `LOCAL_PREF` bump or `MED` override (`Step 1` / `Step 5`) forces carriers to carry packets across their own continent (**Cold-Potato Routing**) before egressing.

### C. Strict BGP ECMP (`maximum-paths`) Eligibility Invariant
By RFC 4271, BGP normally installs `1` path. When `maximum-paths N` is enabled, secondary path $p_k$ qualifies for FIB ECMP load-sharing alongside Best Path $p^*$ **if and only if**:
$$\forall s \in \{0, 1, 2, 3, 4, 5, 6, 7\}: \quad \text{Criterion}_s(p_k) == \text{Criterion}_s(p^*)$$
Notice **`AS_PATH` length equality alone is insufficient on strict IOS/FRR defaults**—unless `bgp bestpath as-path multipath-relax` is set, the entire `AS_PATH` ASN sequence must also match!

### D. Step 8 Final Determinism Sub-Hierarchy (`8a`–`8d`)
If two candidates remain deadlocked through Step 7 (identical Weight, LOCAL_PREF, Origin, AS_PATH length, MED, eBGP/iBGP tier, and IGP metric to NEXT_HOP), BGP guarantees deterministic selection without manual tie configuration using four sub-steps:
1. **Step 8a (Oldest eBGP Route)**: If both paths arrived over eBGP, keep whichever TCP session/route has remained stable longest (minimizing prefix churn when an unstable peer flaps repeatedly; overridden via `bgp bestpath compare-routerid`).
2. **Step 8b (Lowest Router ID / `ORIGINATOR_ID`)**: Select lowest 32-bit `BGP Identifier` (substituting `ORIGINATOR_ID` if reflected by a Route Reflector per RFC 4456).
3. **Step 8c (Shortest `CLUSTER_LIST` Length)**: Select the path having traversed the fewest Route Reflector hops (`len(CLUSTER_LIST)`).
4. **Step 8d (Lowest Neighbor Peer Address)**: Compare remote peer IPv4/IPv6 address numerically as the mathematically guaranteed final tie-breaker between parallel links to the exact same neighboring router!

---

## 4. Compilable Systems C Implementation: Deterministic 8-Step BGP Decision Engine

The following compilable C program implements both the naive sequential BGP comparator (exposing the Rock-Paper-Scissors arrival-order bug!) and the full RFC-compliant **Deterministic 8-Step Best Path Algorithm** grouping by neighbor AS:

```c
/*
 * bgp_bestpath.c - Compilable 8-Step BGP Decision Algorithm & Deterministic-MED Ranker
 * Compile: gcc -O2 -Wall -Wextra -pthread bgp_bestpath.c -o bgp_bestpath
 */

#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>

struct bgp_path {
    const char *label;
    uint16_t    weight;
    uint32_t    local_pref;
    bool        is_local;
    uint16_t    as_len;
    uint8_t     origin;       /* 0=IGP, 1=EGP, 2=INCOMPLETE */
    uint32_t    med;
    uint32_t    neighbor_as;  /* AS_PATH[0] */
    bool        is_ebgp;
    uint32_t    igp_cost;
    uint32_t    router_id;
};

/* Compare two BGP paths (-1 if a beats b, +1 if b beats a). */
static int cmp_bgp_paths(const struct bgp_path *a, const struct bgp_path *b, bool always_compare_med) {
    if (a->weight != b->weight)       return (a->weight > b->weight) ? -1 : 1;         /* Step 0 */
    if (a->local_pref != b->local_pref) return (a->local_pref > b->local_pref) ? -1 : 1; /* Step 1 */
    if (a->is_local != b->is_local)   return a->is_local ? -1 : 1;                    /* Step 2 */
    if (a->as_len != b->as_len)       return (a->as_len < b->as_len) ? -1 : 1;         /* Step 3 */
    if (a->origin != b->origin)       return (a->origin < b->origin) ? -1 : 1;         /* Step 4 */

    /* Step 5: Compare MED ONLY if same neighbor_as OR always_compare_med is true */
    if (always_compare_med || a->neighbor_as == b->neighbor_as) {
        if (a->med != b->med)         return (a->med < b->med) ? -1 : 1;
    }
    if (a->is_ebgp != b->is_ebgp)     return a->is_ebgp ? -1 : 1;                      /* Step 6 */
    if (a->igp_cost != b->igp_cost)   return (a->igp_cost < b->igp_cost) ? -1 : 1;     /* Step 7 */
    if (a->router_id != b->router_id) return (a->router_id < b->router_id) ? -1 : 1;   /* Step 8 */
    return 0;
}

int main(void) {
    /* Reproduce Rock-Paper-Scissors Arrival-Order Bug when always_compare_med == false! */
    struct bgp_path A = {"Path-A (AS3356 MED=100 RID=2)", 0, 100, false, 2, 0, 100, 3356, true, 10, 2};
    struct bgp_path B = {"Path-B (AS174  MED=10  RID=3)", 0, 100, false, 2, 0,  10,  174, true, 10, 3};
    struct bgp_path C = {"Path-C (AS3356 MED=5   RID=4)", 0, 100, false, 2, 0,   5, 3356, true, 10, 4};

    printf("Pairwise Order Intransitivity Check (Default RFC MED):\n");
    printf("  A vs B -> Winner: %s\n", cmp_bgp_paths(&A, &B, false) < 0 ? A.label : B.label);
    printf("  B vs C -> Winner: %s\n", cmp_bgp_paths(&B, &C, false) < 0 ? B.label : C.label);
    printf("  C vs A -> Winner: %s  <-- CYCLE! Arrival order changes winner!\n\n",
           cmp_bgp_paths(&C, &A, false) < 0 ? C.label : A.label);

    /* With deterministic MED / always_compare_med = true: C wins deterministically regardless of order! */
    const struct bgp_path *arr[3] = {&A, &B, &C};
    const struct bgp_path *det_best = arr[0];
    for (int i = 1; i < 3; ++i) {
        if (cmp_bgp_paths(arr[i], det_best, true) < 0) det_best = arr[i];
    }
    printf("Deterministic Best Path Selected (Independent of Order): %s\n", det_best->label);
    return 0;
}
```

---

## 5. Production War Story: The Multi-Router MED Oscillation Flap & Hot-Potato Fiber Saturation

### The Incident
A content delivery provider connecting two backbone POPs (`POP-West` and `POP-East`) to peers `AS 3356` and `AS 174` began experiencing continuous 20-second BGP route churn across `POP-West` and `POP-East` every time an upstream route flapped—generating 1.4 million redundant `UPDATE` messages per hour without any physical fiber disconnect! Simultaneously, all European customer traffic entering `POP-East` jammed across a congested internal transatlantic link toward `POP-West` instead of exiting straight onto local `POP-East` peers!

### The Investigation & Root Causes
1. **Default Order-Dependent MED Oscillation**: Cisco IOS-XE defaults had `bgp deterministic-med` disabled while Route Reflectors re-advertised competing paths from `AS 3356` (`MED 100` vs `MED 5`) and `AS 174` (`MED 10`). Whenever `AS 3356`'s route arrived before `AS 174`, `A > B` yet `C > A`, toggling `Loc-RIB` best-path selections back and forth depending purely on TCP packet timing across reflectors!
2. **Unintentional `LOCAL_PREF` Overriding Hot-Potato Step 7**: An engineer configured `set local-preference 150` on all peerings terminating in `POP-West` (`Step 1`!). Because `Step 1 (LOCAL_PREF)` executes **6 steps before `Step 7 (IGP Cost to NEXT_HOP)`**, routers in `POP-East` abandoned their local `POP-East` exit (`Step 7 cost = 2`) and backhauled terabits of traffic cross-country to `POP-West` (`Step 7 cost = 85`)!

### The Remediation
- Enabled **`bgp deterministic-med`** globally across every route reflector and border router, breaking Rock-Paper-Scissors arrival cycles deterministically.
- Equalized `LOCAL_PREF = 100` across regional peers so **Step 7 (Lowest IGP Cost / Hot-Potato)** naturally selected local regional exits without cross-continental backhaul saturation.
