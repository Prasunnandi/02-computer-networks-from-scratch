# Day 84: OSPF Multi-Area Design: Area 0 Backbone, ABRs & ASBRs

Running a single flat OSPF Area across 500 routers turns every minor interface flap into an area-wide LSA flood and full Dijkstra SPF recalculation storm, exhausting router CPUs and flooding WAN links. OSPF solves horizontal scaling via **Two-Level Hierarchical Area Design**: a mandatory central **Backbone Area `0.0.0.0` (Area 0)** surrounded by spoke non-backbone areas connected exclusively through **Area Border Routers (ABRs)**. Combined with **Autonomous System Boundary Routers (ASBRs)** redistributing external BGP/Static routes (`Type 5` External LSAs with `E1` vs `E2` cost models), **Type 3 Summary LSAs**, **Stub / Totally Stubby / NSSA** edge pruning, and strict **Area 0 Transit Rules**, OSPF builds loop-free scalable campuses without full topological graph exposure across area boundaries.

---

## 1. Hierarchical Multi-Area Topology & Area Types

Every non-backbone area MUST connect directly to Area 0 (or be bridged via an emergency GRE/Virtual Link). **An ABR never floods Type 1 or Type 2 LSAs across an area border!** Instead, each ABR runs an independent Dijkstra SPF per attached area and injects **Type 3 Summary LSAs** (`Prefix + Metric`) into adjacent areas—making inter-area routing conceptually **Distance Vector** between areas anchored around a loop-free star centered on Area 0:

```text
+---------------------------------------------------------------------------------------------------+
|                           OSPF Hierarchical Two-Level Area Architecture                           |
+---------------------------------------------------------------------------------------------------+
| [Area 10: Branch Stub] <---> (ABR-1) <===> [Area 0: Backbone Core] <===> (ABR-2) <---> [Area 20]  |
|  Type 1, Type 2 LSAs         Runs 2 LSDBs   Type 1, Type 2, Type 3,      Runs 2 LSDBs    NSSA     |
|  Type 3 Default 0.0.0.0/0    Converts 1->3  Type 4 (ASBR), Type 5 (Ext)  Injects T7->T5   + ASBR  |
+---------------------------------------------------------------------------------------------------+
```

```mermaid
flowchart LR
    EXT["External BGP / Static Routes"] -->|"Redistribute"| ASBR["ASBR (Area 20 - NSSA)"]
    ASBR -->|"Originates Type 7 LSA (within NSSA)"| ABR2["ABR-2 (Translates Type 7 -> Type 5!)"]
    ABR2 -->|"Floods Type 5 (Ext) + Type 4 (ASBR Reach)"| A0["Backbone Area 0.0.0.0"]
    A0 -->|"Floods Type 3 Summaries Only"| ABR1["ABR-1 (Area 10 Stub)"]
    ABR1 -->|"Suppresses Type 3/4/5 -> Injects Default 0.0.0.0/0!"| STUB["Totally Stubby Area 10 Branch"]
```

### Summary of Area Protection Types & Allowed LSAs

| Area Classification | Type 1 & 2 | Type 3 (Inter-Area) | Type 4 & 5 (External) | Type 7 (NSSA Ext) | Typical Enterprise Role |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Backbone (`Area 0`)** | Yes | Yes | **Yes** | No | Core Datacenter / Spine Transit |
| **Standard Non-Backbone** | Yes | Yes | Yes | No | Large Regional Campus |
| **Stub Area** | Yes | Yes | **Blocked** (Default Type 3) | No | Branch Offices w/o External Redist |
| **Totally Stubby Area** | Yes | **Blocked** (Except Default `0/0`) | **Blocked** | No | Small Remote Spokes (Smallest LSDB!) |
| **NSSA (`Type 7 -> 5`)** | Yes | Yes | **Blocked** | **Yes** | Branch w/ Local Backup ISP ASBR! |

---

## 2. Multi-Area OSPF C Data Structures (RFC 2328 & RFC 3101)

### A. Type 3 Summary LSA, Type 5 AS-External LSA & Forwarding Address

Notice that **Type 3 Summary LSAs** (`ls_type = 3`) and **Type 5 AS-External LSAs** (`ls_type = 5`) do NOT describe router-to-router graph links—they advertise CIDR prefixes anchored behind an ABR or ASBR (`external_flag_e` selects between `E2` constant metric vs `E1` additive path metric!):

```c
#include <stdint.h>

/* 28-Byte OSPF Type 3 Summary-LSA (OR Type 4 ASBR-Summary-LSA) after 20B Header */
struct ospf_summary_lsa_body {
    uint32_t network_mask;   /* Subnet mask (0.0.0.0 for Type 4 ASBR-Summary!) */
    uint8_t  reserved_zero;  /* TOS = 0 */
    uint8_t  metric[3];      /* 24-bit Big-Endian cost from ABR to Target / ASBR */
} __attribute__((packed));

/* 16-Byte Base Body for OSPF Type 5 AS-External-LSA (RFC 2328) & Type 7 NSSA (RFC 3101) */
struct ospf_external_lsa_body {
    uint32_t network_mask;   /* External destination subnet mask */
    uint8_t  flags_tos;      /* Bit 7 (0x80): E-bit! 0 = Metric Type 1 (E1), 1 = Type 2 (E2)
                              * Bits 0..6: TOS (0) */
    uint8_t  metric[3];      /* 24-bit redistributed external metric (Default E2 = 20) */
    uint32_t forwarding_addr;/* CRITICAL: 0.0.0.0 -> route via ASBR; Non-zero -> bypass ASBR! */
    uint32_t ext_route_tag;  /* Arbitrary 32-bit administrative policy tag (e.g. BGP ASN) */
} __attribute__((packed));

/* Router Role Bitmask inside Type 1 Router-LSA Flags Byte */
#define OSPF_ROUTER_FLAG_B  (1U << 0)  /* Bit B: Router is an ABR attached to >1 area */
#define OSPF_ROUTER_FLAG_E  (1U << 1)  /* Bit E: Router is an ASBR (redistribution active) */
#define OSPF_ROUTER_FLAG_V  (1U << 2)  /* Bit V: Virtual Link endpoint */
```

---

## 3. Mathematical Formalization: Loop Prevention, Route Preference Hierarchy & `E1` vs `E2` Cost

### A. Strict OSPF Path Selection Precedence (RFC 2328 Section 16.4)
Regardless of lower numeric cost, OSPF strictly selects winning routes for identical destination prefixes using the immutable 4-tier hierarchy:
$$\text{Intra-Area } (O) \;\succ\; \text{Inter-Area } (O\text{ IA}) \;\succ\; \text{External Type 1 } (O\text{ E1}) \;\succ\; \text{External Type 2 } (O\text{ E2})$$
Thus, an **Intra-Area (`O`)** path of cost `5,000` inside Area 1 always strictly beats an **Inter-Area (`O IA`)** path of cost `10` learned through an ABR!

### B. External Metric Calculation: Type `E1` vs. Type `E2`
Let $C_{\text{ext}}$ denote the external seed metric injected by an ASBR (typically $20$), and let $d(r, \text{ASBR})$ be the internal shortest OSPF cost from router $r$ to the ASBR (or its non-zero **Forwarding Address**):
- **External Type 2 (`E2`, RFC default)**: Ignores internal IGP path distance unless multiple ASBRs tie!
  $$\text{Metric}_{E2}(r) = \big(C_{\text{ext}}, \;\; d(r, \text{ASBR})\big) \quad \text{(Lexicographic tuple!)}$$
- **External Type 1 (`E1`)**: Adds internal link cost directly to external cost:
  $$\text{Metric}_{E1}(r) = C_{\text{ext}} + d(r, \text{ASBR})$$
  Whenever two redundant ASBRs inject the same external cloud prefix (`0.0.0.0/0` dual-ISP egress), `E1` ensures hosts cleanly choose the *closest* ASBR rather than tying blindly on fixed $C_{\text{ext}} = 20$!

### C. Why Every Non-Backbone Area MUST Traverse Area 0 (Loop Freedom Theorem)
Suppose Area 1 (`A1`) connects directly to Area 2 (`A2`) via `ABR_bad` **without** Area 0. Since Type 3 summaries hide topology behind ABRs, `ABR_bad` converting `A1 -> A2 -> A1` summaries lacks an AS-Path loop vector (`Distance Vector` horizon problem!). To preserve strict **Directed Acyclic Tree** topology across areas, RFC 2328 enforces two mandatory split-horizon axioms on every ABR:
1. An ABR may inject Type 3 Summary LSAs **from Area 0 into non-backbone areas**, and **from non-backbone areas into Area 0**.
2. An ABR **MUST NEVER accept Type 3 Summary LSAs learned from a non-backbone area** for routing back across Area 0! If an ABR has an *active UP adjacency* in Area 0, it ignores non-backbone Type 3 LSAs completely when selecting paths across areas—preventing multi-area counting-to-infinity!

### D. ABR Route Summarization (`area range`) & Mandatory `Null0` Discard Loops Prevention
When an ABR summarizes $k$ contiguous component subnets $P_1, \dots, P_k$ (e.g., `10.10.0.0/24 .. 10.10.3.0/24`) into a single Type 3 aggregate prefix $A$ (`10.10.0.0/22` via `area 10 range 10.10.0.0 255.255.252.0`):
1. **Metric Selection (RFC 2328)**: $A$ is advertised into Area 0 whenever at least one component $P_i$ is alive inside Area 10, carrying metric $\min_{i} \text{cost}(P_i)$ in legacy RFC 1583 or $\max_{i} \text{cost}(P_i)$ in modern RFC 2328 to avoid hiding path degradation.
2. **Mandatory `Null0` Blackhole Sink Rule**: If component `10.10.3.0/24` does not exist yet on Area 10, packets targeting `10.10.3.50` match the aggregate `10.10.0.0/22` toward the ABR, and if the ABR only has a `0.0.0.0/0` default route back into Area 0, packets ping-pong endlessly (`ABR -> Core -> ABR`)! Installing an automatic local **discard route `10.10.0.0/22 -> Null0` (`AD = 110`)** on the ABR breaks this LPM forwarding loop cleanly at wire speed!

### E. Linux / FRRouting Multi-Area & Virtual Link Commands
```bash
# Configure ABR summarizing Area 10 and securing Virtual Link across Transit Area 50
vtysh -c "configure terminal" \
      -c "router ospf" \
      -c "ospf router-id 1.1.1.1" \
      -c "area 10 stub no-summary" \
      -c "area 10 range 10.10.0.0/22" \
      -c "area 50 virtual-link 2.2.2.2"
```

---

## 4. Compilable Systems C Implementation: OSPF Multi-Area Path Ranker & Type 3/5 Cost Evaluator

The following compilable C program compares overlapping candidate OSPF routes across Intra-Area (`O`), Inter-Area (`O IA`), External `E1`, and External `E2` categories, enforcing RFC 2328's strict preference order and computing `(E2_seed, internal_cost)` tie-breaking:

```c
/*
 * ospf_multiarea_ranker.c - RFC 2328 Section 16.4 Multi-Area Route Comparator
 * Compile: gcc -O2 -Wall -Wextra -pthread ospf_multiarea_ranker.c -o ospf_multiarea_ranker
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef enum {
    OSPF_PATH_INTRA_O    = 1, /* Lowest enum value = HIGHEST preference! */
    OSPF_PATH_INTER_OIA  = 2,
    OSPF_PATH_EXT_E1     = 3,
    OSPF_PATH_EXT_E2     = 4
} ospf_path_tier_t;

struct ospf_candidate_route {
    const char      *prefix;
    const char      *via_router;
    ospf_path_tier_t tier;
    uint32_t         internal_igp_cost;
    uint32_t         external_seed_cost;
};

static int compare_ospf_routes(const struct ospf_candidate_route *a,
                               const struct ospf_candidate_route *b) {
    /* 1. Strict Tier Hierarchy: O > O IA > E1 > E2 */
    if (a->tier != b->tier) {
        return (a->tier < b->tier) ? -1 : 1;
    }
    /* 2. Within same tier, compute effective metric */
    if (a->tier == OSPF_PATH_EXT_E2) {
        if (a->external_seed_cost != b->external_seed_cost) {
            return (a->external_seed_cost < b->external_seed_cost) ? -1 : 1;
        }
        /* E2 Tie-breaker: internal cost to ASBR (Type 4 / Type 1)! */
        if (a->internal_igp_cost != b->internal_igp_cost) {
            return (a->internal_igp_cost < b->internal_igp_cost) ? -1 : 1;
        }
        return 0;
    }
    uint32_t cost_a = a->internal_igp_cost + (a->tier == OSPF_PATH_EXT_E1 ? a->external_seed_cost : 0);
    uint32_t cost_b = b->internal_igp_cost + (b->tier == OSPF_PATH_EXT_E1 ? b->external_seed_cost : 0);
    if (cost_a != cost_b) return (cost_a < cost_b) ? -1 : 1;
    return 0;
}

int main(void) {
    struct ospf_candidate_route candidates[] = {
        {"10.88.0.0/16", "ASBR-West (E2)", OSPF_PATH_EXT_E2,   15, 10},
        {"10.88.0.0/16", "ASBR-East (E1)", OSPF_PATH_EXT_E1,   80, 20},
        {"10.88.0.0/16", "ABR-Core (O IA)",OSPF_PATH_INTER_OIA, 500, 0},
        {"10.88.0.0/16", "DirectArea (O)", OSPF_PATH_INTRA_O,  999, 0}
    };

    const struct ospf_candidate_route *best = &candidates[0];
    for (size_t i = 1; i < 4; ++i) {
        if (compare_ospf_routes(&candidates[i], best) < 0) {
            best = &candidates[i];
        }
    }

    printf("OSPF Route Selection for 10.88.0.0/16 (4 Competing Candidates):\n");
    printf("  Winner: %-18s | Tier=%d | Internal=%u | ExtSeed=%u\n",
           best->via_router, best->tier, best->internal_igp_cost, best->external_seed_cost);
    printf("  (Note: Intra-Area cost 999 beat Inter-Area 500, E1 100, and E2 10!)\n");
    return 0;
}
```

---

## 5. Production War Story: The Discontiguous Area 0 Partition & NSSA Type-7 Forwarding Address Blackhole

### The Incident
Following a corporate merger, a network engineering team connected two acquisitions' OSPF backbones together across a leased Metro-Ethernet transit segment placed inside **Area 50** (creating `Area 0 (Company A) -- Area 50 -- Area 0 (Company B)`!). Immediately:
1. Subnets inside Company B were visible in Company A's LSDB Type 3 Summary tables, **yet 100% unreachable via data plane**, throwing asymmetric loops!
2. Meanwhile, an NSSA branch edge router (`ASBR-Branch`) injecting `0.0.0.0/0` into an NSSA area translated its `Type 7` LSA to `Type 5` at the ABR—yet routers across Area 0 **dropped all traffic destined to `ASBR-Branch`'s external route**!

### The Investigation & Root Causes
1. **The Split Area 0 Violation**: Every ABR attached to Company B's Area 0 ignored Type 3 summaries arriving from Area 50 per RFC 2328's loop-prevention rule ("ABRs with an active Area 0 link refuse non-backbone Type 3 routes for cross-area selection"). Because Area 0 itself was partitioned across Area 50, neither side could route to the other without deploying an explicit **Virtual Link** across Area 50 (or renumbering the transit link into Area 0)!
2. **The Non-Zero Type 7 -> Type 5 Forwarding Address (FA) Trap**: When translating a Type 7 NSSA LSA into a global Type 5 LSA (`P-bit = 1`), the ABR preserves the NSSA ASBR's non-zero **Forwarding Address (`forwarding_addr`)**—specifically a local interface IP on `ASBR-Branch` (often an unadvertised DMZ `/30` or passive loopback filtered by `area 20 range`!). Because Area 0 routers evaluate reachability strictly to the **Forwarding Address** (NOT the ASBR's Router ID!), filtering that `/30` summary out of Area 0 rendered the Forwarding Address unreachable in Area 0's LSDB, causing Area 0 routers to drop every external Type 5 route silently!

### The Remediation
- Re-designated the Metro-Ethernet backbone bridge link natively into **Area 0.0.0.0** so Area 0 remained unified and contiguous without fragile Virtual Links.
- Configured explicit `loopback0` interfaces advertised natively into NSSA areas (without `suppress-fa` mismatches or over-eager summarization) so Type 7 `Forwarding Address` targets stay 100% reachable inside Area 0.
