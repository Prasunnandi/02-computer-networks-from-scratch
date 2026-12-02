# Day 90: Internet Exchange Points (IXPs), Peering Economics & BGP Security

At the physical and economic core of the internet sit **Internet Exchange Points (IXPs)** (such as DE-CIX Frankfurt, AMS-IX Amsterdam, LINX London, Equinix Ashburn): massive redundant Layer-2 Ethernet switch fabrics where hundreds of content providers, CDNs, cloud platforms, and regional ISPs interconnect directly rather than paying costly Tier-1 transit providers per Mbps. Understanding **Public vs. Private Peering**, **Multilateral Peering Agreements (MLPA) via IXP Route Servers** (`transparent AS_PATH`), the **Gao-Rexford Valley-Free Economics Model**, **BGP Route Leaks vs. Prefix Hijacks**, **RPKI Route Origin Validation (ROV / RFC 6811)**, and **PeeringDB / IRR Filtering (`bgpq4`)** ties together the entire global routing architecture.

---

## 1. IXP Architecture: Layer-2 Peering Fabric, Route Servers & Economic Relationships

An IXP operates as a pure Layer-2 switching fabric (VXLAN/EVPN or dark-fiber Ethernet switches) with a shared `/22` or `/23` IPv4 (and `/48` IPv6) Peering LAN subnet (`198.51.100.0/24`, `2001:7f8::/64`) **never routed by transit carriers** across the internet:

```text
+---------------------------------------------------------------------------------------------------+
|                      Internet Exchange Point (IXP) Shared Layer-2 Fabric Model                    |
+---------------------------------------------------------------------------------------------------+
|                                                                                                   |
|  [AS 13335 Cloud CDN] ----\                                        /---- [AS 3320 Regional ISP]   |
|  IP: 198.51.100.10         \                                      /      IP: 198.51.100.20        |
|                             v                                    v                                |
|  ===============================================================================================  |
|             IXP Shared Ethernet Switch Fabric (VLAN 100: 198.51.100.0/24 - ARP/NDP Blocked Proxy) |
|  ===============================================================================================  |
|                             ^                                    |                                |
|                             | MLPA Peering Sessions (Port 179)   v                                |
|                    [ IXP Route Server (AS 6695) ]  <--- NO DATA-PLANE PACKETS EVER HIT RS!        |
|                     - Transparent Mode: DOES NOT prepend AS 6695 to AS_PATH!                      |
|                     - Preserves original Next-Hop = 198.51.100.10 directly across L2 switch!      |
|                     - Enforces RPKI ROV + IRR prefix-list filtering + AS-Path Anti-Spoofing!      |
+---------------------------------------------------------------------------------------------------+
```

```mermaid
flowchart LR
    C1["Customer Network (AS 65100)"] -->|"Pays Transit ($/Mbps)"| P1["Upstream ISP (AS 3356)"]
    P1 <-->|"Settlement-Free Peering (0 $/Mbps)"| P2["Peer Network (AS 15169)"]
    C2["Other Customer (AS 65200)"] -->|"Pays Transit ($/Mbps)"| P2
    P1 -.->|"FORBIDDEN: Never announce Peer P2 routes to Peer P3 (Valley-Free!)"| P3["Another Peer (AS 174)"]
```

Notice the critical operational trick of an **IXP Route Server**: unlike an ordinary eBGP router, the Route Server sets **Zero-ASN Transparency (`no bgp enforce-first-as` required on clients!)**—forwarding AS `13335`'s prefixes to AS `3320` with `AS_PATH = [13335]` (skipping `AS 6695`!) and keeping `NEXT_HOP = 198.51.100.10`, so data packets flow straight across the L2 switch from CDN to ISP without touching the Route Server!

---

## 2. Systems C Structures: RPKI ROA Tables & IXP Route Server Policy Filters

### A. RPKI Route Origin Authorization (`ROA`) & Validation State (`RFC 6811`)

Cryptographic **RPKI (Resource Public Key Infrastructure)** binds IP CIDR blocks cryptographically via X.509 certificates signed by Regional Internet Registries (ARIN, RIPE, APNIC) down to exact originating ASNs and maximum allowable prefix lengths (`MaxLength`), synchronized into routers over **RPKI-to-Router (`RTR`, TCP Port `323`)**:

```c
#include <stdint.h>

typedef enum {
    RPKI_VALID     = 0,  /* Covering ROA matches (Prefix, Plen <= MaxLen, Origin ASN == ROA ASN) */
    RPKI_NOT_FOUND = 1,  /* No ROA covers this prefix space yet -> Allow with caution */
    RPKI_INVALID   = 2   /* Covered by ROA, yet WRONG Origin ASN OR PrefixLen > MaxLen -> DROP! */
} rpki_rov_state_t;

/* Validated ROA Payload (VRP) stored inside router memory cache (`rtrlib` / `StayRTR`) */
struct rpki_vrp_record {
    uint32_t prefix_be;   /* IPv4 ROA base prefix (e.g. 198.51.100.0) */
    uint8_t  min_len;     /* Prefix length (e.g. 22 for /22) */
    uint8_t  max_len;     /* Max allowed de-aggregation length (e.g. 24 allows /22../24, drops /25!) */
    uint32_t origin_asn;  /* Authorized 32-bit Originating ASN (rightmost ASN in AS_PATH) */
};

/* Gao-Rexford Customer/Peer/Provider Business Relationship Tagging */
typedef enum {
    REL_CUSTOMER = 1,     /* Pays us money -> LOCAL_PREF 200 -> Export everywhere! */
    REL_PEER     = 2,     /* Settlement-free IXP/PNI -> LOCAL_PREF 150 -> Export ONLY Customers! */
    REL_PROVIDER = 3      /* We pay them transit -> LOCAL_PREF 100 -> Export ONLY Customers! */
} bgp_rel_t;
```

### B. Classic BGP Hijack vs. BGP Route Leak Signatures

| Threat Vector | Origin ASN | `AS_PATH` Structure | Primary Defense Mechanism |
| :--- | :--- | :--- | :--- |
| **Sub-Prefix Hijack** | Rogue AS originates `/24` inside victim `/22` | `[AttackerAS]` | **RPKI ROV (`INVALID_ASN` or `INVALID_LEN` DROP!)** |
| **Transitive Route Leak** | Victim (`OriginAS`) is REAL & RPKI-Valid! | `[Customer -> Peer -> Provider]` | **Gao-Rexford Peer-Lock + RFC 9234 `OTC` (`Only To Customer`)!** |
| **Forged Path Hijack** | Victim AS forged behind attacker | `[AttackerAS, VictimAS]` | **ASPA (`AS Provider Authorization`) + PeeringDB `max-prefix`** |

---

## 3. Mathematical Formalization: Gao-Rexford Valley-Free Routing & RPKI ROV Rules

### A. Gao-Rexford Valley-Free Theorem (Economic Export Rules)
Model the global AS graph $G=(V, E)$ with directed business edges:
- **Customer-to-Provider ($c \to p$)**: Customer pays provider for global internet transit ($+1$ upward step).
- **Provider-to-Customer ($p \to c$)**: Provider serves customer ($-1$ downward step).
- **Peer-to-Peer ($r_1 \leftrightarrow r_2$)**: Settlement-free lateral exchange across IXP / PNI ($0$ horizontal step).

To guarantee no AS loses money carrying free transit between two non-paying networks, every valid internet BGP `AS_PATH` $P = [a_1, a_2, \dots, a_k]$ MUST obey the **Valley-Free Property**:
1. Zero or more upward Customer-to-Provider links ($c \to p$),
2. Followed by **at most ONE** Peer-to-Peer hop ($r_1 \leftrightarrow r_2$),
3. Followed by zero or more downward Provider-to-Customer links ($p \to c$).

Formally, an AS $u$ exporting a route learned from neighbor $s$ to neighbor $d$ obeys the strict Boolean **Gao-Rexford Export Matrix** $\mathcal{E}(\text{Rel}(s), \text{Rel}(d))$:
$$\mathcal{E}(s, d) = \begin{cases} \text{True} & \text{if } \text{Rel}(s) == \text{CUSTOMER} \quad \text{(Monetize customer routes everywhere!)} \\ \text{True} & \text{if } \text{Rel}(d) == \text{CUSTOMER} \quad \text{(Sell all routes to paying customers!)} \\ \text{False} & \text{otherwise} \quad \text{(NEVER leak Provider/Peer routes to another Provider or Peer!)} \end{cases}$$
Notice **`LOCAL_PREF` follows revenue strictly**:
$$\text{LP}(\text{Customer}) = 200 \;>\; \text{LP}(\text{IXP Peer}) = 150 \;>\; \text{LP}(\text{Paid Transit Provider}) = 100$$
Preferring Customer routes maximizes revenue while avoiding paid transit bills!

### B. Exact RPKI Route Origin Validation (ROV) Predicate (`RFC 6811`)
Given an incoming BGP route $(P, L_P, \text{AS}_{\text{origin}})$ where $\text{AS}_{\text{origin}} = \text{AS\_PATH}[-1]$, let $V_{\text{cover}}$ be the subset of Validated ROA Payloads $(R, L_R, M_R, \text{ASN}_R)$ covering prefix $(P, L_P)$ (i.e., $P \subseteq R$ and $L_P \ge L_R$):
$$\text{ROV}(P, L_P, \text{AS}_{\text{origin}}) = \begin{cases} \text{NOT\_FOUND} & \text{if } V_{\text{cover}} == \emptyset \\ \text{VALID} & \text{if } \exists v \in V_{\text{cover}} : \text{ASN}_v == \text{AS}_{\text{origin}} \land L_P \le M_v \\ \text{INVALID} & \text{otherwise (Wrong Origin ASN OR Prefix More Specific than } M_v\text{!)} \end{cases}$$

### C. Peering Break-Even Traffic Calculation (Transit vs. Private PNI vs. IXP Port)
Let $C_{\text{transit}}$ be metered transit cost ($\$/\text{Mbps}$), $F_{\text{IXP}}$ be fixed monthly IXP port fee ($\$$), and $R_{\text{peer}}$ be offload traffic volume ($\text{Mbps}$). Public IXP peering becomes net cash-positive once:
$$R_{\text{peer}} > \frac{F_{\text{IXP}}}{C_{\text{transit}}}$$
Once bilateral traffic to a single peer exceeds $\sim 10\text{–}40\text{ Gbps}$ consistently, engineers migrate that peer off the shared IXP switch onto a dedicated physical fiber patch (**PNI: Private Network Interconnect**) to eliminate shared switch port contention.

---

## 4. Compilable Systems C Implementation: RPKI ROV & Gao-Rexford Leak Guard Validator

The following compilable C program evaluates incoming BGP announcements against a Validated ROA Cache (`RPKI_VALID` / `NOT_FOUND` / `INVALID`) and checks the **Gao-Rexford Export Matrix** + **RFC 9234 `OTC` (Only-To-Customer)** anti-route-leak rule:

```c
/*
 * bgp_ixp_rov.c - Compilable RPKI Route Origin Validator & Gao-Rexford Leak Checker
 * Compile: gcc -O2 -Wall -Wextra -pthread bgp_ixp_rov.c -o bgp_ixp_rov
 */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>

typedef enum { ROV_VALID = 0, ROV_NOT_FOUND = 1, ROV_INVALID = 2 } rov_state_t;
typedef enum { REL_CUSTOMER = 1, REL_PEER = 2, REL_PROVIDER = 3 } peer_rel_t;

struct vrp_entry {
    uint32_t net_be;
    uint8_t  min_len;
    uint8_t  max_len;
    uint32_t origin_asn;
};

static uint32_t mask_u32(uint8_t plen) {
    return (plen == 0) ? 0U : (0xFFFFFFFFU << (32 - plen));
}

static rov_state_t check_rpki_rov(uint32_t p_be, uint8_t plen, uint32_t origin_as,
                                  const struct vrp_entry *vrps, size_t n_vrps) {
    bool covered = false;
    uint32_t p_host = ntohl(p_be);

    for (size_t i = 0; i < n_vrps; ++i) {
        if (plen < vrps[i].min_len) continue;
        uint32_t m = mask_u32(vrps[i].min_len);
        if ((p_host & m) == (ntohl(vrps[i].net_be) & m)) {
            covered = true;
            if (vrps[i].origin_asn == origin_as && plen <= vrps[i].max_len) {
                return ROV_VALID;
            }
        }
    }
    return covered ? ROV_INVALID : ROV_NOT_FOUND;
}

static bool gao_rexford_allow_export(peer_rel_t src_rel, peer_rel_t dst_rel) {
    return (src_rel == REL_CUSTOMER || dst_rel == REL_CUSTOMER);
}

int main(void) {
    struct in_addr roa_ip, good_ip, hijack_ip;
    inet_pton(AF_INET, "198.51.100.0", &roa_ip);
    inet_pton(AF_INET, "198.51.100.0", &good_ip);
    inet_pton(AF_INET, "198.51.100.128", &hijack_ip);

    struct vrp_entry vrp = {roa_ip.s_addr, 24, 24, 13335}; /* Strict /24 maxLen from AS 13335 */

    const char *st_names[] = {"VALID", "NOT_FOUND", "INVALID (DROP!)"};
    printf("RPKI ROV Checks (ROA: 198.51.100.0/24 maxLen 24 -> AS 13335):\n");
    printf("  Announce 198.51.100.0/24   AS 13335 -> %s\n",
           st_names[check_rpki_rov(good_ip.s_addr, 24, 13335, &vrp, 1)]);
    printf("  Announce 198.51.100.0/24   AS 64999 -> %s (Hijack ASN!)\n",
           st_names[check_rpki_rov(good_ip.s_addr, 24, 64999, &vrp, 1)]);
    printf("  Announce 198.51.100.128/25 AS 13335 -> %s (Sub-prefix > maxLen!)\n\n",
           st_names[check_rpki_rov(hijack_ip.s_addr, 25, 13335, &vrp, 1)]);

    printf("Gao-Rexford Valley-Free Leak Check:\n");
    printf("  Export Provider -> Peer: %s (PREVENTS TRANSIT LEAK!)\n",
           gao_rexford_allow_export(REL_PROVIDER, REL_PEER) ? "ALLOW" : "BLOCK");
    printf("  Export Customer -> Peer: %s\n",
           gao_rexford_allow_export(REL_CUSTOMER, REL_PEER) ? "ALLOW" : "BLOCK");
    return 0;
}
```

---

## 5. Production War Story: The Global IXP Route Leak & `max-prefix` Safeguard Meltdown

### The Incident
In one of the internet's most notorious routing disruptions, a small regional ISP (`AS-Small`) connected simultaneously to two Tier-1 Transit Providers (`Tier1-A` and `Tier1-B`) plus a major Cloud CDN (`CDN-X`) over an IXP peered without `route-map` egress limits. Following a routine router template change on `AS-Small`, **hundreds of thousands of global internet prefixes (`8.8.8.0/24`, `1.1.1.0/24`, major bank routes) were suddenly re-originated or leaked out through `AS-Small`** toward `Tier1-B` and the IXP Route Server! Because `AS-Small` was directly connected as a paying customer of `Tier1-B`, `Tier1-B`'s `LOCAL_PREF = 200` (Customer) crushed all legitimate peering paths—blackholing half of global e-commerce and telecom traffic into `AS-Small`'s overwhelmed `10 Gbps` edge router within 15 seconds!

### The Investigation & Root Causes
1. **Unfiltered BGP Export Violating Gao-Rexford**: `AS-Small` inadvertently dropped its outbound prefix filter toward `Tier1-B`, re-advertising `Provider (Tier1-A)` and `IXP Peer` routes across a `Customer -> Provider` edge (creating a giant valley `Tier1-A -> AS-Small -> Tier1-B`)!
2. **Why RPKI ROV Alone Did NOT Stop This Leak**: Notice `AS-Small` **preserved the real `Origin ASN`** (`15169`, `13335`) at the end of `AS_PATH`! Because RPKI validates *only* `(Prefix, MaxLength, Rightmost Origin ASN)`, RPKI evaluated every single leaked route as **`RPKI VALID`**!
3. **Missing IXP Route Server IRR Filtering & `max-prefix` Limit**: Unprotected upstream peers lacked `maximum-prefix` session shutdown caps and failed to reject unexpected transit paths via IRR `AS-SET` filters (`bgpq4`).

### The Remediation
- Deployed strict **Gao-Rexford Community Export Tagging** (every ingress route stamped `Customer`, `Peer`, or `Provider` community; egress policy permits strictly `Customer` community toward Peers and Providers) plus **RFC 9234 `OTC` (`Only To Customer`)** BGP Path Attribute (`Type 35`) natively blocking valley leaks!
- Enabled automated **IRR `AS-SET` prefix filtering**, **`max-prefix 150` limits**, **`bgp enforce-first-as`** on direct links, and **RPKI ROV `drop-invalid`** across IXP Route Servers and border routers globally.
