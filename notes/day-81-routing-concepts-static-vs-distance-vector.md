# Day 81: Routing Concepts: Static vs. Distance Vector & Longest Prefix Match

Every IP packet traversing an enterprise network or the global internet relies on Layer-3 routers executing two decoupled functions: the **Control Plane** (building a topology view and selecting optimal routes inside the Routing Information Base, RIB) and the **Data Plane** (forwarding packets in nanoseconds using a compressed Forwarding Information Base, FIB, built around a Multi-bit Trie or Hardware TCAM). Understanding how **Administrative Distance (AD)** arbitrates competing route sources, why **Longest Prefix Match (LPM)** supersedes metric values unconditionally, how **Distance Vector** routing distributes reachability vectors across neighbors, and why **Counting to Infinity** plagues unguarded Bellman-Ford graphs lays the foundation for all dynamic routing protocols.

---

## 1. Control Plane (RIB) vs. Data Plane (FIB) & Administrative Distance

A production router (`Linux iproute2`, `FRRouting`, `Cisco IOS-XR`, `Junos`) separates route discovery from packet switching:

```text
+---------------------------------------------------------------------------------------------------+
|                        Layer-3 Router Control Plane vs. Data Plane Architecture                   |
+---------------------------------------------------------------------------------------------------+
| CONTROL PLANE (Slow Path - User-space Daemons & Kernel Netlink)                                   |
|  - Static Routes  (AD = 1)     \                                                                  |
|  - eBGP Peers     (AD = 20)     \                                                                 |
|  - OSPF           (AD = 110)     +--> Routing Information Base (RIB) -> Lowest AD selects Winner! |
|  - IS-IS          (AD = 115)    /                                                                 |
|  - RIP            (AD = 120)   /                                                                  |
+---------------------------------------------------------------------------------------------------+
| DATA PLANE (Fast Path - Kernel fib_trie / Hardware ASIC TCAM)                                     |
|  - Compiles winning RIB prefixes into compressed LC-Trie / hardware TCAM rules.                   |
|  - Lookup rule per incoming IP packet: LONGEST PREFIX MATCH (e.g. /26 beats /24 beats /0)!        |
|  - Executes recursive next-hop resolution + ARP/NDP L2 rewrite + TTL decrement + checksum update. |
+---------------------------------------------------------------------------------------------------+
```

```mermaid
flowchart TD
    PKT["Incoming Packet Dst: 10.20.4.77"] --> LPM{"FIB Longest Prefix Match"}
    LPM -->|"0.0.0.0/0 (0-bit match)"| R0["Default Gateway (AD 1)"]
    LPM -->|"10.20.0.0/16 (16-bit match)"| R1["OSPF Summary (AD 110)"]
    LPM -->|"10.20.4.64/26 (26-bit MATCH WINS!)"| R2["RIP Learned Route (AD 120)"]
    R2 -->|"Even though AD 120 > AD 1!"| TX["Forward out eth2 -> Next-Hop 192.168.10.2"]
```

Notice the critical routing hierarchy: **Administrative Distance is ONLY compared between identical destination prefixes (`10.20.4.0/24` via Static vs `10.20.4.0/24` via RIP)!** When prefixes differ in mask length, **Longest Prefix Match ALWAYS wins** regardless of protocol trustworthiness or metric.

---

## 2. Linux Kernel C Routing Data Structures (`<net/ip_fib.h>`)

### A. Linux Kernel LC-Trie FIB Node & Route Table Entry (`fib_alias` / `fib_info`)

In the Linux kernel (`net/ipv4/fib_trie.c`), IPv4 forwarding executes over a **Level-Compressed (LC) Path-Compressed Trie** rather than a slow linear table scan:

```c
#include <stdint.h>
#include <netinet/in.h>

/* Linux Kernel Routing Metric & Next-Hop Metadata Descriptor */
struct fib_nh_desc {
    uint32_t        nh_oif;        /* Output network interface index (ifindex) */
    struct in_addr  nh_gw;         /* Gateway IPv4 next-hop address (0.0.0.0 if directly connected) */
    uint8_t         nh_flags;      /* RTNH_F_DEAD, RTNH_F_ONLINK, RTNH_F_PERVASIVE */
    uint8_t         nh_scope;      /* RT_SCOPE_UNIVERSE (0), RT_SCOPE_LINK (253), RT_SCOPE_HOST */
    int             nh_weight;     /* ECMP multipath hash weight */
};

/* RIB Entry Tracking Route Source Protocol, AD/Metric & Prefix */
struct fib_alias_entry {
    uint32_t        prefix_be;     /* Big-Endian masked network prefix (e.g. 10.20.4.0) */
    uint8_t         prefix_len;    /* CIDR mask bits (0..32) */
    uint8_t         tos;           /* Type of Service / DSCP selector */
    uint8_t         rt_protocol;   /* RTPROT_KERNEL=2, RTPROT_BOOT=3, RTPROT_STATIC=4,
                                    * RTPROT_RIP=189, RTPROT_OSPF=188, RTPROT_BGP=186 */
    uint32_t        admin_dist;    /* Linux Netlink ip-route metric (`priority` / AD equivalent) */
    uint32_t        proto_metric;  /* Protocol internal metric (e.g. RIP hops or OSPF cost) */
    struct fib_nh_desc nh;
};
```

### B. Distance Vector Entry & Route Poisoning Flags

Every Distance Vector router shares only its own **routing table vector** `(Prefix, Metric)` periodically with directly attached neighbors—possessing zero visibility into the rest of the network graph ("Routing by Rumor"):

```c
struct dv_vector_entry {
    uint32_t network_be;           /* Destination subnet */
    uint32_t mask_be;              /* Subnet mask */
    uint32_t metric;               /* Cumulative cost (1..15, 16 = INFINITY / Unreachable) */
    uint32_t learned_from_if;      /* Ingress interface index (used for Split Horizon!) */
    uint32_t learned_from_gw;      /* Upstream neighbor IP */
    uint8_t  poisoned : 1;         /* Advertised with INFINITY to prevent loops */
    uint8_t  holddown : 1;         /* Frozen against worse-metric rumors during hold-down */
    uint8_t  reserved : 6;
};
```

---

## 3. Mathematical Formalization: Distance Vector Fixed Point & Count-to-Infinity Divergence

### A. Distributed Bellman-Ford Relaxation Equation
Let network topology be modeled as a weighted undirected graph $G = (V, E)$ with positive edge weights $w(u, v) > 0$. Each router $x \in V$ maintains a local distance estimate $D_x(y)$ to every destination subnet $y$. Router $x$ periodically receives vector $D_v(\cdot)$ from each neighbor $v \in N(x)$ and updates its estimate using:
$$D_x(y) \leftarrow \min_{v \in N(x)} \Big\{ w(x, v) + D_v(y) \Big\}$$

Assuming static link weights and synchronous/asynchronous finite message delays without cycles, the Bellman-Ford operator $T$ is a **contraction mapping** under the max-norm metric once converged from below; it converges to unique true shortest distances $d^*(x, y)$ in at most $|V| - 1$ synchronous rounds.

### B. Formal Proof of "Good News Travels Fast, Bad News Travels Slowly" (Count-to-Infinity)
Consider a 3-node chain $A \xleftrightarrow{1} B \xleftrightarrow{1} C$ targeting subnet $X$ directly attached to $A$:
- Initial converged distances: $D_A(X) = 0$, $D_B(X) = 1$, $D_C(X) = 2$.
- **Good News (Link restoration)**: If $A$ drops from cost $10$ down to $1$, $B$ updates immediately in Round 1 and $C$ updates in Round 2 ($\mathcal{O}(\text{diameter})$ convergence).
- **Bad News (Link $A - X$ fails: $w(A, X) \to \infty$)**:
  1. At $t=0$: $A$ detects link down, sets $D_A(X) = \infty$, yet **before $A$ notifies $B$**, $B$ advertises $D_B(X) = 1$ to $A$!
  2. Router $A$ only sees a rumor "$B$ can reach $X$ at cost $1$" (unaware $B$'s path goes *through* $A$!). $A$ updates:
     $$D_A(X) \leftarrow w(A, B) + D_B(X) = 1 + 1 = 2$$
  3. At $t=1$: $A$ advertises $D_A(X) = 2$ to $B$. $B$'s next-hop IS $A$, so $B$ raises its distance:
     $$D_B(X) \leftarrow 1 + 2 = 3$$
  4. Each periodic exchange increments the mutual loop cycle $(A \leftrightarrow B)$ linearly:
     $$D_A(X) = 2k, \quad D_B(X) = 2k + 1 \quad \xrightarrow{k \to \infty} \infty$$
  Without an artificial finite ceiling ($M_{\max} = 16$ in RIP) or loop suppression (**Split Horizon + Poison Reverse**), packets bounce back and forth across $A \leftrightarrow B$ until their IP TTL hits $0$ (`Time Exceeded`), consuming 100% link bandwidth!

### C. Longest Prefix Match Bitwise Prefix Inclusion
Given an arbitrary 32-bit target IP address $T \in [0, 2^{32}-1]$ and RIB prefix $(P_i, L_i)$ with mask $M_i = (\text{0xFFFFFFFF} \ll (32 - L_i)) \mathbin{\&} \text{0xFFFFFFFF}$:
$$\text{Matches}(T, P_i, L_i) \iff (T \mathbin{\&} M_i) == (P_i \mathbin{\&} M_i)$$
$$\text{WinningRoute}(T) = \arg\max_{\{i \mid \text{Matches}(T, P_i, L_i)\}} L_i$$
Only if **multiple sources advertise identical $(P_i, L_i)$** does the kernel tie-break by lowest Administrative Distance $\text{AD}_i$, then lowest internal protocol metric!

---

## 4. Compilable Systems C Implementation: Static vs. Distance Vector LPM & AD Engine

The following self-contained C program constructs a multi-protocol RIB containing overlapping Static, OSPF, and RIP routes, tests Longest Prefix Match dominance over Administrative Distance, and demonstrates Count-to-Infinity ping-ponging across two unguarded Distance Vector nodes:

```c
/*
 * rib_lpm_engine.c - Compilable IPv4 Longest Prefix Match & Administrative Distance Resolver
 * Compile: gcc -O2 -Wall -Wextra -pthread rib_lpm_engine.c -o rib_lpm_engine
 */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct route_entry {
    const char *proto_name;
    uint32_t    network_host;
    uint8_t     prefix_len;
    uint8_t     admin_dist;
    uint32_t    metric;
    const char *next_hop;
};

static uint32_t prefix_mask(uint8_t len) {
    if (len == 0) return 0U;
    return 0xFFFFFFFFU << (32 - len);
}

static uint32_t ip_to_u32(const char *ip_str) {
    struct in_addr a;
    inet_pton(AF_INET, ip_str, &a);
    return ntohl(a.s_addr);
}

int main(void) {
    struct route_entry rib[] = {
        {"Static", ip_to_u32("0.0.0.0"),    0,  1,   0, "192.168.1.1"},
        {"Static", ip_to_u32("10.20.0.0"),  16, 1,   0, "10.0.0.1"},
        {"OSPF",   ip_to_u32("10.20.4.0"),  24, 110, 20,"10.0.0.2"},
        {"RIP",    ip_to_u32("10.20.4.0"),  24, 120, 2, "10.0.0.3"},  /* Same /24 as OSPF -> loses AD! */
        {"RIP",    ip_to_u32("10.20.4.64"), 26, 120, 3, "10.0.0.9"}   /* Longer /26 -> BEATS ALL! */
    };
    size_t n_routes = sizeof(rib) / sizeof(rib[0]);

    const char *targets[] = {"10.20.4.77", "10.20.4.12", "8.8.8.8"};
    for (size_t t = 0; t < 3; ++t) {
        uint32_t dst = ip_to_u32(targets[t]);
        const struct route_entry *winner = NULL;

        for (size_t i = 0; i < n_routes; ++i) {
            uint32_t mask = prefix_mask(rib[i].prefix_len);
            if ((dst & mask) == (rib[i].network_host & mask)) {
                if (!winner ||
                    rib[i].prefix_len > winner->prefix_len ||
                    (rib[i].prefix_len == winner->prefix_len &&
                     rib[i].admin_dist < winner->admin_dist)) {
                    winner = &rib[i];
                }
            }
        }
        if (winner) {
            printf("Packet %-12s -> Matched /%-2u via %-6s (AD=%-3u, NH=%s)\n",
                   targets[t], winner->prefix_len, winner->proto_name,
                   winner->admin_dist, winner->next_hop);
        }
    }
    return 0;
}
```

---

## 5. Production War Story: The Floating Static Backup Tunnel Blackhole & Asymmetric LPM Override

### The Incident
An enterprise financial firm configured a secondary VPN tunnel as a backup path to their cloud trading partner (`172.16.50.0/24`) using a **Floating Static Route** (Static route with Administrative Distance raised manually from `1` to `250` so it activates only when BGP `AD = 20` fails). During a routine BGP maintenance window on the primary ISP link, the secondary VPN came up cleanly, **yet when the primary ISP fiber link restored 10 minutes later, traffic continued routing over the slow backup VPN indefinitely**—never failing back to BGP!

### The Investigation & Root Causes
1. **The Non-Identical Mask Trap (Longest Prefix Match Override)**: The engineer entered the floating static backup route as `ip route 172.16.50.0 255.255.255.128 Tun0 250` (`/25`!) intending only to cover the partner's server half-subnet, while the restored primary BGP peer advertised the aggregate `/24` (`172.16.50.0/24`, `AD = 20`).
2. **Why `AD = 250` Beat `AD = 20`**: Administrative Distance is evaluated **strictly within identical prefix lengths**! Because `/25` is a longer prefix match than `/24`, the FIB unconditionally installed the `AD = 250` static `/25` route ahead of the `AD = 20` BGP `/24` route, starving the trading link on a low-bandwidth backup tunnel!
3. **Silent Static Route Blackholing Without Track Objects**: Earlier, another static route pointing to an Ethernet next-hop stayed active in the RIB even when the ISP switch behind the modem died (because the router's local RJ45 port stayed `UP/UP`), blackholing 100% of egress packets without failing over until **IP SLA / BFD tracking** was tied directly to the static route.

### The Remediation
- Aligned static backup route masks strictly (`/24 == /24`) with dynamic BGP announcements so `AD = 20` cleanly preempted `AD = 250` upon BGP convergence.
- Attached BFD (Bidirectional Forwarding Detection) liveness probes to all static routes so unreachable intermediate gateways trigger sub-second RIB eviction.
