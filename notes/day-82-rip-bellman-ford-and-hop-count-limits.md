# Day 82: RIPv2: Bellman-Ford Relaxation, Split Horizon & Hop Count Limits

The **Routing Information Protocol (RIP)**—evolved from Xerox XNS `routed` into RIPv1 (RFC 1058), **RIPv2 (RFC 2453)** for CIDR classless IPv4 networks, and RIPng (RFC 2080) over IPv6—represents the purest distributed implementation of the **Bellman-Ford shortest-path algorithm**. Operating over UDP port `520` using link-local multicast (`224.0.0.9` in RIPv2 rather than RIPv1's `255.255.255.255` broadcast), RIP computes paths solely by hop count, imposing an architectural infinity ceiling of `16` hops. Understanding why `INFINITY = 16`, why **Split Horizon with Poison Reverse**, **Triggered Updates**, and **Hold-Down Timers** fail to eliminate 3-node routing loops cleanly, and how RIPv2 packets pack 20-byte route entries explains why modern service providers abandoned Distance Vector in favor of Link-State IGP architectures.

---

## 1. RIPv2 Binary Packet Format & UDP Transport Architecture

Every RIPv2 message travels inside a UDP datagram (`src_port = 520`, `dst_port = 520`) destined to multicast group `224.0.0.9` (`AllRIP2Routers`) with IP TTL clamped to `1` (`2` for RIPv1/v2 compatibility) or `255` on RIPng link-local `ff02::9`:

```text
+---------------------------------------------------------------------------------------------------+
|                        RIPv2 Message Wire Format (RFC 2453 - UDP Port 520)                        |
+---------------------------------------------------------------------------------------------------+
|  0                   1                   2                   3                                    |
|  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1                                  |
| +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                                 |
| | Command (1=Req| Version = 2   |         Must be Zero          |  4-Byte RIPv2 Header            |
| |  2=Response)  |               |                               |                                 |
| +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                                 |
| | Address Family ID (2 = IP)    |          Route Tag            |  Entry #1 (Up to 25 Entries/Pkt)|
| +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  Max UDP Payload = 4 + 25*20    |
| |                        IPv4 Prefix Address                    |                 = 504 Bytes!    |
| +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                                 |
| |                        Subnet Mask (CIDR)                     |                                 |
| +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                                 |
| |                        Next Hop IPv4                          |  (0.0.0.0 = Originating Router) |
| +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                                 |
| |                        Hop Count Metric (1 .. 16)             |  (16 = INFINITY / Unreachable)  |
| +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                                 |
+---------------------------------------------------------------------------------------------------+
```

### RIP Timer State Machine (RFC 2453 Defaults)

| Timer | Default Duration | Operational Semantics |
| :--- | :--- | :--- |
| **Update Timer** | `30 seconds` (+ $\pm 5\text{s}$ jitter) | Periodic full-table Response transmission to neighbors |
| **Invalid (Expiration) Timer** | `180 seconds` (6 missed updates) | Route metric immediately poisoned to `16`; triggers Hold-Down & update |
| **Hold-Down Timer** | `180 seconds` (Cisco) / Flush overlap | Refuses equal/worse metric rumors from neighbors while route stabilizes |
| **Garbage-Collection / Flush** | `240 seconds` (`Invalid + 60s`) | Purges dead entry permanently from RIP database & RIB |

```mermaid
stateDiagram-v2
    [*] --> ACTIVE : Receive valid RTE (Metric 1..15)
    ACTIVE --> ACTIVE : Periodic Response resets 180s Invalid Timer
    ACTIVE --> POISONED_HOLDDOWN : 180s Invalid Timer expires OR Receive Metric 16
    POISONED_HOLDDOWN --> ACTIVE : Hold-down expires AND better neighbor recovers
    POISONED_HOLDDOWN --> [*] : 240s Garbage-Collect Timer expires -> Delete Route!
```

---

## 2. Systems C Data Structures: RIPv2 Wire Frames & MD5 Authentication Trailer

### A. `struct rip_hdr` & `struct rip_rte` (RFC 2453 20-Byte Route Table Entry)

If MD5 / HMAC-SHA cryptographic authentication (`AFI = 0xFFFF`) is enabled, the **first** 20-byte entry carries Authentication Type (`3` = Keyed Message Digest), Key ID, and Authentication Data Length, while the **last** 20-byte entry appends the 16-byte digest—leaving at most **23** actual route entries per 512-byte UDP packet instead of 25:

```c
#include <stdint.h>

#define RIP_CMD_REQUEST   1
#define RIP_CMD_RESPONSE  2
#define RIP_VERSION_2     2
#define RIP_AFI_IP        2
#define RIP_AFI_AUTH      0xFFFF
#define RIP_INFINITY      16U
#define RIP_MAX_RTES      25

/* 4-Byte RIPv2 Packet Header (Network Byte Order) */
struct ripv2_hdr {
    uint8_t  command;   /* 1 = Request, 2 = Response */
    uint8_t  version;   /* 2 for RIPv2 */
    uint16_t zero;      /* Must be 0x0000 */
} __attribute__((packed));

/* 20-Byte RIPv2 Route Table Entry (RTE) */
struct ripv2_rte {
    uint16_t afi;       /* 2 = AF_INET, 0xFFFF = Authentication Entry */
    uint16_t route_tag; /* External vs internal origin tag (e.g. redistributed AS) */
    uint32_t ip_addr;   /* Network prefix in Big-Endian */
    uint32_t netmask;   /* Classless subnet mask (absent in RIPv1!) */
    uint32_t next_hop;  /* Adv next-hop (0.0.0.0 means use packet IP source) */
    uint32_t metric;    /* 1..15 valid, 16 = INFINITY */
} __attribute__((packed));

/* Optional RIPv2 Cryptographic Auth Header (occupies Entry #0 when afi == 0xFFFF) */
struct ripv2_md5_auth {
    uint16_t afi;       /* Fixed 0xFFFF */
    uint16_t auth_type; /* 2 = Clear Text Password, 3 = Keyed MD5 (RFC 2082) */
    uint16_t pkt_len;   /* Length from RIP hdr up to trailer */
    uint8_t  key_id;    /* Key rotation index */
    uint8_t  auth_len;  /* 20 bytes */
    uint32_t seq_num;   /* Monotonic anti-replay sequence number */
    uint64_t zero;      /* Must be 0 */
} __attribute__((packed));
```

---

## 3. Mathematical Formalization: Split Horizon, Poison Reverse & 3-Node Triangle Loop Proof

### A. Bellman-Ford Hop Relaxation & Convergence Bound
On any loop-free topology $G=(V, E)$ with diameter $\Delta$, each RIP node $u$ computes:
$$D_u(X) = \min_{v \in N(u)} \Big\{ \min\big(16, \; 1 + D_v(X)\big) \Big\}$$
Any valid connected network under RIP **must** satisfy $\Delta \le 15$ hops; paths of length $16$ are indistinguishable from disconnected links ($\infty = 16$).

### B. Formal Split Horizon vs. Poison Reverse Rules
Let $\text{NH}_u(X) \in N(u)$ denote the neighbor through which router $u$ currently reaches subnet $X$. When router $u$ constructs an update packet $R_{u \to w}$ destined for neighbor $w$:
- **Simple Split Horizon**:
  $$R_{u \to w}(X) = \begin{cases} \text{OMIT} & \text{if } \text{NH}_u(X) == w \\ D_u(X) & \text{otherwise} \end{cases}$$
- **Split Horizon with Poison Reverse**:
  $$R_{u \to w}(X) = \begin{cases} 16 \; (\text{INFINITY}) & \text{if } \text{NH}_u(X) == w \\ D_u(X) & \text{otherwise} \end{cases}$$

### C. Why Poison Reverse Breaks on 3-Node Triangles (Cycle Counterexample)
While Split Horizon + Poison Reverse **completely eliminates 2-node loops** ($A \leftrightarrow B$), it **fails on 3-node cycles** ($K_3$ triangle: $A - B - C$ plus $A - X$):
1. Initially: $D_A(X) = 1$, $D_B(X) = 2$ (via $A$), $D_C(X) = 2$ (via $A$).
2. Wait—suppose $C$ reaches $X$ via $A$ ($D_C(X) = 2$), while $B$ reaches $X$ via $C$? Or suppose edge $A-X$ fails, and simultaneously $A$ sends poisoned update to $B$, yet $C$ holds an un-poisoned route via $A$ or another path! Even simpler: take diamond/triangle $A - B$, $A - C$, $B - C$ where $w(A, B)=1$, $w(A, C)=1$, $w(B, C)=1$:
   - Initially $B$ uses $A$ (cost 2) and $C$ uses $A$ (cost 2).
   - Link $A - X$ drops! $A$ immediately poisons $B$ and $C$... *unless* $A$'s packet to $C$ is **dropped by UDP loss** while $B$ learns from $C$ ($D_C(X) = 2$)!
   - Even with **zero packet loss**, suppose $A$ connects to $X$, $B$ connects to $A$ (cost 2), and $C$ learns from $B$ (cost 3) via $A-B-C-A$: if link $A-X$ dies and **Trigger to $B$ arrives while $C$ simultaneously runs its 30s timer advertising $D_C(X)=3$ to $A$**, $B$ poisons $A$ (16), $C$ does NOT know $B$'s path broke so $C$ advertises `3` to $A$! $A$ accepts `3+1=4` via $C$, tells $B$ (`5`), $B$ tells $C$ (`6`), **counting up `(4 -> 5 -> 6 -> ... -> 16)` across the 3-node cycle!**
   That takes $16 - 3 = 13$ update cycles ($13 \times 30\text{s} \approx 6.5\text{ minutes}$!) without Hold-Down timers—proving mathematically why RIP caps $\text{INFINITY} = 16$ rather than $1000$!

---

## 4. Compilable Systems C Implementation: Raw RIPv2 Packet Serializer & Parser

The following compilable C program constructs an authentic multi-entry RIPv2 Response packet (including `struct ripv2_hdr` and `struct ripv2_rte` entries matching RFC 2453 wire byte alignment), embeds a poisoned route (`metric = 16`), and decodes the wire buffer safely:

```c
/*
 * ripv2_codec.c - Compilable RFC 2453 RIPv2 Binary Packet Encoder & Decoder
 * Compile: gcc -O2 -Wall -Wextra -pthread ripv2_codec.c -o ripv2_codec
 */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define RIP_CMD_RESPONSE 2
#define RIP_VERSION_2    2
#define RIP_AFI_IP       2
#define RIP_INFINITY     16

struct ripv2_hdr {
    uint8_t  command;
    uint8_t  version;
    uint16_t zero;
} __attribute__((packed));

struct ripv2_rte {
    uint16_t afi;
    uint16_t route_tag;
    uint32_t ip_addr;
    uint32_t netmask;
    uint32_t next_hop;
    uint32_t metric;
} __attribute__((packed));

static void add_rte(struct ripv2_rte *rte, const char *net, const char *mask,
                    uint16_t tag, uint32_t metric) {
    struct in_addr a, m;
    inet_pton(AF_INET, net, &a);
    inet_pton(AF_INET, mask, &m);
    rte->afi = htons(RIP_AFI_IP);
    rte->route_tag = htons(tag);
    rte->ip_addr = a.s_addr;
    rte->netmask = m.s_addr;
    rte->next_hop = 0; /* 0.0.0.0 -> originating router */
    rte->metric = htonl(metric);
}

int main(void) {
    uint8_t pkt[sizeof(struct ripv2_hdr) + 2 * sizeof(struct ripv2_rte)];
    struct ripv2_hdr *hdr = (struct ripv2_hdr *)pkt;
    hdr->command = RIP_CMD_RESPONSE;
    hdr->version = RIP_VERSION_2;
    hdr->zero = 0;

    struct ripv2_rte *rtes = (struct ripv2_rte *)(pkt + sizeof(struct ripv2_hdr));
    add_rte(&rtes[0], "10.10.0.0", "255.255.0.0", 0, 2);             /* Normal reachable subnet */
    add_rte(&rtes[1], "172.16.8.0", "255.255.255.0", 100, RIP_INFINITY); /* Poisoned route! */

    printf("Constructed RIPv2 Wire Packet (%zu bytes, 2 RTEs):\n", sizeof(pkt));
    for (int i = 0; i < 2; ++i) {
        char net_s[INET_ADDRSTRLEN], mask_s[INET_ADDRSTRLEN];
        struct in_addr a = {.s_addr = rtes[i].ip_addr};
        struct in_addr m = {.s_addr = rtes[i].netmask};
        inet_ntop(AF_INET, &a, net_s, sizeof(net_s));
        inet_ntop(AF_INET, &m, mask_s, sizeof(mask_s));
        uint32_t metric = ntohl(rtes[i].metric);
        printf("  RTE[%d]: %-14s / %-15s | Tag: %-3u | Metric: %u%s\n",
               i, net_s, mask_s, ntohs(rtes[i].route_tag), metric,
               metric == RIP_INFINITY ? " [POISONED/UNREACHABLE]" : "");
    }
    return 0;
}
```

---

## 5. Production War Story: The Legacy Campus Network RIPv1 Autosummarization & 16-Hop Blackout

### The Incident
A university campus expanded across a newly acquired satellite engineering building connected via 15 chained Distribution/Access Layer-3 switches running RIPv2 (`routed`/`quagga`). Two problems struck simultaneously during semester orientation week:
1. Students on the 16th-hop wireless subnet inside the annex building lost all access to the central datacenter, while floors 1–14 worked seamlessly!
2. Half of the engineering lab subnets (`172.16.20.0/24` on Switch A and `172.16.50.0/24` on Switch B separated across a `10.0.0.0/30` transit link) suffered **50% random packet blackholing**!

### The Investigation & Root Causes
1. **Exceeding RIP's 16-Hop Architectural Ceiling**: Counting hops across core -> distribution -> building -> floor switches reached **16 hops** at the annex access switch (`Metric = 16 == INFINITY`). Every packet reaching hop 16 dropped unconditionally because RIPv2 treats `16` strictly as unreachable rather than a valid path!
2. **Discontiguous Subnets Under Default `auto-summary` (RIPv1 Legacy Behavior)**: An older distribution switch defaulted to `version 2` **without `no auto-summary`**! Because Switch A and Switch B sat on opposite sides of a `10.0.0.0/30` classful boundary, both switches **autosummarized** their distinct `/24` networks into identical classful `/16` routes (`172.16.0.0/16`) and advertised them across the `10.0.0.0/30` backbone—causing ECMP load-balancing of Switch A's traffic into Switch B and vice versa!

### The Remediation
- Executed `no auto-summary` immediately across every remaining RIPv2 router to restore true CIDR classless mask propagation.
- Migrated the entire campus backbone from RIPv2 to **OSPFv2 (Area 0 + multi-area summaries)**, removing the 15-hop diameter limit cleanly and slashing worst-case link convergence from 180+ seconds down to `< 500 ms`.
