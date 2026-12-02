# Day 83: OSPF: Dijkstra SPF Algorithm, Neighbor FSM & LSA Types

Unlike Distance Vector protocols that blindly trust neighbor metrics ("routing by rumor"), **Open Shortest Path First (OSPFv2, RFC 2328)** is a **Link-State** Interior Gateway Protocol running directly over IP protocol `89` (using link-local multicast `224.0.0.5` AllSPFRouters and `224.0.0.6` AllDRouters). Every router inside an OSPF area synchronizes an identical topological map—the **Link-State Database (LSDB)**—by flooding self-originated **Link-State Advertisements (LSAs)**, then independently runs **Dijkstra's Shortest Path First (SPF)** algorithm to construct a loop-free forwarding tree. Mastering OSPF's 7-state adjacency FSM (`DOWN` to `FULL`), Designated Router (DR/BDR) scaling trick on multi-access Ethernet segments, reference-bandwidth metric math, and Type 1–5 LSA flooding is mandatory for high-availability datacenter and enterprise core engineering.

---

## 1. OSPF Neighbor Adjacency FSM & Broadcast Segment DR Election

Before two routers exchange LSAs, they traverse a strict **7-state Neighbor State Machine**. Adjacencies stall in `INIT`, `EXSTART`, or `2-WAY` unless exact interface prerequisites (`Area ID`, `Hello/Dead Timers`, `Subnet Mask`, `Authentication`, and **`Interface MTU`**!) match:

```mermaid
stateDiagram-v2
    [*] --> DOWN
    DOWN --> INIT : Receive Hello (Own Router ID NOT listed)
    INIT --> TWO_WAY : Receive Hello listing Own Router ID (DR/BDR Election on Broadcast!)
    TWO_WAY --> EXSTART : Elected Master/Slave via Highest Router ID (MTU Mismatch stalls here!)
    EXSTART --> EXCHANGE : Exchange Database Descriptor (DBD) LSA Headers
    EXCHANGE --> LOADING : Request missing/newer LSAs via LSR -> Receive LSU
    LOADING --> FULL : All LSAs synchronized & LSDB identical!
```

### Broadcast Segment Optimization: Why DR / BDR Eliminates $\mathcal{O}(N^2)$ Flooding

```text
+---------------------------------------------------------------------------------------------------+
|                     Ethernet Broadcast Multi-Access Segment Scaling (N Routers)                   |
+---------------------------------------------------------------------------------------------------+
| Without Designated Router (Full Mesh):     | With DR / BDR Hub-and-Spoke (224.0.0.6 -> 224.0.0.5):|
|  Adjacencies = N(N-1)/2                    |  FULL Adjacencies = 2 * (N - 2) + 1  = O(N)          |
|  For N = 20 routers: 190 FULL adjacencies! |  DROTHER <-> DROTHER stay in healthy 2-WAY state!    |
|  LSA copies flood quadratically across LAN |  DROTHERs flood LSU ONLY to 224.0.0.6 (DR + BDR);     |
|                                            |  DR relays authoritative Type 2 Network LSA once!    |
+---------------------------------------------------------------------------------------------------+
```

DR Election is **strictly non-preemptive**: priority `0..255` breaks first (higher wins; `0` = never become DR), tied by highest 32-bit Router ID. Once elected, an arriving higher-priority router will **not** usurp an existing DR until the current DR fails!

---

## 2. OSPF Wire Formats & LSA Header C Structures (RFC 2328)

### A. 24-Byte OSPF Base Packet Header & 20-Byte Common LSA Header

OSPF packets (Type 1 `Hello`, Type 2 `DBD`, Type 3 `LSR`, Type 4 `LSU`, Type 5 `LSAck`) carry a fixed 24-byte header followed by Type-specific bodies (`<netinet/ip.h>` / FRR `ospf_packet.h`):

```c
#include <stdint.h>

#define IPPROTO_OSPF     89
#define OSPF_VERSION_2   2

/* 24-Byte OSPF Packet Header (Network Byte Order) */
struct ospf_hdr {
    uint8_t  version;       /* 2 for OSPFv2 */
    uint8_t  type;          /* 1=Hello, 2=DBD, 3=LSR, 4=LSU, 5=LSAck */
    uint16_t packet_len;    /* Total OSPF packet byte size (excluding IP header) */
    uint32_t router_id;     /* Originating 32-bit Router ID (e.g. 1.1.1.1) */
    uint32_t area_id;       /* 32-bit Area ID (0.0.0.0 = Backbone Area 0) */
    uint16_t checksum;      /* 16-bit Internet checksum over packet (excl auth bytes) */
    uint16_t auth_type;     /* 0=Null, 1=Simple Password, 2=Cryptographic MD5/SHA */
    uint8_t  auth_data[8];  /* Cleartext password or Cryptographic Key ID / Seq descriptor */
} __attribute__((packed));

/* 20-Byte Common Header shared by ALL LSA Types (Type 1..Type 11) */
struct ospf_lsa_hdr {
    uint16_t ls_age;        /* Seconds since origination (0..3600 = MaxAge!) */
    uint8_t  options;       /* Capabilities: E-bit (External), MC, N/P (NSSA), DC */
    uint8_t  ls_type;       /* 1=Router, 2=Network, 3=Summary(ABR), 4=ASBR-Sum, 5=External */
    uint32_t link_state_id; /* Router ID (Type 1), DR Interface IP (Type 2), or Prefix (Type 3/5) */
    uint32_t adv_router;    /* Router ID of LSA originator */
    uint32_t ls_seqnum;     /* Linear sequence: 0x80000001 .. 0x7FFFFFFF (higher = newer!) */
    uint16_t ls_checksum;   /* Fletcher-16 checksum over entire LSA (excl ls_age!) */
    uint16_t length;        /* Byte length of entire LSA including 20-byte header */
} __attribute__((packed));
```

### B. Router-LSA (Type 1) Link Descriptor Sub-Records

Every OSPF router describes its attached local links inside its Type 1 Router-LSA using `link_type` flags:

```c
#define OSPF_LINK_P2P     1 /* Point-to-Point link to another router (link_id = Neighbor RID) */
#define OSPF_LINK_TRANSIT 2 /* Multi-access Transit network w/ DR (link_id = DR Interface IP) */
#define OSPF_LINK_STUB    3 /* Stub IP network with no other OSPF routers (link_data = Mask) */
#define OSPF_LINK_VIRT    4 /* Virtual Link bridging fragmented non-contiguous Area 0 */

struct ospf_router_lsa_link {
    uint32_t link_id;       /* Neighbor RID (P2P), DR IP (Transit), or IP Prefix (Stub) */
    uint32_t link_data;     /* Local Interface IP (P2P/Transit) or Subnet Mask (Stub) */
    uint8_t  type;          /* 1..4 above */
    uint8_t  tos_count;     /* Usually 0 (metric applies to TOS 0 default) */
    uint16_t metric;        /* Interface OSPF Cost (1..65535) */
} __attribute__((packed));
```

---

## 3. Mathematical Formalization: Fletcher-16 Checksum, Reference Bandwidth & Dijkstra SPF

### A. Why OSPF Interface Cost Requires Modern `reference-bandwidth` Tuning
By RFC 2328 default, interface OSPF cost derives inversely from link bandwidth relative to a legacy $100\text{ Mbps}$ Fast Ethernet baseline:
$$\text{Cost}_{\text{OSPF}} = \max\left(1, \; \left\lfloor \frac{B_{\text{ref}}}{\text{Bandwidth}_{\text{if}}} \right\rfloor\right)$$
With the legacy default $B_{\text{ref}} = 10^8\text{ bps}$ ($100\text{ Mbps}$):
- **100 Mbps FastEthernet**: $\lfloor 10^8 / 10^8 \rfloor = 1$
- **1 Gbps GigabitEthernet**: $\lfloor 10^8 / 10^9 \rfloor = 0 \implies \mathbf{1}$
- **10 Gbps / 100 Gbps Core Fiber**: $\mathbf{1}$!
OSPF becomes mathematically **blind** between a $1\text{ Gbps}$ backup link and a $100\text{ Gbps}$ fiber trunk! Setting `auto-cost reference-bandwidth 100000` ($100\text{ Gbps}$) globally across all routers restores discrimination ($100\text{G} \to 1$, $10\text{G} \to 10$, $1\text{G} \to 100$, $100\text{M} \to 1000$).

### B. Dijkstra SPF Priority-Queue Invariant & Equal-Cost Multi-Path (ECMP)
Given synchronized directed graph $G = (V, E)$ extracted from Type 1 + Type 2 LSAs in the LSDB, where edges carry strictly positive link costs $c(u, v) \ge 1$, root router $s$ initializes $d[s] = 0$, $d[v] = \infty \; \forall v \neq s$, and pops minimum-distance vertex $u$ from binary min-heap $Q$:
$$\text{Relax}(u, v): \quad \text{new} = d[u] + c(u, v)$$
- If $\text{new} < d[v]$: $d[v] \leftarrow \text{new}$, replace $\text{NH}(v) \leftarrow \text{NH}(u)$ (single parent).
- If $\text{new} == d[v]$: **append** $\text{NH}(u)$ to next-hop set $\text{NH}(v)$ (**ECMP Load Balancing** across equal-cost shortest paths!).
Because $c(u, v) > 0$, once vertex $u$ pops from min-heap $Q$, $d[u]$ equals the globally optimal shortest distance $\delta(s, u)$ and is never re-evaluated, yielding worst-case runtime $\mathcal{O}\big((|V| + |E|) \log |V|\big)$—converging thousands of nodes in milliseconds.

### C. LSA Freshness Tie-Breaking Tuple (`LSDB Replacement`)
When two copies of the same `(ls_type, link_state_id, adv_router)` LSA exist, OSPF resolves which instance is newer via strict lexical tuple order:
$$\text{Freshness} = \big(\text{SequenceNumber}, \; \text{Checksum}, \; \text{Age} == 3600\big)$$
An LSA reaching `MaxAge = 3600` seconds triggers immediate **premature purging** (`ls_age = 3600` flooded across the area) without waiting for stale links to time out silently.

---

## 4. Compilable Systems C Implementation: OSPF Reference-Bandwidth Cost & Fletcher-16 Checksum

The following compilable C program computes the authentic RFC 905 / RFC 2328 **Fletcher-16 LSA Checksum** (`C0`, `C1` modulo 255 arithmetic over LSA bytes skipping the mutable `ls_age` field!) alongside OSPF interface costs and LSA sequence ordering:

```c
/*
 * ospf_lsa_fletcher.c - RFC 2328 OSPF Fletcher-16 LSA Checksum & Cost Calculator
 * Compile: gcc -O2 -Wall -Wextra -pthread ospf_lsa_fletcher.c -o ospf_lsa_fletcher
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* RFC 2328 Section B: Fletcher-16 checksum over LSA (starting AFTER 2-byte ls_age!) */
static uint16_t ospf_fletcher16(uint8_t *lsa_buf, size_t total_len, size_t cksum_offset) {
    int32_t c0 = 0, c1 = 0;
    /* Zero existing checksum bytes before computing */
    lsa_buf[cksum_offset] = 0;
    lsa_buf[cksum_offset + 1] = 0;

    /* Skip first 2 bytes (ls_age mutates every hop & every second!) */
    for (size_t i = 2; i < total_len; ++i) {
        c0 = (c0 + lsa_buf[i]) % 255;
        c1 = (c1 + c0) % 255;
    }

    int32_t mul = (int32_t)((total_len - 1 - cksum_offset) * c0);
    int32_t x = (mul - c1) % 255;
    if (x <= 0) x += 255;
    int32_t y = 510 - c0 - x;
    if (y > 255) y -= 255;

    lsa_buf[cksum_offset]     = (uint8_t)x;
    lsa_buf[cksum_offset + 1] = (uint8_t)y;
    return (uint16_t)((x << 8) | y);
}

static uint32_t ospf_cost(uint64_t ref_bw_bps, uint64_t if_bw_bps) {
    uint64_t c = ref_bw_bps / if_bw_bps;
    return (c < 1ULL) ? 1U : (uint32_t)c;
}

int main(void) {
    uint64_t speeds[] = {100000000ULL, 1000000000ULL, 10000000000ULL, 100000000000ULL};
    const char *labels[] = {"100 Mbps", "1 Gbps  ", "10 Gbps ", "100 Gbps"};

    printf("OSPF Metric Blindness (Default 100M Ref) vs Tuned (100G Ref):\n");
    for (int i = 0; i < 4; ++i) {
        printf("  %s -> Default Cost: %-4u | 100G-Ref Cost: %u\n",
               labels[i],
               ospf_cost(100000000ULL, speeds[i]),
               ospf_cost(100000000000ULL, speeds[i]));
    }

    /* Sample 36-byte Router-LSA buffer: age=0, type=1, length=36, checksum at bytes 16..17 */
    uint8_t lsa[36];
    memset(lsa, 0, sizeof(lsa));
    lsa[3] = 1;           /* ls_type = 1 (Router LSA) */
    lsa[4] = 1; lsa[5] = 1; lsa[6] = 1; lsa[7] = 1;   /* link_state_id = 1.1.1.1 */
    lsa[8] = 1; lsa[9] = 1; lsa[10] = 1; lsa[11] = 1; /* adv_router = 1.1.1.1 */
    lsa[12] = 0x80; lsa[15] = 0x01;                   /* seq = 0x80000001 */
    lsa[19] = 36;                                     /* length = 36 bytes */

    uint16_t fsum = ospf_fletcher16(lsa, sizeof(lsa), 16);
    printf("\nComputed RFC 2328 Router-LSA Fletcher-16 Checksum: 0x%04X (bytes %02X %02X)\n",
           fsum, lsa[16], lsa[17]);
    return 0;
}
```

---

## 5. Production War Story: The `EXSTART` MTU Mismatch Stall & Silent 10G/1G ECMP Congestion

### The Incident
A fintech core datacenter upgraded one of two spine links between `Leaf-01` and `Spine-02` from a `1 Gbps` copper uplink to a `10 Gbps` fiber optic trunk with Jumbo Frames (`MTU 9000`) enabled on the `10G` ports. Two emergencies struck immediately:
1. OSPF adjacency between `Leaf-01` and `Spine-02` over the new `10G` fiber hung permanently in **`EXSTART` / `EXCHANGE`**, printing zero routes!
2. Once engineers temporarily forced OSPF to establish, monitoring showed **50% of all market traffic still traversing the saturated `1 Gbps` copper link**, overloading buffers while the `10 Gbps` fiber sat half idle!

### The Investigation & Root Causes
1. **The Classic `EXSTART` Interface MTU Check**: Under RFC 2328 Section 10.6, OSPF includes each router's interface `MTU` inside every Database Descriptor (`DBD`) packet. Because `Leaf-01` had `MTU 1500` while `Spine-02` had `MTU 9000` (without `ip ospf mtu-ignore`), `Leaf-01` rejected `Spine-02`'s incoming DBD packets (`1500 < 9000`), freezing both routers forever in `EXSTART`/`EXCHANGE`!
2. **Default `reference-bandwidth = 100 Mbps` ECMP Tie**: Both routers used default OSPF reference bandwidth (`10^8 bps`). Consequently:
   $$\text{Cost}(1\text{G}) = \max\left(1, \lfloor 10^8 / 10^9 \rfloor\right) = 1 \qquad \text{and} \qquad \text{Cost}(10\text{G}) = \max\left(1, \lfloor 10^8 / 10^{10} \rfloor\right) = 1$$
   OSPF saw two **identical cost-1 paths** and ran 50/50 ECMP load balancing across `1G` and `10G`, instantly oversubscribing the `1G` copper uplink!

### The Remediation
- Aligned physical Layer-2/Layer-3 MTU consistently (`MTU 9000`) across all spine/leaf trunk links cleanly.
- Configured `auto-cost reference-bandwidth 100000` (`100 Gbps`) uniformly across every OSPF router, shifting `10G` to cost `10` and `1G` to cost `100` so `10G` cleanly carried 100% of active traffic while keeping `1G` as standby failover.
