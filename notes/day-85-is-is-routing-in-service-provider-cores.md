# Day 85: IS-IS Routing in Service Provider Cores (ISO/CLNS, TLVs & L1/L2)

While enterprise campuses favor OSPF, global Tier-1 telecommunications carriers, hyperscale backbones, and modern MPLS/SRv6 cores overwhelmingly run **IS-IS (Intermediate System to Intermediate System, ISO 10589 / RFC 1195 / RFC 5308)**. Unlike OSPF—which runs directly atop IP (`IPPROTO_OSPF = 89`), embeds IP interfaces tightly inside packet parsing, and suffered complete protocol rewrites moving from OSPFv2 to OSPFv3—IS-IS encapsulates directly over **Layer-2 Data-Link frames (`EtherType 0x8870` / IEEE 802.2 LLC `0xFEFE03`)**, decoupling IP routing entirely via extensible **Type-Length-Value (TLV)** blocks inside **Link-State PDUs (LSPs)**. Understanding **NSAP / NET System ID** addressing, **L1 vs L2 vs L1/L2** area borders inside the router itself (not inside interfaces!), **DIS** preemptive pseudo-nodes, **Wide Metrics** (`16,777,215` max), and **Partial Route Calculation (PRC)** reveals why carriers trust IS-IS across 100,000+ node networks.

---

## 1. Architectural Distinction: OSPF Interface-Boundary vs. IS-IS Router-Boundary & L2 Encapsulation

IS-IS inverts two foundational OSPF assumptions: **encapsulation layer** and **where area boundaries live**:

```text
+---------------------------------------------------------------------------------------------------+
|                        IS-IS Architectural Comparison vs. OSPF Area Model                          |
+---------------------------------------------------------------------------------------------------+
| Property         | OSPFv2 / OSPFv3                     | IS-IS (ISO 10589 / Integrated IS-IS)      |
+------------------+-------------------------------------+------------------------------------------+
| Transport Layer  | Layer 3 IP (Proto 89: 224.0.0.5)   | Layer 2 Frame DIRECT (802.3 + LLC FEFE03)|
| Auth / DoS Risk  | Susceptible to remote IP spoof risk | Strict L2 link-local (zero off-link IP!) |
| Area Boundary    | On INTERFACE (router = ABR in 2+ A) | INSIDE ROUTER (each router belongs to 1  |
|                  |                                     | Area! L1 <-> L1/L2 <-> L2 backbone chain)|
| Dual-Stack IPv6  | Completely separate daemon (OSPFv3) | Native single process! Just add TLV 232! |
| Pseudo-Node DR   | Non-preemptive DR + BDR             | PREEMPTIVE DIS (No Backup DIS, 3.3s Hello|
| Max Metric       | 16-bit (65,535 per link)            | 24-bit Wide Metric (16,777,215, RFC 5305)|
+---------------------------------------------------------------------------------------------------+
```

```mermaid
flowchart LR
    R1["L1 Router<br/>Area 49.0001<br/>NET: 49.0001.0000.0000.0001.00"] <-->|"L1 Adj (ATT Bit = 1 on L1/L2!)"| L1L2["L1/L2 Boundary Router<br/>Area 49.0001<br/>Floods L1 leaves into L2!"]
    L1L2 <-->|"L2 Backbone Adj"| CORE["L2-Only Core Router<br/>Area 49.0002<br/>Continuous Level-2 Chain"]
    CORE <-->|"L2 Backbone Adj"| L1L2_B["L1/L2 Boundary Router<br/>Area 49.0003"]
```

Notice the critical hierarchy inversion: in OSPF, Area 0 is an explicit topological island (`0.0.0.0`); in IS-IS, the **Level-2 (L2) Backbone** is a contiguous chain of `L2` and `L1/L2` routers spanning distinct area IDs (`49.0001`, `49.0002`, `49.0003`). Furthermore, `L1` routers natively receive **zero** inter-area summaries by default—an `L1/L2` border router simply sets the **`ATT` (Attached) Bit** inside its `L1 LSP`, instructing `L1` routers to generate an automatic default route `0.0.0.0/0` toward the nearest `L1/L2` router (unless explicit `L2 -> L1` route leaking with an Up/Down `U/D` loop-prevention bit is configured)!

---

## 2. IS-IS NET Addressing, PDU Wire Headers & TLV C Data Structures

### A. ISO Network Entity Title (NET) Decomposition

Every IS-IS router is configured with an **ISO NSAP NET** (`NSEL = 0x00`) formatted in hexadecimal octets (`8..20 bytes`):
```text
Example NET:  49.0001.1921.6800.1001.00
              \_____/ \____________/ \/
             Area ID    System ID   NSEL
             (3+ B)    (Fixed 6 B)  (1 B = 0x00)
```
- **AFI + Area ID (`49.0001`)**: `49` is the private OSI AFI (analogous to RFC 1918 `10/8`); Area ID varies `1..13` bytes. Routers forming **Level-1** adjacencies MUST share identical Area IDs; **Level-2** adjacencies connect across differing Area IDs!
- **System ID (Fixed 6 bytes)**: Uniquely identifies the router globally across L1 and L2 (often derived cleanly by zero-padding the IPv4 Loopback: `192.168.1.1 -> 1921.6800.1001`).

### B. Common IS-IS PDU Header & Link-State PDU (`LSP`) C Structures (ISO 10589)

Every IS-IS Control Frame (Hello `IIH`, `L1/L2 LSP`, `CSNP` Complete Sequence Number PDU, `PSNP` Partial Sequence Number PDU) shares an invariant **8-byte Common Header** immediately following the 3-byte `0xFE 0xFE 0x03` IEEE 802.2 LLC header:

```c
#include <stdint.h>

#define ISIS_NLPID_ISO10589  0x83  /* Intradomain Routing Protocol Discriminator */
#define ISIS_PDU_L1_LAN_IIH  15
#define ISIS_PDU_L2_LAN_IIH  16
#define ISIS_PDU_P2P_IIH     17
#define ISIS_PDU_L1_LSP      18
#define ISIS_PDU_L2_LSP      20
#define ISIS_PDU_L1_CSNP     24
#define ISIS_PDU_L2_CSNP     25
#define ISIS_PDU_L1_PSNP     26
#define ISIS_PDU_L2_PSNP     27

/* 8-Byte Common IS-IS Header shared by IIH, LSP, CSNP, PSNP */
struct isis_common_hdr {
    uint8_t  nlpid;          /* Fixed 0x83 */
    uint8_t  hdr_len;        /* Fixed header length in bytes (27 for LSP, 27 for LAN IIH) */
    uint8_t  version_ext;    /* 1 */
    uint8_t  sys_id_len;     /* 0 = standard 6-byte System ID */
    uint8_t  pdu_type;       /* Bits 0..4: PDU Type (18=L1 LSP, 20=L2 LSP); Bits 5..7 = 0 */
    uint8_t  version;        /* 1 */
    uint8_t  reserved;       /* 0 */
    uint8_t  max_area_addrs; /* 0 = support default 3 Area Addresses per node */
} __attribute__((packed));

/* Remainder of 27-Byte Link-State PDU (LSP) Fixed Header */
struct isis_lsp_fixed_hdr {
    uint16_t pdu_length;     /* Total LSP byte count including common hdr + TLVs */
    uint16_t remaining_life; /* Countdown timer in seconds (starts at 1200s -> 0s PURGE!) */
    uint8_t  lsp_id[8];      /* [System ID: 6B] [Pseudonode ID: 1B] [LSP Fragment #: 1B] */
    uint32_t seq_number;     /* 32-bit unsigned sequence number (starts at 1) */
    uint16_t checksum;       /* Fletcher-16 checksum over LSP from lsp_id onward */
    uint8_t  type_block;     /* Bit 7: P (Partition Repair)
                              * Bits 3..6: ATT (Attached to L2 Backbone: 4 bits!)
                              * Bit 2: OL (Overload Bit! Set during BGP boot convergence!)
                              * Bits 0..1: IS Type (1 = L1, 3 = L1/L2) */
} __attribute__((packed));

/* Generic IS-IS TLV (Type-Length-Value) Element allowing seamless Multi-Protocol Extension */
struct isis_tlv_hdr {
    uint8_t  type;           /* TLV 22 = Extended IS Reach (Neighbors), TLV 135 = Extended IP Reach,
                              * TLV 232 = IPv6 Interface Addr, TLV 236 = IPv6 Prefix Reachability */
    uint8_t  length;         /* 0..255 bytes payload length */
    uint8_t  value[];        /* Variable payload (plus sub-TLVs for SR-MPLS / TE!) */
} __attribute__((packed));
```

---

## 3. Mathematical Formalization: Sub-TLV Extensibility, Wide Metrics & LSP Synchronization

### A. TLV-135 Extended IP Reachability & Up/Down Loop Prevention
In legacy IS-IS (RFC 1195), TLV 128 limited link metrics to **6 bits (`0..63`)**, making `1G/10G/100G` differentiation impossible! **RFC 5305** introduced **TLV 22** (Extended IS Reachability, **24-bit metric**) and **TLV 135** (Extended IP Reachability, **32-bit metric**):
$$\text{Metric}_{\text{Wide}} \in [1, \; 2^{24}-2] = [1, \; 16,777,214]$$
(with value $2^{24}-1 = \text{0xFFFFFF}$ reserved to indicate an unreachable edge—ignored cleanly during SPF!).

Inside TLV 135 and TLV 236 (`IPv6 Reachability`), bit 7 of the control octet encodes the **Up/Down (`U/D`) Distribution Bit**:
- **Routes originated inside L1 or advertised upward ($L1 \to L2$)**: $U/D = 0$ (Up).
- **Routes leaked explicitly downward from $L2 \to L1$ by an `L1/L2` border router**: $U/D = 1$ (**Down**!).
**Loop-Prevention Invariant**: Another `L1/L2` router receiving an `L1` prefix tagged $U/D = 1$ **MUST NEVER re-advertise that prefix back up into Level 2**—mathematically eliminating inter-area loops even when sub-optimal routing fixes leak L2 specifics into stub L1 areas!

### B. `CSNP` / `PSNP` O(1) LSDB Merkle-Style Synchronization Complexity
Instead of exchanging dozens of large Database Descriptor (`DBD`) packets across strict Master/Slave handshakes like OSPF, IS-IS nodes broadcast **CSNPs (Complete Sequence Number PDUs)** containing sorted `(LSP_ID, Sequence#, Checksum, RemainingLifetime)` tuples:
- **Broadcast LAN Segment**: The elected **DIS** (Designated Intermediate System) broadcasts a full CSNP every `10 seconds` (`csnp-interval`) over multicast `01:80:c2:00:00:14` (`AllL1ISs`) or `01:80:c2:00:00:15` (`AllL2ISs`). Any router noticing missing/older entries sends a compact **PSNP** requesting strictly those specific LSPs—guaranteeing convergence even after transient Layer-2 packet drops without explicit per-LSP ACK timers!
- **Overload Bit (`OL = 1` / `set-overload-bit on-startup`)**: While an edge router boots and establishes iBGP/eBGP sessions ($t < T_{\text{bgp\_conv}}$), advertising `OL = 1` inside its `LSP` forces all neighbor SPF runs to treat the router as a **stub leaf only** (refusing transit traffic across it):
  $$\forall (u, v) \in G \text{ traversing } r : \quad \text{OL}(r) = 1 \implies \text{TransitCost}(u \to r \to v) = \infty$$
  eliminating BGP-over-IGP boot blackholes!

---

## 4. Compilable Systems C Implementation: IS-IS NET Parser, Wide Metric & TLV Frame Serializer

The following compilable C program parses ISO NSAP NET addresses (`49.0001.1921.6800.1001.00`), extracts Area ID + 6-byte System ID + NSEL, validates `L1` vs `L2` compatibility, and serializes an authentic **IS-IS TLV 135 (Wide IPv4 Reachability)** with `U/D` loop-prevention bit into binary wire format:

```c
/*
 * isis_tlv_engine.c - Compilable ISO NSAP NET Parser & TLV 135 Wide Metric Encoder
 * Compile: gcc -O2 -Wall -Wextra -pthread isis_tlv_engine.c -o isis_tlv_engine
 */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct isis_net_addr {
    uint8_t raw[20];
    size_t  total_len;
    size_t  area_len;
    uint8_t sys_id[6];
    uint8_t nsel;
};

static int parse_net(const char *net_str, struct isis_net_addr *out) {
    char hex_only[42];
    size_t k = 0;
    for (const char *p = net_str; *p && k < 40; ++p) {
        if (*p != '.') hex_only[k++] = *p;
    }
    hex_only[k] = '\0';
    if (k < 16 || (k % 2) != 0) return -1;

    out->total_len = k / 2;
    if (out->total_len < 8 || out->total_len > 20) return -1;

    for (size_t i = 0; i < out->total_len; ++i) {
        unsigned int val = 0;
        sscanf(&hex_only[i * 2], "%2x", &val);
        out->raw[i] = (uint8_t)val;
    }
    out->area_len = out->total_len - 7;
    memcpy(out->sys_id, &out->raw[out->area_len], 6);
    out->nsel = out->raw[out->total_len - 1];
    return 0;
}

/* Encode TLV 135: 4-byte Metric + 1-byte Control ([U/D bit][SubTLV bit][PrefixLen]) + Var Prefix */
static size_t encode_tlv135(uint8_t *buf, uint32_t metric, int up_down_bit,
                            const char *ip_str, uint8_t plen) {
    struct in_addr ip;
    inet_pton(AF_INET, ip_str, &ip);
    uint8_t pbytes = (uint8_t)((plen + 7) / 8);

    buf[0] = 135;             /* TLV Type 135: Extended IP Reachability */
    buf[1] = 5 + pbytes;      /* TLV Payload Length */

    uint32_t m_be = htonl(metric);
    memcpy(buf + 2, &m_be, 4);
    buf[6] = (uint8_t)(((up_down_bit ? 1 : 0) << 7) | (plen & 0x3F));
    memcpy(buf + 7, &ip.s_addr, pbytes);

    return (size_t)(2 + buf[1]);
}

int main(void) {
    struct isis_net_addr n1, n2;
    parse_net("49.0001.1921.6800.1001.00", &n1);
    parse_net("49.0002.1921.6800.1002.00", &n2);

    printf("IS-IS Node 1: AreaLen=%zu B | SysID=%02x%02x.%02x%02x.%02x%02x | NSEL=%02x\n",
           n1.area_len, n1.sys_id[0], n1.sys_id[1], n1.sys_id[2],
           n1.sys_id[3], n1.sys_id[4], n1.sys_id[5], n1.nsel);

    int same_area = (n1.area_len == n2.area_len) && (memcmp(n1.raw, n2.raw, n1.area_len) == 0);
    printf("Adjacency Compatibility (49.0001 <-> 49.0002): %s (Level-1=%s, Level-2=ALLOWED)\n",
           same_area ? "SAME_AREA" : "CROSS_AREA", same_area ? "ALLOWED" : "BLOCKED");

    uint8_t tlv_wire[16];
    size_t wlen = encode_tlv135(tlv_wire, 1000, 1, "10.240.0.0", 16);
    printf("Encoded TLV 135 Wire Frame (%zu bytes): Metric=1000, U/D=1 (L2->L1 Leaked!), Prefix=10.240.0.0/16\n", wlen);
    return 0;
}
```

---

## 5. Production War Story: The Narrow Metric `63` Ceiling & Missing Overload-Bit Reboot Blackhole

### The Incident
A Tier-1 ISP migrating its 400G regional metro ring onto IS-IS encountered two catastrophic outages during a single week:
1. When an automated telemetry controller pushed `metric-style narrow` legacy configuration onto two older core PE routers, routes to half the customer POPs suddenly became unreachable or looped!
2. When a heavily loaded core P router (`CR-01`) rebooted after firmware patching, **100% of external customer traffic passing through `CR-01` dropped into a black hole for 45 seconds** right after `CR-01`'s links came up!

### The Investigation & Root Causes
1. **The Narrow-Metric (TLV 128) Silent Drop Trap**: Under legacy Narrow Metrics, link metrics cap at `63` (6 bits!), and routers running `metric-style narrow` **completely ignore TLV 22 and TLV 135**! Meanwhile, the 400G core used `metric-style wide` (`TLV 135`, link costs `10` to `10,000`). Because the two old PE routers emitted strictly TLV 128 while ignoring incoming TLV 135 announcements, the core and legacy routers couldn't compute paths across one another—shattering end-to-end MPLS LSP reachability!
2. **BGP Slow-Start vs. Instant IS-IS Convergence (Missing `OL` Bit)**: IS-IS converged in `300 ms` upon `CR-01` booting up—telling all neighbors *"I am the shortest transit node to the eastern fiber ring!"* Neighbors shifted 2 Tbps of traffic onto `CR-01` immediately. Unfortunately, `CR-01`'s BGP daemon still needed **45 seconds** to load 950,000 internet routes from Route Reflectors, dropping packets with `ICMP Unreachable` until BGP finished!

### The Remediation
- Locked every core and edge router strictly to `metric-style wide` globally (converting all neighbors to uniform TLV 22/135/236).
- Enabled **`set-overload-bit on-startup wait-for-bgp`** across every transit router so `CR-01` advertises `OL = 1` in its Level-2 LSP until BGP table convergence completes cleanly before accepting transit flows.
