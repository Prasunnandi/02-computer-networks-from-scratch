# Day 86: BGP-4: Autonomous Systems (ASNs), eBGP vs. iBGP & TCP Transport

While Interior Gateway Protocols (OSPF, IS-IS) route packets across trusted links inside a single organization using shortest-metric SPF trees, the public internet comprises over 75,000 independent, mutually distrusting administrative networks known as **Autonomous Systems (ASes)**. **Border Gateway Protocol v4 (BGP-4, RFC 4271)** is a **Path-Vector** routing protocol operating reliably atop **TCP Port 179**. Instead of chasing bandwidth metrics or flooding link-state topologies, BGP exchanges policy-driven Network Layer Reachability Information (NLRI), tracks 16-bit and 32-bit **Autonomous System Numbers (ASNs, RFC 6793)**, separates inter-AS **eBGP** (`AD = 20`, TTL=1 default) from intra-AS **iBGP** (`AD = 200`, Split-Horizon full-mesh rule), and synchronizes sessions through a strict **6-State BGP FSM**.

---

## 1. BGP Architecture: Path-Vector Peering, eBGP vs. iBGP & 6-State FSM

Notice how fundamentally **eBGP** (between different ASes) and **iBGP** (within the same AS) differ despite sharing identical RFC 4271 wire frames:

```text
+---------------------------------------------------------------------------------------------------+
|                             eBGP vs. iBGP Operational Divergence                                  |
+---------------------------------------------------------------------------------------------------+
| Property              | eBGP (External BGP: AS_peer != AS_local) | iBGP (Internal: AS_peer == AS)   |
+-----------------------+----------------------------------------+----------------------------------+
| Admin Distance (AD)   | 20 (Very trusted; beats IGP!)          | 200 (Yields to internal OSPF!)   |
| Default IP TTL        | 1 (Requires ebgp-multihop for Loopback)| 255 (Routes recursively via IGP!) |
| AS_PATH Loop Guard    | Prepends own ASN on egress; drops own! | Does NOT touch AS_PATH!          |
| Split-Horizon / Mesh  | Re-advertises freely (policy filter)   | STRICT: Never re-advertises iBGP |
|                       |                                        | routes to another iBGP neighbor! |
| NEXT_HOP Handling     | Updates NEXT_HOP to own egress IP      | Preserves external eBGP NEXT_HOP |
+---------------------------------------------------------------------------------------------------+
```

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Connect : Start Event -> Initiate TCP SYN to Port 179
    Connect --> OpenSent : TCP 3-Way Handshake succeeds -> Send OPEN
    Connect --> Active : TCP ConnectRetry timer fires (Stuck flapping here on firewall/ASN bugs!)
    Active --> OpenSent : Retried TCP Handshake succeeds -> Send OPEN
    OpenSent --> OpenConfirm : Validated OPEN (Version=4, MyASN match, HoldTime, Capabilities) -> KEEPALIVE
    OpenConfirm --> Established : Received peer KEEPALIVE -> Exchange UPDATEs!
    Established --> Idle : HoldTimer (180s) expires OR Error NOTIFICATION -> Tear down TCP & drop routes
```

### Why iBGP Forbids Re-Advertising Learned iBGP Routes (Split-Horizon Loop Guard)
Because **iBGP does NOT prepend ASNs into `AS_PATH`** (all iBGP speakers share the exact same ASN!), iBGP cannot rely on `AS_PATH` loop detection internally! Therefore, RFC 4271 mandates the **iBGP Split-Horizon Rule**: a router learning a prefix via iBGP **MUST NEVER forward that route to another iBGP neighbor**. Consequently, an AS running flat iBGP requires a complete $N(N-1)/2$ **full mesh** of TCP sessions (plus IGP reachability inside the AS to resolve preserved external `NEXT_HOP` addresses, or `next-hop-self`).

---

## 2. BGP-4 Wire Formats, ASN Allocations & C Structures (RFC 4271 & RFC 6793)

### A. 19-Byte Common BGP Header & `OPEN` / `NOTIFICATION` Frames

Every BGP message starts with an invariant 19-byte header (`16-byte all-0xFF Marker` + `2-byte Length [19..4096]` + `1-byte Type`):

```c
#include <stdint.h>

#define BGP_PORT           179
#define BGP_MAX_MSG_LEN    4096
#define BGP_MARKER_LEN     16
#define BGP_AS_TRANS       23456U /* Placeholder 16-bit ASN signaling 32-bit AS4_PATH! */

enum bgp_msg_type {
    BGP_MSG_OPEN         = 1,
    BGP_MSG_UPDATE       = 2,
    BGP_MSG_NOTIFICATION = 3,
    BGP_MSG_KEEPALIVE    = 4,  /* Literally JUST the 19-byte header with length=19! */
    BGP_MSG_ROUTE_REFRESH= 5
};

/* 19-Byte Invariant BGP Message Header (Network Byte Order) */
struct bgp_common_hdr {
    uint8_t  marker[BGP_MARKER_LEN]; /* Fixed 0xFF x 16 bytes (sync/legacy auth marker) */
    uint16_t length;                 /* Total message bytes: 19 <= length <= 4096 */
    uint8_t  type;                   /* 1=OPEN, 2=UPDATE, 3=NOTIFICATION, 4=KEEPALIVE */
} __attribute__((packed));

/* BGP OPEN Message Body (RFC 4271 Section 4.2, min 10 bytes after 19B header) */
struct bgp_open_msg {
    uint8_t  version;        /* Must be 4 */
    uint16_t my_as_16;       /* 16-bit ASN (OR AS_TRANS = 23456 if 32-bit ASN > 65535!) */
    uint16_t hold_time;      /* Proposed seconds (0 or >= 3s; standard 180s or 90s) */
    uint32_t bgp_identifier; /* 32-bit Router ID (usually highest loopback IPv4) */
    uint8_t  opt_param_len;  /* Byte length of Optional Parameters / Capabilities (TLV 2) */
} __attribute__((packed));

/* BGP Capability TLV (Opt Param Type 2, Code 65 = 4-Octet ASN per RFC 6793!) */
struct bgp_cap_as4 {
    uint8_t  opt_type;       /* 2 = Capability */
    uint8_t  opt_len;        /* 6 */
    uint8_t  cap_code;       /* 65 = Support for 4-octet AS numbers */
    uint8_t  cap_len;        /* 4 */
    uint32_t my_as_32;       /* Full 32-bit Autonomous System Number (e.g. 4200000100) */
} __attribute__((packed));
```

### B. IANA 16-Bit vs. 32-Bit ASN Numbering Plan (`RFC 6996` & `RFC 7300`)

| ASN Numeric Range | Classification & Standard Scope |
| :--- | :--- |
| **`0`, `23456`, `65535`, `4294967295`** | Reserved (`AS_TRANS = 23456` bridges 2-byte/4-byte legacy speakers) |
| **`1` – `64495`** | Public 16-bit Global Internet ASNs |
| **`64496` – `64511`** & **`65536` – `65551`** | Documentation & Sample Examples (RFC 5398) |
| **`64512` – `65534`** | Private 16-bit ASNs (Never leaked to public internet!) |
| **`4200000000` – `4294967294`** | Private 32-bit ASNs (Hyperscale BGP-in-Datacenter Clos fabrics, RFC 6996) |

---

## 3. Mathematical Formalization: BGP Hold Timer Negotiation, Collision & iBGP Full-Mesh Scaling

### A. Hold Time Agreement & Keepalive Cadence
Suppose Peer $A$ proposes Hold Time $H_A$ and Peer $B$ proposes $H_B$ inside their `OPEN` messages. RFC 4271 mandates negotiating the minimum non-negative timeout:
$$H_{\text{eff}} = \min(H_A, H_B)$$
If $H_{\text{eff}} \notin \{0\} \cup [3, 65535]$, peers send `NOTIFICATION (Code 2, Subcode 6: Unacceptable Hold Time)` and drop TCP. Otherwise, Keepalives transmit at one-third of the effective Hold Time:
$$T_{\text{keepalive}} = \begin{cases} \lfloor H_{\text{eff}} / 3 \rfloor & \text{if } H_{\text{eff}} > 0 \\ 0 \; (\text{Disabled}) & \text{if } H_{\text{eff}} == 0 \end{cases}$$

### B. Symmetric Open Collision Detection (`BGP ID` Tie-Break)
Because both BGP speakers execute active TCP `connect()` concurrently toward peer port `179`, **two parallel TCP connections** frequently reach `OpenConfirm` simultaneously! RFC 4271 breaks this race cleanly using **Router ID (`bgp_identifier`)** numerical comparison:
- Compare `local_bgp_id` vs `remote_bgp_id` as unsigned 32-bit integers:
  $$\text{Winner} = \max\big(\text{BGP\_ID}_{\text{local}}, \; \text{BGP\_ID}_{\text{remote}}\big)$$
- The session initiated by the speaker with the **higher** BGP Identifier stays `Established`; the duplicate session receives `NOTIFICATION (Connection Collision Resolution)` and closes cleanly—preventing duplicate state churn!

### C. Quadratic $N(N-1)/2$ iBGP Mesh Scaling Bound & Synchronization Failure Risk
In a pure iBGP full mesh across $N$ core/edge routers inside AS `65001`:
$$E_{\text{iBGP}} = \frac{N(N-1)}{2}$$
At $N = 10$ routers, $E = 45$ TCP sessions. At $N = 500$ routers inside a Tier-1 ISP, $E = \mathbf{124,750}$ iBGP sessions—forcing every route flap to replicate 500x per edge router! Furthermore, if an iBGP-speaking AS has transit routers *without* BGP (`no synchronization` enabled on modern BGP), internal transit nodes must still hold an IGP route OR tunnel via MPLS/GRE, otherwise data-plane IP lookup drops packets mid-AS!

---

## 4. Compilable Systems C Implementation: RFC 4271 BGP `OPEN` & 32-Bit ASN Wire Codec

The following compilable C program constructs an authentic BGP-4 `OPEN` packet carrying the 16-byte `0xFF` marker, `AS_TRANS = 23456` placeholder for 4-byte ASN `4200000100`, Capability Option `65` (RFC 6793), and Hold Time negotiation (`min(H_A, H_B)`), then parses the binary stream and validates `KEEPALIVE` message framing:

```c
/*
 * bgp_open_codec.c - Compilable RFC 4271 / RFC 6793 BGP-4 OPEN & 4-Byte ASN Codec
 * Compile: gcc -O2 -Wall -Wextra -pthread bgp_open_codec.c -o bgp_open_codec
 */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BGP_AS_TRANS 23456U

struct bgp_hdr {
    uint8_t  marker[16];
    uint16_t length;
    uint8_t  type;
} __attribute__((packed));

struct bgp_open_body {
    uint8_t  version;
    uint16_t my_as_16;
    uint16_t hold_time;
    uint32_t bgp_id;
    uint8_t  opt_len;
} __attribute__((packed));

struct bgp_cap_as4_tlv {
    uint8_t  opt_type;  /* 2 = Capabilities */
    uint8_t  opt_len;   /* 6 */
    uint8_t  cap_code;  /* 65 = 4-Byte ASN */
    uint8_t  cap_len;   /* 4 */
    uint32_t as32;
} __attribute__((packed));

int main(void) {
    uint32_t local_asn = 4200000100U; /* 32-bit Private Leaf ASN (RFC 6996) */
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));

    size_t total_len = sizeof(struct bgp_hdr) + sizeof(struct bgp_open_body) + sizeof(struct bgp_cap_as4_tlv);

    struct bgp_hdr *hdr = (struct bgp_hdr *)buf;
    memset(hdr->marker, 0xFF, 16);
    hdr->length = htons((uint16_t)total_len);
    hdr->type = 1; /* BGP OPEN */

    struct bgp_open_body *op = (struct bgp_open_body *)(buf + sizeof(struct bgp_hdr));
    op->version = 4;
    op->my_as_16 = htons(local_asn > 65535U ? (uint16_t)BGP_AS_TRANS : (uint16_t)local_asn);
    op->hold_time = htons(90);
    inet_pton(AF_INET, "10.255.0.1", &op->bgp_id);
    op->opt_len = (uint8_t)sizeof(struct bgp_cap_as4_tlv);

    struct bgp_cap_as4_tlv *cap = (struct bgp_cap_as4_tlv *)(buf + sizeof(struct bgp_hdr) + sizeof(struct bgp_open_body));
    cap->opt_type = 2;
    cap->opt_len = 6;
    cap->cap_code = 65;
    cap->cap_len = 4;
    cap->as32 = htonl(local_asn);

    /* Parse and inspect effective ASN + Keepalive cadence */
    uint16_t wire_as16 = ntohs(op->my_as_16);
    uint32_t effective_asn = (wire_as16 == BGP_AS_TRANS) ? ntohl(cap->as32) : wire_as16;
    uint16_t peer_hold = 180;
    uint16_t eff_hold = (ntohs(op->hold_time) < peer_hold) ? ntohs(op->hold_time) : peer_hold;

    printf("Constructed BGP-4 OPEN Message (%zu bytes):\n", total_len);
    printf("  Header Marker Valid: 0xFFx16 | Type: %u (OPEN)\n", hdr->type);
    printf("  Wire 16-bit AS: %u (AS_TRANS) | Capability 65 True 32-bit AS: %u\n",
           wire_as16, effective_asn);
    printf("  Negotiated HoldTime: min(90, 180) = %u s (Keepalive every %u s)\n",
           eff_hold, eff_hold / 3);
    return 0;
}
```

---

## 5. Production War Story: The eBGP Loopback `TTL=1` Blackout & Missing `next-hop-self` iBGP Trap

### The Incident
A SaaS provider provisioned dual redundant `eBGP` links to an upstream Tier-1 transit carrier (`AS 3356`) terminating onto two edge border routers (`Edge-A` and `Edge-B`) running `iBGP` inside `AS 65100`. Two puzzling failures occurred concurrently on cutover night:
1. To maintain session stability across redundant physical links, the engineer peered `eBGP` using **Loopback interfaces (`198.51.100.1 <-> 203.0.113.1`)**, yet the eBGP session stayed stuck permanently in **`Idle` / `Active`** even though `ping` between those loopbacks succeeded with 0% loss!
2. Once eBGP connected and received the full internet routing table on `Edge-A`, internal iBGP neighbor `Edge-B` saw the routes inside `show bgp ipv4 unicast` marked **inaccessible (`next-hop` unroutable)** and failed to install a single BGP route into its kernel FIB!

### The Investigation & Root Causes
1. **eBGP `TTL = 1` Default Drops Loopback-to-Loopback Packets**: Unlike iBGP (`TTL = 255`), eBGP originates all TCP packets with **IP `TTL = 1`** as a security mechanism (**GTSM / direct-link assumption**). When `Edge-A` addressed its TCP `SYN` to the remote router's Loopback `203.0.113.1`, the remote router decremented `TTL` upon ingress before delivering to the local loopback process (`TTL: 1 -> 0`) or dropped it because no `ebgp-multihop 2` (or `disable-connected-check`) was configured!
2. **iBGP Preserves External `NEXT_HOP` (`198.51.100.2`) Without Advertising Transit `/30`**: Per RFC 4271, `Edge-A` keeps the upstream ISP's external `/30` WAN IP (`198.51.100.2`) as `NEXT_HOP` when forwarding eBGP routes over `iBGP` to `Edge-B`. Because `AS 65100` hadn't redistributed that external ISP `/30` into OSPF, `Edge-B` couldn't recursively resolve `198.51.100.2` and declared every BGP route invalid!

### The Remediation
- Added `neighbor 203.0.113.1 ebgp-multihop 2` (plus strict GTSM `ttl-security hops 1` where supported) cleanly restoring loopback peering.
- Enabled **`neighbor <iBGP-peer> next-hop-self`** on every ASBR/edge router so `Edge-A` rewrites external `NEXT_HOP` to its own IGP-reachable Loopback IP before propagating routes across `iBGP`.
