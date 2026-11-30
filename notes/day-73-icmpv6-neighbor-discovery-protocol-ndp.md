# Day 73: ICMPv6 Neighbor Discovery Protocol (NDP) & Neighbor Cache

In IPv4 networks, local link-layer address resolution, router discovery, and network parameter dissemination were fragmented across distinct, disparate protocols: the Address Resolution Protocol (ARP) operated directly over raw Ethernet frames (EtherType `0x0806`), the Internet Control Message Protocol (ICMPv4) handled errors and redirects, and the Dynamic Host Configuration Protocol (DHCPv4) broadcasted network configurations. IPv6 consolidates all layer-2 and layer-3 local discovery mechanisms into a single, unified protocol: the **Neighbor Discovery Protocol (NDP)**, standardized in **RFC 4861**, operating entirely within **ICMPv6** (IPv6 Next Header `58`).

NDP completely eliminates layer-2 broadcast storms by replacing unconstrained Ethernet broadcasts with targeted **Solicited-Node Multicast** groups. Furthermore, NDP formalizes neighbor tracking through a deterministic five-state kernel state machine that actively verifies bidirectional link-layer reachability.

---

## 1. Architectural Foundation & ICMPv6 Message Types

NDP defines five core ICMPv6 message types operating with a mandatory IPv6 Hop Limit of `255` (enforced as a security mechanism to guarantee that NDP packets originate exclusively from on-link nodes and were not forwarded across a router):

| ICMPv6 Type | Name | Purpose | Destination Address |
| :--- | :--- | :--- | :--- |
| **133** | Router Solicitation (RS) | Hosts request immediate Router Advertisements | All-Routers Multicast (`ff02::2`) |
| **134** | Router Advertisement (RA) | Routers advertise prefixes, MTU, hop limits, flags | All-Nodes Multicast (`ff02::1`) or Host Unicast |
| **135** | Neighbor Solicitation (NS) | Address resolution & Duplicate Address Detection | Solicited-Node Multicast (`ff02::1:ffxx:xxxx`) |
| **136** | Neighbor Advertisement (NA) | Response to NS, or gratuitous link update | Sender of NS (unicast) or All-Nodes (`ff02::1`) |
| **137** | Redirect | Routers inform hosts of a better first-hop router | Offending Host Unicast Address |

```text
+-----------------------------------------------------------------------------------+
|                           IPv6 Base Header (40 Bytes)                             |
| Source: fe80::100                 Destination: ff02::1:ff00:200                   |
| Hop Limit: 255                    Next Header: 58 (ICMPv6)                        |
+-----------------------------------------------------------------------------------+
|                         ICMPv6 Header (4 Bytes)                                   |
| Type: 135 (Neighbor Solicitation) Code: 0             Checksum: 0x4A1F            |
+-----------------------------------------------------------------------------------+
| Reserved (4 Bytes) = 0x00000000                                                   |
+-----------------------------------------------------------------------------------+
| Target Address (16 Bytes): 2001:db8::200                                          |
+-----------------------------------------------------------------------------------+
| Options: Source Link-Layer Address (Type 1, Length 1 [8 octets]) = 00:1a:2b:3c:4d:5e |
+-----------------------------------------------------------------------------------+
```

---

## 2. Mathematical Formalization: Solicited-Node Multicast & L2 MAC Mapping

In IPv4 ARP, a host seeking the MAC address of `192.168.1.50` broadcasts an ARP Request to the MAC destination `ff:ff:ff:ff:ff:ff`. Every single Network Interface Card (NIC) on the broadcast domain must interrupt its host CPU to inspect and discard the packet if the target IP does not match.

In IPv6, an NS packet targets the **Solicited-Node Multicast Address**. This address is formed mathematically by taking the fixed 104-bit prefix `ff02::1:ff00:0/104` and appending the low-order 24 bits of the target IPv6 address.

### Mathematical Derivation of the IPv6 Multicast Address
Let $A$ be a 128-bit target IPv6 address represented as a bit vector:
$$A = [a_{127}, a_{126}, \dots, a_{1}, a_{0}]$$

The Solicited-Node Multicast address $S(A)$ is defined as:
$$S(A) = \text{0xFF0200000000000000000001FF} \mathbin{\Vert} (A \pmod{2^{24}})$$

Where $\mathbin{\Vert}$ denotes bitwise concatenation.

### Ethernet Multicast MAC Mapping
Ethernet interfaces register hardware multicast hash filters in their NIC ASICs according to RFC 2464. The 48-bit Ethernet multicast destination address $M(S)$ is constructed by taking the fixed 16-bit prefix `33-33` and appending the lowest 32 bits of the IPv6 multicast destination:
$$M(S) = \text{0x3333} \mathbin{\Vert} (S(A) \pmod{2^{32}})$$

Because the upper 8 bits of the lowest 32 bits of $S(A)$ are fixed to `0xFF`, the resulting Ethernet MAC destination is:
$$M(S) = \text{33:33:FF:} \, [a_{23 \dots 16}] \text{:} \, [a_{15 \dots 8}] \text{:} \, [a_{7 \dots 0}]$$

### Example Mapping Calculation
Suppose the target address is $A = \text{2001:db8:85a3::8a2e:370:7334}$.
1. Extract the low-order 24 bits:
   $$\text{70:7334}_{16} = \text{0x707334}$$
2. Form the Solicited-Node Multicast IPv6 address:
   $$S(A) = \text{ff02::1:ff70:7334}$$
3. Form the Ethernet Multicast MAC address:
   $$M(S) = \text{33:33:ff:70:73:34}$$

Only the destination host whose interface matches this 24-bit hash filter wakes up its hardware packet parser; all non-matching hosts on the switch discard the frame directly at the layer-2 NIC ASIC without consuming CPU cycles.

---

## 3. The RFC 4861 Neighbor Cache State Machine

The Linux kernel maintains an internal Neighbor Cache (`struct neighbour`) that models the lifecycle of on-link peers across five formal states:

```mermaid
stateDiagram-v2
    [*] --> INCOMPLETE : Send NS to Solicited-Node Multicast
    INCOMPLETE --> REACHABLE : Receive Valid NA with Target L2
    INCOMPLETE --> [*] : RetransTimer Exceeded (Max Retries)
    REACHABLE --> STALE : ReachableTime Timer Expires
    STALE --> DELAY : Outbound Packet Sent (Start 5s Delay)
    DELAY --> PROBE : No Unicast Confirmation Received
    DELAY --> REACHABLE : Upper-Layer Reachability Hint (e.g. TCP ACK)
    PROBE --> REACHABLE : Receive Unicast NA
    PROBE --> [*] : MAX_UNICAST_SOLICIT Exceeded (Drop Neighbor)
```

### State Definitions & Kernel Semantics
1. **`INCOMPLETE`**: Address resolution is in flight. An NS has been multicast to the solicited-node group. No link-layer address is known yet. Outbound packets are queued in the transmission buffer.
2. **`REACHABLE`**: Bidirectional reachability is confirmed. Outbound packets are forwarded immediately without NS probing.
3. **`STALE`**: The `ReachableTime` timer has expired. Reachability is unconfirmed, but the cached MAC address is assumed valid. Outbound packets are transmitted without delay using the cached MAC; however, sending a packet triggers a transition to `DELAY`.
4. **`DELAY`**: Outbound transmission has started. The stack waits $5$ seconds (`DELAY_FIRST_PROBE_TIME`) for an upper-layer protocol confirmation (such as a TCP ACK establishing forward progress). If confirmed, it transitions directly back to `REACHABLE`.
5. **`PROBE`**: No upper-layer hint was received. The kernel transmits unicast NS probes directly to the cached MAC address at intervals of `RETRANS_TIMER` (typically 1000 ms) up to `MAX_UNICAST_SOLICIT` (typically 3 probes). If an NA arrives, it transitions to `REACHABLE`; otherwise, the neighbor entry is purged.

### ReachableTime Timer Jitter Formula
To prevent network synchronization storms where multiple hosts re-solicit neighbors simultaneously, RFC 4861 dictates that `ReachableTime` must be calculated as a uniform random variable centered around `BaseReachableTime` (default 30,000 ms):
$$T_{\text{reachable}} = \text{Uniform}(0.5 \times T_{\text{base}}, 1.5 \times T_{\text{base}})$$
$$\mathbb{E}[T_{\text{reachable}}] = T_{\text{base}} = 30\text{ seconds}$$

---

## 4. Linux Kernel C Data Structures

The Linux kernel implements NDP message structures in `<net/ndisc.h>` and `<linux/icmpv6.h>`.

```c
/* Representation of an ICMPv6 Neighbor Discovery Message */
struct nd_msg {
    struct icmp6hdr icmph;
    struct in6_addr target;
    __u8            opt[0];
};

/* ICMPv6 Header definition with bitfields */
struct icmp6hdr {
    __u8            icmp6_type;     /* 135 = NS, 136 = NA */
    __u8            icmp6_code;     /* 0 */
    __sum16         icmp6_cksum;    /* One's complement pseudo-header checksum */
    union {
        __be32      un_data32[1];
        __be16      un_data16[2];
        __u8        un_data8[4];
        struct {
#if defined(__LITTLE_ENDIAN_BITFIELD)
            __u32   reserved:29,
                    override:1,     /* NA Override flag */
                    solicited:1,    /* NA Solicited flag */
                    router:1;       /* NA Router flag */
#elif defined(__BIG_ENDIAN_BITFIELD)
            __u32   router:1,       /* NA Router flag */
                    solicited:1,    /* NA Solicited flag */
                    override:1,     /* NA Override flag */
                    reserved:29;
#else
#error "Please fix <asm/byteorder.h>"
#endif
        } nd_adv;
    } icmp6_dataun;
};

/* NDP Option Header (RFC 4861 Section 4.6) */
struct nd_opt_hdr {
    __u8            nd_opt_type;    /* 1 = Source L2, 2 = Target L2 */
    __u8            nd_opt_len;     /* In units of 8 octets */
} __attribute__((__packed__));
```

---

## 5. Compilable Systems C Implementation: Raw NDP Neighbor Solicitation Builder

The following compilable C program constructs an authentic ICMPv6 Neighbor Solicitation packet, computes the 16-bit ICMPv6 pseudo-header checksum, and demonstrates socket preparation.

```c
/*
 * ndp_solicit.c - Compilable ICMPv6 Neighbor Solicitation Builder
 * Compile: gcc -O2 -Wall -Wextra -pthread ndp_solicit.c -o ndp_solicit
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#define ICMP6_NEIGHBOR_SOLICIT 135
#define ND_OPT_SOURCE_LL_ADDR  1

/* IPv6 Pseudo-Header for Checksum Calculation (RFC 4443) */
struct ipv6_pseudo_header {
    struct in6_addr src;
    struct in6_addr dst;
    uint32_t        length;
    uint8_t         zeros[3];
    uint8_t         next_header;
} __attribute__((packed));

/* Complete Neighbor Solicitation Packet Wire Layout */
struct nd_solicit_packet {
    uint8_t         type;
    uint8_t         code;
    uint16_t        checksum;
    uint32_t        reserved;
    struct in6_addr target;
    uint8_t         opt_type;
    uint8_t         opt_len;
    uint8_t         src_mac[6];
} __attribute__((packed));

/* Standard 16-bit One's Complement Internet Checksum */
static uint16_t calculate_checksum(const void *buf, size_t len) {
    const uint16_t *data = (const uint16_t *)buf;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *data++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(const uint8_t *)data;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

int main(void) {
    struct nd_solicit_packet pkt;
    struct ipv6_pseudo_header pseudo;
    uint8_t pseudo_buf[sizeof(struct ipv6_pseudo_header) + sizeof(struct nd_solicit_packet)];

    memset(&pkt, 0, sizeof(pkt));
    memset(&pseudo, 0, sizeof(pseudo));

    /* 1. Target Address to Resolve: 2001:db8::10 */
    inet_pton(AF_INET6, "2001:db8::10", &pkt.target);

    /* 2. Source IPv6 Address: fe80::1 */
    inet_pton(AF_INET6, "fe80::1", &pseudo.src);

    /* 3. Destination IPv6: Solicited-Node Multicast ff02::1:ff00:10 */
    inet_pton(AF_INET6, "ff02::1:ff00:10", &pseudo.dst);

    /* 4. Construct NS Header Fields */
    pkt.type = ICMP6_NEIGHBOR_SOLICIT;
    pkt.code = 0;
    pkt.checksum = 0;
    pkt.reserved = 0;

    /* 5. Option: Source Link-Layer Address (Ethernet MAC: 00:11:22:33:44:55) */
    pkt.opt_type = ND_OPT_SOURCE_LL_ADDR;
    pkt.opt_len = 1; /* 1 unit = 8 octets */
    pkt.src_mac[0] = 0x00; pkt.src_mac[1] = 0x11; pkt.src_mac[2] = 0x22;
    pkt.src_mac[3] = 0x33; pkt.src_mac[4] = 0x44; pkt.src_mac[5] = 0x55;

    /* 6. Populate Pseudo-Header */
    pseudo.length = htonl((uint32_t)sizeof(pkt));
    pseudo.next_header = 58; /* IPPROTO_ICMPV6 */

    /* 7. Calculate Checksum over Pseudo-Header + ICMPv6 Packet */
    memcpy(pseudo_buf, &pseudo, sizeof(pseudo));
    memcpy(pseudo_buf + sizeof(pseudo), &pkt, sizeof(pkt));
    pkt.checksum = calculate_checksum(pseudo_buf, sizeof(pseudo_buf));

    printf("ICMPv6 Neighbor Solicitation Constructed:\n");
    printf("  Packet Size: %zu bytes\n", sizeof(pkt));
    printf("  ICMPv6 Type: %u (Neighbor Solicitation)\n", pkt.type);
    printf("  Calculated Checksum: 0x%04X\n", ntohs(pkt.checksum));
    printf("  Target Address: 2001:db8::10\n");
    printf("  Source L2 MAC Option: %02x:%02x:%02x:%02x:%02x:%02x\n",
           pkt.src_mac[0], pkt.src_mac[1], pkt.src_mac[2],
           pkt.src_mac[3], pkt.src_mac[4], pkt.src_mac[5]);

    return 0;
}
```

---

## 6. Production War Story: The Datacenter NDP Table Exhaustion Storm

### The Incident
A tier-1 cloud infrastructure provider suffered a catastrophic outage across an entire availability zone. Within minutes of a cluster migration script launching thousands of virtual machines, internal Kubernetes nodes lost communication with their default gateways. Network interfaces reported 100% packet drop, and Top-of-Rack (ToR) switches logged severe Control Plane Policing (CoPP) drops on their management supervisors.

### The Investigation
Site Reliability Engineers inspected the ToR switches and observed that the switch CPU was pinned at 100% utilization. Packet dumps taken at the router uplink revealed that the router was being flooded with tens of thousands of ICMPv6 Neighbor Solicitation packets per second.

The migration automation script had initiated a massive parallel port scan across the entire `/64` subnet (`2^64` addresses) to verify port reachability on newly spawned containers.
Because the scan probed non-existent IP addresses in sequence:
1. When the default gateway router received a packet for an unallocated address in the `/64` prefix, it was forced to allocate a new `INCOMPLETE` entry in its kernel Neighbor Cache.
2. The router transmitted an ICMPv6 Neighbor Solicitation to the corresponding Solicited-Node Multicast group.
3. Because the probed address did not exist, no host ever responded with an NA.
4. The router retransmitted NS probes at `RetransTimer` intervals (1 second) up to 3 times per unassigned IP.

### The Root Cause: The Giant `/64` Subnet State Exhaustion
In IPv4, an ARP scan across a `/24` subnet probes at most 254 addresses, easily fitting inside any switch's Ternary Content-Addressable Memory (TCAM) or kernel ARP table (typically 4,096 to 65,536 entries).

However, an IPv6 subnet contains $2^{64} = 18,446,744,073,709,551,616$ host addresses. When the scanning script generated 500,000 requests to unassigned addresses, the router's Neighbor Cache table overflowed its 65,536-entry limit. As a result:
- Existing valid entries for the Kubernetes worker nodes were evicted from the cache.
- The router could no longer resolve the MAC addresses of active cluster nodes.
- Legitimate production packets were dropped with "Neighbor cache table full" kernel errors.

### The Remediation
1. **Rate Limiting Neighbor Discovery**: The networking team enabled hardware rate limits on the ToR switches (`ipv6 nd raguard` and hardware rate-limiting of unresolved NS traffic to 100 packets/sec).
2. **Subnet Sizing for Point-to-Point Links**: Inter-switch and container link subnets were restricted to `/127` or `/112` prefixes rather than sprawling `/64` subnets where practical.
3. **Kernel Queue Tuning**: Linux kernel garbage collection thresholds were tuned via sysctl:
   ```bash
   sysctl -w net.ipv6.neigh.default.gc_thresh1=8192
   sysctl -w net.ipv6.neigh.default.gc_thresh2=16384
   sysctl -w net.ipv6.neigh.default.gc_thresh3=32768
   ```
