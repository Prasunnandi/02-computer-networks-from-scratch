# Day 76: IPv6 Path MTU Discovery (PMTUD) & Packet Fragmentation

In IPv4, when a packet exceeded the Maximum Transmission Unit (MTU) of an intermediate link and the Don't Fragment (`DF`) bit was cleared, intermediate routers fragmented the packet in flight. While convenient, in-flight fragmentation imposed severe CPU and memory burdens on router control planes, introduced out-of-order reassembly latency, and degraded network throughput.

IPv6 completely eliminates intermediate router fragmentation. Intermediate IPv6 routers **never** fragment packets. If an IPv6 packet exceeds the egress interface MTU, the router immediately discards the packet and transmits an ICMPv6 **Packet Too Big (PTB)** message (Type 2, Code 0) back to the originating source, reporting the exact MTU of the constrained link. The sending host alone is responsible for performing **Path MTU Discovery (PMTUD)**, standardized in **RFC 8201**, and attaching the **Fragment Extension Header (Type 44)** at the source.

---

## 1. Architectural Anatomy: The ICMPv6 Packet Too Big Message

When an intermediate router receives an IPv6 packet whose length exceeds the link MTU, it generates an ICMPv6 Packet Too Big message formatted as follows:

```text
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Type (2)  |    Code (0)   |          Checksum             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             MTU                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    As much of invoking packet                 |
|               as possible without exceeding 1280 octets       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

1. **`Type`**: 2 (Packet Too Big).
2. **`Code`**: 0.
3. **`MTU` (32 bits)**: The exact Maximum Transmission Unit (in octets) of the bottleneck next-hop link.
4. **Invoking Packet Payload**: As much of the discarded IPv6 packet as possible (without the entire ICMPv6 packet exceeding the IPv6 minimum link MTU of 1280 octets), allowing the source to identify the offending flow (Source/Destination IP and TCP/UDP ports).

### The Invariant IPv6 Minimum MTU Rule
RFC 8200 dictates that every IPv6 link in the entire internet **must** support a minimum MTU of at least **1280 octets**. If a physical link layer cannot support 1280 octets natively, link-layer fragmentation (such as 6LoWPAN for IEEE 802.15.4) must be implemented transparently below the IPv6 layer.

---

## 2. Mathematical Formalization & Fragmentation Offsets

When an application generates a payload that must be transmitted across a path with $\text{PMTU} < \text{Packet Size}$, the source host fragments the upper-layer payload into chunks that fit within the bottleneck MTU.

### Header Overhead & Chunk Sizing
Let:
- $\text{PMTU}$: The discovered Path MTU.
- $H_{\text{base}} = 40\text{ octets}$: Fixed IPv6 Base Header size.
- $H_{\text{frag}} = 8\text{ octets}$: Fixed Fragment Extension Header size.
- $H_{\text{ext}}$: Total bytes of unfragmentable extension headers preceding the Fragment Header.
- $L_{\text{unfrag}} = H_{\text{base}} + H_{\text{ext}} + H_{\text{frag}}$: Total unfragmentable header size.

The maximum data payload $S_{\text{chunk}}$ that can fit in any single fragment must be 8-octet aligned (except for the final fragment) because the Fragment Offset field measures units of 8 octets:

$$S_{\text{chunk}} = \Big\lfloor \frac{\text{PMTU} - L_{\text{unfrag}}}{8} \Big\rfloor \times 8$$

### Fragment Offset Indexing
Let the total upper-layer fragmentable data have length $N$ octets.
The data is partitioned into $k$ fragments, indexed by $i \in \{0, 1, \dots, k-1\}$:
- Fragment $i$ carries $S_i$ bytes of payload.
- For $i < k-1$: $S_i = S_{\text{chunk}}$, and the More Fragments bit $M = 1$.
- For the final fragment $i = k-1$: $S_{k-1} = N - (k-1) \times S_{\text{chunk}}$, and $M = 0$.

The 13-bit **Fragment Offset** field in the Fragment Header for chunk $i$ is calculated as:
$$\text{Offset}_i = \frac{\sum_{j=0}^{i-1} S_j}{8} = \frac{i \times S_{\text{chunk}}}{8}$$

### Mathematical Comparison: Classical PMTUD vs. Packetization Layer PMTUD (PLPMTUD)
In classical PMTUD (RFC 8201), the host relies on ICMPv6 signaling:
$$\text{PMTU}_{t+1} = \min\big(\text{PMTU}_t, \, \text{MTU}_{\text{ICMPv6 PTB}}\big)$$

If an intermediate firewall drops ICMPv6 PTB packets, classical PMTUD fails catastrophically. To eliminate reliance on ICMPv6 feedback, RFC 4821 defines **Packetization Layer Path MTU Discovery (PLPMTUD)**. PLPMTUD models path MTU discovery as an iterative binary search executed directly at the transport layer (TCP/QUIC):

Let $[M_{\min}, M_{\max}]$ denote the search interval, where $M_{\min} = 1280$ octets (IPv6 architectural minimum) and $M_{\max} = \text{Interface MTU}$ (e.g. 1500 or 9000 octets).
1. The transport layer selects a probe packet size:
   $$M_{\text{probe}} = \Big\lfloor \frac{M_{\min} + M_{\max}}{2 \times 8} \Big\rfloor \times 8$$
2. The probe packet is transmitted with the Don't Fragment policy.
3. If the destination acknowledges the probe (via TCP cumulative ACK or QUIC ACK frame):
   $$M_{\min} \leftarrow M_{\text{probe}}$$
4. If the probe is lost after isolated retransmission timeouts (while smaller segments continue to be acknowledged):
   $$M_{\max} \leftarrow M_{\text{probe}} - 8$$
5. The search terminates when $M_{\max} - M_{\min} \le 8$, setting:
   $$\text{PMTU}_{\text{effective}} = M_{\min}$$

This closed-loop feedback loop guarantees discovery even across asymmetric, hostile, or ICMPv6-filtering networks.

---

## 3. The RFC 8201 PMTUD Algorithm & Cache Management

The host maintains an internal kernel Routing Table Destination Cache (`rt6_info` in Linux).

```mermaid
sequenceDiagram
    autonumber
    participant Host as Source Host (Kernel Stack)
    participant R1 as Router 1 (MTU: 1500)
    participant R2 as Router 2 (MTU: 1420 Bottleneck)
    participant Dest as Destination Server

    Host->>R1: IPv6 Packet (Size: 1500 octets, Payload: 1460)
    R1->>R2: Forward Packet (Size: 1500 octets)
    Note over R2: Packet (1500) > Link MTU (1420)! Discard Packet.
    R2-->>Host: ICMPv6 Packet Too Big (Type: 2, MTU: 1420)
    Note over Host: Update PMTU Cache for Dest -> 1420 octets
    Host->>R1: Fragment 1 (Size: 1416 octets, M=1, Offset=0)
    Host->>R1: Fragment 2 (Size: 132 octets, M=0, Offset=171)
    R1->>R2: Forward Fragment 1 & 2
    R2->>Dest: Forward Fragment 1 & 2
    Note over Dest: Reassemble Fragments using Identification tag
```

### Path MTU Expiration & Recovery
Because routing topologies fluctuate over time (e.g. link rerouting over a higher-bandwidth 1500 or 9000-byte jumbo link), the cached PMTU estimate is not permanent. RFC 8201 specifies that after a period of approximately 10 minutes, the host resets its cached PMTU upward to test if the bottleneck has cleared.

---

## 4. Linux Kernel C Data Structures

The Linux kernel implements ICMPv6 Packet Too Big and Fragment Headers in `<linux/ipv6.h>` and `<net/ipv6.h>`:

```c
/* ICMPv6 Packet Too Big Header (RFC 4443) */
struct icmp6_ptb {
    __u8    type;       /* 2 = Packet Too Big */
    __u8    code;       /* 0 */
    __sum16 cksum;      /* Checksum */
    __be32  mtu;        /* Discovered Next-Hop Link MTU */
} __attribute__((packed));

/* IPv6 Fragment Extension Header (Type 44, RFC 8200) */
struct ip6_frag {
    __u8    nexthdr;    /* Next Header protocol (e.g. 6 for TCP) */
    __u8    reserved;   /* Reserved 8 bits (must be 0) */
    __be16  frag_off;   /* High 13 bits: Offset (units of 8 octets)
                         * Low 1 bit: M (More Fragments) flag
                         * Low 2-1 bits: Reserved */
    __be32  identification; /* 32-bit unique fragment ID */
} __attribute__((packed));

#define IP6_MF      0x0001  /* More Fragments flag mask */
#define IP6_OFFSET  0xFFF8  /* Fragment Offset mask */

/* Linux Kernel IPv6 Fragment Reassembly Queue Descriptor (`net/ipv6/reassembly.c`) */
struct frag_queue {
    struct inet_frag_queue  q;          /* Generic fragment queue control block */
    __be32                  id;         /* 32-bit Identification tag */
    struct in6_addr         saddr;      /* Source IPv6 Address */
    struct in6_addr         daddr;      /* Destination IPv6 Address */
    __u32                   user;       /* User context / namespace */
    __u8                    ecn;        /* Explicit Congestion Notification bits */
};
```

### Linux Kernel Memory & Reassembly Tunables
The kernel maintains global limits to prevent fragmented packet memory exhaustion attacks:
```bash
# Maximum memory allocated to IPv6 fragment reassembly queues (bytes)
sysctl -w net.ipv6.ip6frag_high_thresh=4194304  # 4 MB
sysctl -w net.ipv6.ip6frag_low_thresh=3145728   # 3 MB

# Maximum seconds to wait for missing fragments before dropping queue and issuing ICMPv6 Time Exceeded
sysctl -w net.ipv6.ip6frag_time=60              # 60 seconds
```
```

---

## 5. Compilable Systems C Implementation: Fragment Header Construction & Slicing

The following compilable C program demonstrates calculating 8-octet aligned fragment offsets and constructing an authentic IPv6 Fragment Extension Header:

```c
/*
 * ipv6_fragmenter.c - Compilable IPv6 Packet Fragmentation Slicer
 * Compile: gcc -O2 -Wall -Wextra -pthread ipv6_fragmenter.c -o ipv6_fragmenter
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>

#define NEXT_HEADER_FRAGMENT 44
#define NEXT_HEADER_TCP      6
#define IPV6_BASE_HDR_LEN    40
#define FRAG_HDR_LEN         8

struct ip6_frag_wire {
    uint8_t  next_header;
    uint8_t  reserved;
    uint16_t frag_offset_and_flags;
    uint32_t identification;
} __attribute__((packed));

int main(void) {
    uint32_t discovered_pmtu = 1420; /* Bottleneck MTU */
    size_t total_payload = 3000;     /* 3000 bytes upper-layer TCP payload */
    uint32_t frag_id = 0xDEADBEEF;

    /* Unfragmentable header size: Base (40) + Frag Hdr (8) = 48 bytes */
    size_t unfrag_len = IPV6_BASE_HDR_LEN + FRAG_HDR_LEN;
    size_t max_chunk = ((discovered_pmtu - unfrag_len) / 8) * 8;

    printf("IPv6 PMTU Slicing Details:\n");
    printf("  Discovered PMTU: %u bytes\n", discovered_pmtu);
    printf("  Unfragmentable Overhead: %zu bytes\n", unfrag_len);
    printf("  Maximum 8-Byte Aligned Payload Chunk: %zu bytes\n", max_chunk);
    printf("  Total Payload to Fragment: %zu bytes\n\n", total_payload);

    size_t bytes_sent = 0;
    int chunk_index = 0;

    while (bytes_sent < total_payload) {
        size_t remaining = total_payload - bytes_sent;
        size_t this_chunk = (remaining > max_chunk) ? max_chunk : remaining;
        int more_fragments = (bytes_sent + this_chunk < total_payload) ? 1 : 0;
        uint16_t offset_8octet = (uint16_t)(bytes_sent / 8);

        struct ip6_frag_wire fhdr;
        fhdr.next_header = NEXT_HEADER_TCP;
        fhdr.reserved = 0;
        /* High 13 bits: offset, Low 1 bit: M flag */
        fhdr.frag_offset_and_flags = htons((offset_8octet << 3) | (more_fragments & 0x1));
        fhdr.identification = htonl(frag_id);

        printf("Fragment #%d:\n", chunk_index);
        printf("  Wire Size: %zu bytes (Base: 40 + FragHdr: 8 + Payload: %zu)\n",
               IPV6_BASE_HDR_LEN + FRAG_HDR_LEN + this_chunk, this_chunk);
        printf("  Offset in 8-byte units: %u (Byte Offset: %zu)\n", offset_8octet, bytes_sent);
        printf("  More Fragments (M flag): %d\n", more_fragments);
        printf("  Raw frag_offset_and_flags field: 0x%04X\n\n", ntohs(fhdr.frag_offset_and_flags));

        bytes_sent += this_chunk;
        chunk_index++;
    }

    return 0;
}
```

---

## 6. Production War Story: The Silent PMTUD Black Hole Debacle

### The Incident
A prominent Software-as-a-Service (SaaS) provider migrated their public API from IPv4 to dual-stack IPv4/IPv6. Within hours of turning on IPv6 DNS AAAA records, customer support received thousands of complaints from users on mobile cellular networks and overseas enterprise connections.

Customers reported that initial API authentication and health-check endpoints functioned perfectly, but larger queries (such as retrieving JSON database dumps or uploading images) would hang indefinitely until the HTTP connection timed out.

### The Investigation
Engineers ran packet traces on both client workstations and cloud load balancers:
1. `GET /api/v1/health` (Small response: 180 bytes) succeeded immediately on IPv6.
2. `GET /api/v1/data` (Large response: 45,000 bytes) sent a series of initial TCP segments.
3. The client sent a TCP ACK for the first 1440 bytes, but no subsequent data packets ever reached the client.
4. The server's TCP stack entered a loop of retransmissions: after 1 second, it retransmitted segment #2, doubled its RTO, retransmitted again, and eventually tore down the socket with a connection timeout.

### The Root Cause: ICMPv6 Packet Too Big Filtering
The cloud provider's perimeter security firewall was configured with an overly aggressive legacy firewall rule:
```text
DROP ALL ICMP TRAFFIC (Rule: Prevent Ping Sweeps and ICMP Smurf Attacks)
```

In IPv4, dropping ICMP Echo Request/Reply causes minimal damage. However, in IPv6, ICMPv6 is not an optional diagnostic tool; it is an intrinsic part of the network layer.
When the SaaS server pushed 1500-byte packets out to the mobile client, an intermediate cellular gateway operating over a GRE tunnel with MTU `1420` dropped the packet and returned an ICMPv6 Packet Too Big message (Type 2).

Because the SaaS perimeter firewall dropped all ICMPv6 unconditionally:
- The server never received the ICMPv6 Packet Too Big notification.
- The server never reduced its PMTU from 1500 to 1420.
- The server continued retransmitting 1500-byte packets, which the cellular gateway dropped repeatedly.
This phenomenon is known as a **PMTUD Black Hole** (documented in RFC 2923 and RFC 4821).

### The Remediation
1. **Unconditional ICMPv6 Type 2 Whitelisting**: Perimeter firewalls were updated to explicitly permit ICMPv6 Type 2 (Packet Too Big) and Type 3 (Time Exceeded):
   ```bash
   ip6tables -A INPUT -p icmpv6 --icmpv6-type packet-too-big -j ACCEPT
   ip6tables -A INPUT -p icmpv6 --icmpv6-type time-exceeded -j ACCEPT
   ```
2. **Path MTU Discovery Verification (RFC 4821 PLPMTUD)**: Linux kernel TCP options were enabled to discover path MTUs at the transport layer using packet loss heuristics rather than relying solely on ICMP feedback:
   ```bash
   sysctl -w net.ipv4.tcp_mtu_probing=1
   ```
