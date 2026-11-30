# Day 78: IPv6 Routing Extensions: OSPFv3 & Multiprotocol BGP (MP-BGP)

Routing in IPv4 was designed around subnets: protocols like OSPFv2 coupled network topology discovery directly to IPv4 subnet addresses. However, IPv6 networks operate with multi-homed interfaces, arbitrary link-local scopes, multiple global prefixes per link, and rapid address churn. To route IPv6 at scale, the internet upgraded both its Interior Gateway Protocols (IGP) and Exterior Gateway Protocols (EGP):
1. **OSPFv3 (RFC 5340)**: Overhauls the Open Shortest Path First protocol by running **per-link rather than per-subnet**, decoupling the physical network graph topology from IP prefix dissemination through dedicated **Link-LSAs** and **Intra-Area-Prefix-LSAs**.
2. **Multiprotocol BGP (MP-BGP, RFC 4760)**: Extends the Border Gateway Protocol with generic **Address Family Identifiers (AFI)** and **Subsequent Address Family Identifiers (SAFI)**, carrying IPv6 prefixes and dual next-hop attributes (`Global` + `Link-Local`) across internet backbones.

---

## 1. Architectural Anatomy: OSPFv3's Decoupled Topology Model

In OSPFv2 (IPv4), Router-LSAs and Network-LSAs advertised both the physical links between routers and the IPv4 subnet masks assigned to those links. If an administrator added, modified, or renumbered an IPv4 subnet on an interface, the entire OSPF area was forced to re-run Dijkstra's Shortest Path First (SPF) algorithm, spiking CPU usage on every router in the area.

OSPFv3 completely decouples topology calculation from IP address announcement:
- **Topology Graph $G = (V, E)$**: Calculated purely using 32-bit Router IDs and physical link connections. Router-LSAs and Network-LSAs contain **zero** IP addresses.
- **Prefix Dissemination**: IPv6 prefixes are advertised as leaves attached to the pre-calculated SPF tree via specialized LSA types:

```text
+-------------------------------------------------------------------------------------------------+
|                                    OSPFv3 LSA Type Hierarchy                                    |
+-------------------------------------------------------------------------------------------------+
| LSA Function               | LSA Type Code | Flooding Scope   | Architectural Content           |
+----------------------------+---------------+------------------+---------------------------------+
| Router-LSA                 | 0x2001 (1)    | Area-scoped      | Router interfaces & neighbors   |
| Network-LSA                | 0x2002 (2)    | Area-scoped      | Multi-access transit links      |
| Inter-Area-Prefix-LSA      | 0x2003 (3)    | Area-scoped      | ABR prefix summaries            |
| Link-LSA                   | 0x0008 (8)    | Link-scoped only | Router Link-Local IP & prefixes |
| Intra-Area-Prefix-LSA      | 0x2009 (9)    | Area-scoped      | IPv6 prefixes for router/network|
+-------------------------------------------------------------------------------------------------+
```

### The 32-Bit Router-ID Invariant
Even though OSPFv3 routes 128-bit IPv6 networks, the **Router ID remains an invariant 32-bit integer** formatted as an IPv4-style dotted quad (e.g. `1.1.1.1`). This preserves compatibility with core graph algorithms.

### OSPFv3 Multicast Addressing
OSPFv3 replaces IPv4 broadcasts with dedicated link-local multicast groups:
- **All-OSPFv3-Routers**: `ff02::5`
- **All-OSPFv3-Designated-Routers (DR/BDR)**: `ff02::6`

---

## 2. Multiprotocol BGP (MP-BGP) Architecture (RFC 4760)

BGP-4 was initially hardcoded to carry only 32-bit IPv4 unicast Network Layer Reachability Information (NLRI). MP-BGP introduces two backwards-compatible Optional Non-Transitive Path Attributes:

1. **`MP_REACH_NLRI` (Attribute Type Code 14)**:
   - **AFI (Address Family Identifier)**: 16-bit integer. `AFI = 2` for IPv6.
   - **SAFI (Subsequent Address Family Identifier)**: 8-bit integer. `SAFI = 1` for Network Layer Unicast.
   - **Next-Hop Address**: Encodes either 16 bytes (Global Unicast Next-Hop) or 32 bytes (Global Unicast Next-Hop followed by Link-Local Next-Hop `fe80::...`).
   - **NLRI**: Chain of IPv6 Prefix Length (1 byte) and Prefix Octets.
2. **`MP_UNREACH_NLRI` (Attribute Type Code 15)**:
   - Carries withdrawn IPv6 prefixes when routes become unreachable.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       AFI (2 = IPv6)          |   SAFI (1)    | Length of Next|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Next-Hop IPv6 Global Unicast                |
|                            (16 bytes)                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Next-Hop IPv6 Link-Local                    |
|                            (16 bytes)                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Reserved    | Prefix Length |       IPv6 Prefix...          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### The MP-BGP Best Path Decision Algorithm for IPv6
When multiple candidate paths exist for the same IPv6 prefix, the MP-BGP decision engine applies a strict deterministic hierarchy to select the single best route installed into the Forwarding Information Base (FIB):

1. **Highest Weight** (Cisco-specific, local to router).
2. **Highest Local Preference (`LOCAL_PREF`)**: Evaluates outbound exit preference across the Autonomous System (AS). Default is 100.
3. **Locally Originated**: Prefer routes originated locally via `network` or `aggregate-address`.
4. **Shortest `AS_PATH`**: Minimize the number of traversed Autonomous System numbers.
5. **Lowest Origin Type**: `IGP` < `EGP` < `INCOMPLETE`.
6. **Lowest Multi-Exit Discriminator (`MED`)**: Evaluates inbound entry preference advertised by an external neighbor.
7. **eBGP over iBGP**: Prefer paths learned externally via eBGP peering.
8. **Lowest IGP Metric to Next-Hop**: Resolves the internal cost to reach the advertised IPv6 Next-Hop.
9. **Oldest eBGP Route**: Minimizes route flapping.
10. **Lowest BGP Router ID**: Final deterministic tie-breaker using the invariant 32-bit Router ID.

---

## 3. Mathematical Foundations: Decoupled Dijkstra SPF Complexity

In traditional link-state routing, let:
- $|V|$ denote the number of routers (vertices).
- $|E|$ denote the number of physical links (edges).
- $|P|$ denote the total number of advertised IP prefixes.

### Traditional OSPFv2 (Coupled) Complexity
In OSPFv2, because prefixes are embedded directly inside vertex and edge descriptors, any subnet addition, deletion, or metric change invalidates the entire graph. Running Dijkstra's algorithm with a Fibonacci heap requires:
$$\mathcal{O}\big(|E| + |V| \log |V|\big)$$
When tens of thousands of prefixes fluctuate, the router CPU experiences severe thrashing.

### OSPFv3 Decoupled Complexity
In OSPFv3, Dijkstra's algorithm runs **exclusively** on the physical topology graph $G=(V, E)$:
$$T_{\text{SPF}} = \mathcal{O}\big(|E| + |V| \log |V|\big)$$
When an IPv6 prefix is added or modified via an Intra-Area-Prefix-LSA (Type 9), the physical graph $G$ remains untouched. The router executes a trivial **Partial Route Calculation (PRC)** by walking only the leaf prefixes attached to the already computed shortest-path tree:
$$T_{\text{PRC}} = \mathcal{O}(|P_{\text{modified}}|)$$
Because $T_{\text{PRC}} \ll T_{\text{SPF}}$, prefix churn has near-zero computational impact on large network backbones.

---

## 4. Linux Kernel C Data Structures

The Linux kernel routing daemons (`frr`, `bird`) interact with OSPFv3 and BGP wire formats using the following C layouts:

```c
/* OSPFv3 Base Header (RFC 5340 Section A.3.1) */
struct ospf6_header {
    __u8    version;            /* 3 */
    __u8    type;               /* 1 = Hello, 2 = DD, 3 = LSR, 4 = LSU, 5 = LSAck */
    __be16  length;             /* Total packet length */
    __be32  router_id;          /* 32-bit Router ID */
    __be32  area_id;            /* 32-bit Area ID */
    __sum16 checksum;           /* 16-bit Internet Checksum */
    __be16  instance_id;        /* Allows multiple instances on one link */
    __u8    reserved;
} __attribute__((packed));

/* OSPFv3 Link-LSA (Type 0x0008, RFC 5340 Section A.4.9) */
struct ospf6_link_lsa {
    __u8            rtr_priority;   /* Router Priority on link */
    __u8            options[3];     /* OSPFv3 Options bitfield */
    struct in6_addr linklocal_addr; /* Router's Link-Local Address (fe80::) */
    __be32          num_prefixes;   /* Number of attached prefixes */
    /* Array of ospf6_prefix entries follows */
} __attribute__((packed));

/* MP-BGP MP_REACH_NLRI Header (RFC 4760 Section 3) */
struct bgp_attr_mp_reach {
    __be16  afi;                /* Address Family: 2 (IPv6) */
    __u8    safi;               /* Subsequent Address Family: 1 (Unicast) */
    __u8    nexthop_len;        /* 16 (Global) or 32 (Global + Link-Local) */
    struct in6_addr nexthop_global;
    struct in6_addr nexthop_linklocal;
} __attribute__((packed));

/* Linux Kernel IPv6 Routing Table Entry Descriptor (`include/net/ip6_fib.h`) */
struct fib6_info {
    struct fib6_table           *fib6_table;
    struct fib6_node            *fib6_node;
    struct in6_addr             fib6_dst;
    __u32                       fib6_dst_len;
    struct in6_addr             fib6_src;
    __u32                       fib6_src_len;
    __u32                       fib6_metric;
    __u8                        fib6_protocol;  /* RTPROT_OSPF = 188, RTPROT_BGP = 186 */
    __u8                        fib6_type;
    __u16                       fib6_flags;
    struct fib6_nh              *fib6_nh;       /* Next-hop descriptor */
};
```

### Linux Kernel IPv6 Route Table Capacity Tuning
In high-throughput backbone routers running MP-BGP full internet tables (currently > 180,000 IPv6 routes), kernel routing limits must be adjusted via sysctl:
```bash
# Maximum number of routes permitted in the IPv6 routing table
sysctl -w net.ipv6.route.max_size=2097152       # 2 million routes

# Garbage collection parameters for IPv6 route entries
sysctl -w net.ipv6.route.gc_thresh=1048576      # 1 million routes
sysctl -w net.ipv6.route.gc_interval=30         # Run GC every 30 seconds
sysctl -w net.ipv6.route.gc_timeout=60          # Expire unreferenced routes after 60s
```
```

---

## 5. Compilable Systems C Implementation: MP-BGP MP_REACH_NLRI Encoder

The following compilable C program serializes an authentic MP-BGP `MP_REACH_NLRI` attribute with dual IPv6 Next-Hops (Global + Link-Local):

```c
/*
 * mp_bgp_encoder.c - Compilable MP-BGP MP_REACH_NLRI Wire Serializer
 * Compile: gcc -O2 -Wall -Wextra -pthread mp_bgp_encoder.c -o mp_bgp_encoder
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

#define BGP_ATTR_FLAG_OPTIONAL 0x80
#define BGP_ATTR_TYPE_MP_REACH 14
#define AFI_IPV6               2
#define SAFI_UNICAST           1

struct mp_reach_header {
    uint8_t  flag;
    uint8_t  type;
    uint8_t  length;
    uint16_t afi;
    uint8_t  safi;
    uint8_t  nexthop_len;
    struct in6_addr global_nh;
    struct in6_addr linklocal_nh;
    uint8_t  reserved;
} __attribute__((packed));

int main(void) {
    uint8_t buffer[256];
    size_t offset = 0;

    struct mp_reach_header hdr;
    hdr.flag = BGP_ATTR_FLAG_OPTIONAL;
    hdr.type = BGP_ATTR_TYPE_MP_REACH;
    hdr.afi = htons(AFI_IPV6);
    hdr.safi = SAFI_UNICAST;
    hdr.nexthop_len = 32; /* 16 bytes Global + 16 bytes Link-Local */
    hdr.reserved = 0;

    inet_pton(AF_INET6, "2001:db8:1::1", &hdr.global_nh);
    inet_pton(AF_INET6, "fe80::1", &hdr.linklocal_nh);

    /* Prefix to announce: 2001:db8:acad::/48 */
    uint8_t prefix_len = 48;
    uint8_t prefix_bytes[6] = {0x20, 0x01, 0x0D, 0xB8, 0xAC, 0xAD};

    /* Total attribute payload length: 3 (AFI/SAFI) + 1 (NH len) + 32 (NHs) + 1 (Res) + 1 (PrefLen) + 6 (Pref) = 44 */
    hdr.length = 3 + 1 + 32 + 1 + 1 + sizeof(prefix_bytes);

    memcpy(buffer + offset, &hdr, sizeof(hdr));
    offset += sizeof(hdr);

    buffer[offset++] = prefix_len;
    memcpy(buffer + offset, prefix_bytes, sizeof(prefix_bytes));
    offset += sizeof(prefix_bytes);

    printf("MP-BGP MP_REACH_NLRI Wire Attribute Constructed:\n");
    printf("  Total Attribute Size: %zu bytes\n", offset);
    printf("  Attribute Flag: 0x%02X (Optional Non-Transitive)\n", hdr.flag);
    printf("  Attribute Type: %u (MP_REACH_NLRI)\n", hdr.type);
    printf("  AFI: %u (IPv6), SAFI: %u (Unicast)\n", ntohs(hdr.afi), hdr.safi);
    printf("  Next-Hop Global:     2001:db8:1::1\n");
    printf("  Next-Hop Link-Local: fe80::1\n");
    printf("  Announced Prefix:    2001:db8:acad::/48\n");

    return 0;
}
```

---

## 6. Production War Story: The Subnet Renumbering SPF Meltdown

### The Incident
A regional Internet Service Provider operating across 12 datacenters decided to renumber their management subnets. The network operated on legacy OSPFv2. When the engineering team pushed the automated script to modify subnet masks and secondary IP addresses across 200 core routers simultaneously, the entire backbone network collapsed into a routing black hole.

Routers reported 100% CPU utilization. OSPF neighbor adjacencies flapped, BGP sessions timed out, and forwarding plane FIB tables were cleared and rebuilt in an endless loop.

### The Investigation
Packet captures taken between core routers revealed millions of OSPFv2 Type 1 (Router-LSA) and Type 2 (Network-LSA) updates flooding the network.
- In OSPFv2, every interface IP address and subnet mask is an intrinsic part of the Router-LSA.
- When an IP address was changed on interface `ge-0/0/1`, the router was forced to originate a completely new Router-LSA.
- Because the Router-LSA defines the physical link graph, every other router in the area received the LSA and was forced to schedule a full Dijkstra SPF calculation:
  $$\text{Full SPF Execution Time} \approx 80\text{ ms per router}$$
- With 200 routers originating updates simultaneously, each router queued over 1,500 full SPF computations. The routing engines ran out of CPU cycles to service OSPF Hello keepalives, causing neighbors to declare DeadTimer expiries and tear down adjacencies.

### The Remediation: Migration to OSPFv3
The ISP migrated their core infrastructure to **OSPFv3**:
1. In OSPFv3, Router-LSAs and Network-LSAs contain **zero** IP addresses. They define only physical router-to-router adjacencies.
2. When management subnets or secondary prefixes are renumbered in OSPFv3, routers originate only **Type 9 (Intra-Area-Prefix-LSAs)**.
3. Receiving routers leave their SPF physical shortest path tree untouched and execute a lightweight **Partial Route Calculation (PRC)** in less than 1 millisecond.
4. CPU utilization during subsequent prefix migrations dropped from 100% to under 2%, completely eliminating routing thrash.
