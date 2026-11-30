# Day 72: Fixed 40-Byte IPv6 Header & Extension Chains

In IPv4, the packet header was variable in length (20 to 60 bytes) due to optional trailing fields, requiring every intermediate router on the internet to calculate the Internet Header Length (IHL), inspect optional headers on the fast path, and recompute a 16-bit one's complement header checksum at every single hop. This variable structure created significant processing overhead in hardware Application-Specific Integrated Circuits (ASICs). IPv6 redesigns packet framing by establishing an invariant, 64-bit aligned **fixed 40-byte base header** and delegating all optional capabilities to modular **Extension Header Chains**.

---

## 1. Architectural Anatomy: The Fixed 40-Byte IPv6 Base Header

The IPv6 base header is exactly 40 bytes (320 bits) long. Every field resides at a fixed, predictable byte offset:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version| Traffic Class |           Flow Label                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Payload Length        |  Next Header  |   Hop Limit   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|                                                               |
+                         Source Address                        +
|                           (128 bits)                          |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|                                                               |
+                      Destination Address                      +
|                           (128 bits)                          |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Field Breakdown & Architectural Improvements

| Field | Size | Purpose & Improvements over IPv4 |
| :--- | :--- | :--- |
| **Version** | 4 bits | Binary `0110` (6). Fixed offset matches IPv4's Version field for instant demuxing |
| **Traffic Class** | 8 bits | Replaces IPv4 Type of Service (ToS); splits into 6-bit Differentiated Services Code Point (DSCP) and 2-bit Explicit Congestion Notification (ECN) |
| **Flow Label** | 20 bits | New in IPv6 (RFC 6437). Pseudo-random hash populated by sending host to allow Equal-Cost Multi-Path (ECMP) switches to balance packet flows across links without inspecting L4 TCP/UDP ports |
| **Payload Length** | 16 bits | Size of payload following the 40-byte base header (includes extension headers + upper-layer L4 payload). Max 65,535 bytes (unless Jumbo Payload hop-by-hop option is present) |
| **Next Header** | 8 bits | Replaces IPv4 `Protocol` field. Specifies the protocol type of the immediate next header (either an extension header or L4 transport protocol like TCP=6, UDP=17) |
| **Hop Limit** | 8 bits | Replaces IPv4 Time-To-Live (TTL). Decremented by 1 at every router hop; packet dropped if reaches 0 |
| **Source Address** | 128 bits | Originating host IPv6 address |
| **Destination Address**| 128 bits | Target recipient IPv6 address (or next routing header destination) |

### Key Differences from IPv4: What Was Removed?

1. **Header Checksum Removed**: In IPv4, every router had to decrement TTL, read the header, and recalculate the 16-bit header checksum. Because Layer 2 (Ethernet CRC) and Layer 4 (TCP/UDP checksums) already provide robust error checking, IPv6 completely eliminated the IP header checksum, drastically accelerating router forwarding throughput.
2. **Fragmentation Fields Removed**: In IPv4, fields `Identification`, `Flags`, and `Fragment Offset` were embedded in every header. In IPv6, intermediate routers **never fragment packets**. If a packet exceeds Path MTU, the router drops it and sends an ICMPv6 Packet Too Big message. Fragmentation is performed exclusively by the sending host using a Fragment Extension Header.

---

## 2. Extension Header Chaining Mechanics

Optional features in IPv6 are implemented as **Extension Headers** chained sequentially using the `Next Header` field:

```text
+-------------------+      +-------------------+      +-------------------+      +-------------------+
|  IPv6 Base Header | ---> | Hop-by-Hop Option | ---> |  Routing Header   | ---> |   TCP Payload     |
| Next Header = 0   |      | Next Header = 43  |      | Next Header = 6   |      | (Upper Layer L4)  |
+-------------------+      +-------------------+      +-------------------+      +-------------------+
```

### Standard Extension Header Numbers

| Protocol Number | Extension Header Name | Processing Rule |
| :--- | :--- | :--- |
| **0** | Hop-by-Hop Options (`HOPOPT`) | **Must be inspected by every router along the path** (e.g. Router Alert, Jumbogram) |
| **43** | Routing Header (`IPv6-Route`) | Source routing / Segment Routing (SRv6) |
| **44** | Fragment Header (`IPv6-Frag`) | End-to-end packet fragmentation parameters |
| **50** | Encapsulating Security Payload (`ESP`) | IPsec encryption |
| **51** | Authentication Header (`AH`) | IPsec cryptographic integrity |
| **58** | ICMPv6 | Control and diagnostic messaging |
| **6** | Transmission Control Protocol (`TCP`) | Transport layer endpoint |
| **17** | User Datagram Protocol (`UDP`) | Transport layer endpoint |
| **59** | No Next Header (`IPv6-NoNxt`) | Indicates nothing follows (used in security padding) |

### 8-Byte Alignment Rule
Every IPv6 extension header must be a multiple of **8 bytes (64 bits)** in length. The second byte of every extension header (`Hdr Ext Len`) indicates the length of the header in 8-byte units, *excluding the first 8 bytes*:
$$\text{Total Extension Header Length} = (\text{Hdr Ext Len} + 1) \times 8 \text{ bytes}$$

---

## 3. Kernel C Data Structures & Binary Headers

The Linux kernel defines IPv6 packet structures in `<linux/ipv6.h>`:

```c
#include <linux/ipv6.h>
#include <linux/in6.h>
#include <stdint.h>

/*
 * struct ipv6hdr - Fixed 40-byte IPv6 base header
 * Defined in <linux/ipv6.h>
 */
struct ipv6hdr {
#if defined(__LITTLE_ENDIAN_BITFIELD)
    uint8_t             priority:4,     /* Traffic Class high 4 bits */
                        version:4;      /* Version = 6 */
#elif defined(__BIG_ENDIAN_BITFIELD)
    uint8_t             version:4,
                        priority:4;
#endif
    uint8_t             flow_lbl[3];    /* 20-bit Flow Label (plus 4 bits Traffic Class) */
    uint16_t            payload_len;    /* Payload length (Network Byte Order) */
    uint8_t             nexthdr;        /* Protocol / Next Header ID */
    uint8_t             hop_limit;      /* Hop Limit (decremented per hop) */

    struct in6_addr     saddr;          /* Source IPv6 Address (16 bytes) */
    struct in6_addr     daddr;          /* Destination IPv6 Address (16 bytes) */
}; /* Total Size: Exactly 40 bytes */

/*
 * struct ipv6_opt_hdr - Generic IPv6 Extension Header
 */
struct ipv6_opt_hdr {
    uint8_t  nexthdr;                   /* Protocol of next header */
    uint8_t  hdrlen;                    /* Length in 8-byte units, excluding first 8 bytes */
    /* Variable-length option data follows */
};

/*
 * struct ipv6_frag_hdr - Fragment Extension Header (Next Header = 44)
 */
struct ipv6_frag_hdr {
    uint8_t  nexthdr;                   /* Next Header ID */
    uint8_t  reserved;                  /* Reserved 8 bits */
    uint16_t frag_off;                  /* Fragment offset (13 bits) + More Fragments flag (1 bit) */
    uint32_t identification;            /* Unique 32-bit packet identifier */
}; /* Total Size: Exactly 8 bytes */
```

---

## 4. Mathematical Foundations of Routing Pipeline Acceleration

The elimination of variable-length headers and checksums directly optimizes hardware throughput in router forwarding engines.

### 1. ASIC Memory Access Alignment

In modern core router line cards (e.g. Cisco Silicon One, Broadcom Tomahawk), memory buses are 64 bits or 128 bits wide.
- In IPv4: The header length is variable ($IHL \in [5, 15]$ 32-bit words). The parser must read the first byte, mask $IHL$, branch conditionally, and handle unaligned memory boundaries for Layer 4 parsing.
- In IPv6: The base header is strictly fixed to $40\text{ bytes} = 5 \times 64\text{ bits}$. An ASIC pipeline issues an invariant 5-cycle parallel memory fetch:
$$\text{Cycles to Parse Base Header} = \text{Constant } O(1)$$

### 2. Header Checksum Verification Speedup

Let $N$ represent the number of 16-bit words in a packet header. The one's complement addition requires:
$$\text{Checksum Calculation} = N \text{ additions} + \text{carry fold-over cycles}$$

In an IPv4 router handling $100\text{ million packets/second}$, verifying and recomputing the checksum at each hop wastes:
$$\text{Operations per Second} = 10^8 \times 12 \text{ arithmetic operations} \approx 1.2 \times 10^9 \text{ ops/sec}$$

By eliminating the checksum, IPv6 allows router silicon to dedicate $100\%$ of its ALU resources to route lookup and traffic management.

---

## 5. Compilable C Implementation: Extension Chain Parser

The following C program constructs a raw 40-byte IPv6 packet with a chained Hop-by-Hop extension header and parses the chain sequentially to locate the encapsulated TCP payload.

```c
/*
 * ipv6_chain_parser.c - IPv6 Fixed Header and Extension Header Chain Crawler
 * Compile with: gcc -O2 -Wall -Wextra -pthread ipv6_chain_parser.c -o ipv6_chain_parser
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>

/* Standard Next Header Constants */
#define NEXTHDR_HOP         0   /* Hop-by-hop options */
#define NEXTHDR_TCP         6   /* TCP transport */
#define NEXTHDR_ROUTING    43   /* Routing header */
#define NEXTHDR_FRAGMENT   44   /* Fragmentation header */
#define NEXTHDR_NONE       59   /* No next header */

/* Generic Extension Header Representation */
struct ext_hdr {
    uint8_t next_header;
    uint8_t hdr_ext_len; /* In 8-byte units, not including first 8 bytes */
    uint8_t data[6];     /* Minimum padding to reach 8 bytes */
};

/* Parses and prints the IPv6 extension header chain */
static void parse_ipv6_packet(const uint8_t *packet, size_t total_len) {
    if (total_len < 40) {
        fprintf(stderr, "[-] Packet smaller than 40-byte base header\n");
        return;
    }

    /* Extract base header fields */
    uint8_t version = (packet[0] >> 4) & 0x0F;
    uint8_t traffic_class = ((packet[0] & 0x0F) << 4) | ((packet[1] >> 4) & 0x0F);
    uint32_t flow_label = ((packet[1] & 0x0F) << 16) | (packet[2] << 8) | packet[3];
    uint16_t payload_len = (packet[4] << 8) | packet[5];
    uint8_t next_hdr = packet[6];
    uint8_t hop_limit = packet[7];

    char src_str[INET6_ADDRSTRLEN], dst_str[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, packet + 8, src_str, sizeof(src_str));
    inet_ntop(AF_INET6, packet + 24, dst_str, sizeof(dst_str));

    printf("=== IPv6 Base Header (Fixed 40 Bytes) ===\n");
    printf("  Version       : %u\n", version);
    printf("  Traffic Class : 0x%02x\n", traffic_class);
    printf("  Flow Label    : 0x%05x\n", flow_label);
    printf("  Payload Length: %u bytes\n", payload_len);
    printf("  Next Header   : %u\n", next_hdr);
    printf("  Hop Limit     : %u\n", hop_limit);
    printf("  Source IP     : %s\n", src_str);
    printf("  Dest IP       : %s\n\n", dst_str);

    /* Crawl Extension Header Chain */
    size_t offset = 40;
    int chain_index = 1;

    while (offset < total_len) {
        printf("--- Extension Chain Node #%d (Offset: %zu) ---\n", chain_index++, offset);

        if (next_hdr == NEXTHDR_HOP) {
            const struct ext_hdr *hop = (const struct ext_hdr *)(packet + offset);
            size_t ext_len = (hop->hdr_ext_len + 1) * 8;
            printf("  Type        : Hop-by-Hop Options (0)\n");
            printf("  Header Size : %zu bytes\n", ext_len);
            next_hdr = hop->next_header;
            offset += ext_len;
        } else if (next_hdr == NEXTHDR_FRAGMENT) {
            printf("  Type        : Fragment Header (44) [8 bytes]\n");
            next_hdr = packet[offset];
            offset += 8;
        } else if (next_hdr == NEXTHDR_TCP) {
            printf("  Terminal Payload: TCP (Protocol 6) reached at byte offset %zu!\n", offset);
            printf("  TCP Payload Data: \"%s\"\n", (const char *)(packet + offset));
            break;
        } else {
            printf("  Encountered unhandled next header: %u. Halting crawl.\n", next_hdr);
            break;
        }
    }
}

int main(void) {
    printf("[+] Assembling and Parsing IPv6 Packet with Chained Extension Headers...\n\n");

    /* Buffer: 40B Base Header + 8B Hop-by-Hop + 16B TCP String Payload = 64B */
    uint8_t packet[64];
    memset(packet, 0, sizeof(packet));

    /* 1. Base Header */
    packet[0] = 0x60;              /* Version 6 */
    packet[1] = 0x00;              /* Traffic Class + Flow Label */
    packet[2] = 0x12;              /* Flow Label = 0x12345 */
    packet[3] = 0x34;
    packet[4] = 0x00;              /* Payload length = 24 bytes (8B Hop + 16B TCP) */
    packet[5] = 24;
    packet[6] = NEXTHDR_HOP;       /* Next Header = Hop-by-Hop (0) */
    packet[7] = 64;                /* Hop Limit = 64 */

    /* Source: 2001:db8::1 */
    inet_pton(AF_INET6, "2001:db8::1", packet + 8);
    /* Destination: 2001:db8::2 */
    inet_pton(AF_INET6, "2001:db8::2", packet + 24);

    /* 2. Hop-by-Hop Extension Header (8 bytes at offset 40) */
    packet[40] = NEXTHDR_TCP;      /* Next Header = TCP (6) */
    packet[41] = 0;                /* hdr_ext_len = 0 ((0+1)*8 = 8 bytes) */
    packet[42] = 0x05;             /* Router Alert Option */
    packet[43] = 0x02;             /* Option length = 2 */
    packet[44] = 0x00; packet[45] = 0x00;
    packet[46] = 0x01; packet[47] = 0x00; /* Pad */

    /* 3. TCP Payload at offset 48 */
    const char *payload_text = "SYN_PORT_443";
    memcpy(packet + 48, payload_text, strlen(payload_text) + 1);

    parse_ipv6_packet(packet, sizeof(packet));

    return 0;
}
```

---

## 6. Production War Story: The RFC 7872 Extension Header Blackhole

### The Incident
A multinational financial institution enabled native IPv6 across their BGP edge routers to improve connectivity for mobile banking users. While generic web browsing functioned normally, users attempting to conduct money transfers experienced catastrophic connection timeouts. The application traffic never reached the payment servers.

Packet captures on client mobile devices showed the TCP `SYN` packets leaving the client, but zero `SYN-ACK` responses were ever received.

### The Investigation
The network engineering team compared packet traces between successful HTTP requests and failing payment transactions:
- **Successful Request**: Standard IPv6 Base Header directly followed by TCP (`Next Header = 6`).
- **Failing Request**: The client's mobile carrier network had enabled **Segment Routing (SRv6)** for policy-based traffic steering, inserting an **IPv6 Routing Extension Header (Type 43)** between the base header and the TCP segment:
```text
Base Header (Next Header = 43) ---> Routing Header (Next Header = 6) ---> TCP SYN
```

The team performed path tracing using `traceroute6` with custom extension headers and discovered that packets traversed 14 internet hops cleanly, but were dropped at the border firewall immediately preceding the enterprise datacenter.

### The Root Cause: Hardware ASIC Packet Parsing Limitations
The enterprise perimeter firewall utilized hardware acceleration ASICs designed in the early 2010s. The ASIC parser was hardcoded with a simplistic assumption:
```text
Look at byte offset 6 (Next Header).
If Next Header == 6 (TCP): Parse TCP ports at offset 40.
If Next Header != 6: Punt packet to software slow path (or DROP).
```

Because the packet contained an extension header, the TCP ports were not located at fixed offset 40; they were shifted to offset 64. The firewall's hardware parser failed to walk the extension header chain, misclassified the packet as malformed, and dropped it (a widespread internet phenomenon documented in **RFC 7872: Operational Security Considerations for IPv6 Extension Headers**).

### The Remediation
1. The enterprise updated the firewall firmware to enable deep microcode parsing for Segment Routing extension headers.
2. The mobile carrier configured border PE routers to strip carrier-internal routing headers prior to egressing packets onto the public internet transit links.
