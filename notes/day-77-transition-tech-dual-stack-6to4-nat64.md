# Day 77: IPv6 Transition Technologies: Dual-Stack, 6to4, NAT64 & DNS64

When the Internet Engineering Task Force (IETF) standardized IPv6, the global internet already consisted of hundreds of millions of interconnected IPv4 devices. Because IPv4 (32-bit addresses, variable headers) and IPv6 (128-bit addresses, fixed 40-byte headers) are fundamentally incompatible at the binary framing layer, direct packet exchange between native IPv4 and native IPv6 endpoints is impossible without intermediary mechanisms.

To facilitate a smooth multi-decade global migration, three broad categories of transition technologies were developed:
1. **Dual-Stack (RFC 4213)**: Operating system nodes and intermediate routers run both IPv4 and IPv6 network stacks concurrently.
2. **Tunneling (e.g. 6to4, Teredo, GRE, MAP-E)**: Encapsulating IPv6 packets inside IPv4 headers (or UDP datagrams) to traverse legacy IPv4 transit networks.
3. **Translation (NAT64 & DNS64, RFC 6146 / 6147)**: Stateful protocol and address translation enabling modern IPv6-only client devices to reach legacy IPv4-only servers transparently.

---

## 1. Architectural Taxonomy of Transition Strategies

```text
+-------------------------------------------------------------------------------------------------+
|                                 IPv6 Transition Taxonomy                                        |
+-------------------------------------------------------------------------------------------------+
|  Mechanism   | Standard  | Transport Mechanism       | Interoperability Scope                   |
+--------------+-----------+---------------------------+------------------------------------------+
| Dual-Stack   | RFC 4213  | Native IPv4 + Native IPv6 | Native v4 to v4; Native v6 to v6         |
| 6to4 Tunnel  | RFC 3056  | Proto 41 in IPv4          | Isolated v6 islands across IPv4 transit  |
| NAT64 / DNS64| RFC 6146  | Stateful L3/L4 Translation| IPv6-only clients to IPv4-only servers   |
| 464XLAT      | RFC 6877  | CLAT + PLAT Translation   | IPv4-only apps on IPv6-only cellular nets|
+-------------------------------------------------------------------------------------------------+
```

### A. Dual-Stack Sockets & the `IPV6_V6ONLY` Socket Option
In a dual-stack operating system, applications can bind to both protocols. Under RFC 3493, an `AF_INET6` socket listening on the wildcard address `::` can accept both native IPv6 connections and legacy IPv4 connections through **IPv4-Mapped IPv6 Addresses**:
```text
::ffff:192.0.2.1
```
The kernel behavior is controlled by the `IPV6_V6ONLY` socket option:
- **`IPV6_V6ONLY = 0` (Default on Windows, configurable on Linux)**: A single `AF_INET6` socket bound to `::` accepts both IPv6 traffic and IPv4 traffic mapped into `::ffff:a.b.c.d`.
- **`IPV6_V6ONLY = 1` (Default on OpenBSD and modern Linux configurations)**: An `AF_INET6` socket accepts strictly native IPv6 traffic. To support IPv4, the application must create and poll a separate `AF_INET` socket concurrently.

---

## 2. Mathematical Formalization: Address Embedding & Checksum Updates

### A. IPv4-Mapped IPv6 Address Derivation
Let an IPv4 address be represented as a 32-bit unsigned integer $V_4 \in [0, 2^{32}-1]$.
The 128-bit IPv4-Mapped IPv6 address $M(V_4)$ is formally defined by appending $V_4$ to the 96-bit prefix `::ffff:0:0/96`:

$$M(V_4) = \text{0x00000000000000000000FFFF} \mathbin{\Vert} V_4$$

### B. 6to4 Tunneling Address Derivation (RFC 3056)
In 6to4 tunneling, any globally routable public IPv4 address $V_4 = [b_0, b_1, b_2, b_3]$ automatically generates an entire `/48` IPv6 prefix by embedding the 32 bits of $V_4$ immediately following the fixed 16-bit prefix `2002::/16`:

$$\text{Prefix}_{\text{6to4}}(V_4) = \text{0x2002} \mathbin{\Vert} V_4 \mathbin{\Vert} \text{0x0000}_{80} \quad (\text{Prefix Length } /48)$$

#### Numerical Example:
Given public IPv4 address `192.0.2.4`:
1. Convert octets to hexadecimal:
   $$\text{192} = \text{0xC0}, \quad \text{0} = \text{0x00}, \quad \text{2} = \text{0x02}, \quad \text{4} = \text{0x04} \implies \text{C000:0204}_{16}$$
2. Append to `2002::/16`:
   $$\text{2002:c000:0204::/48}$$
Every host on the local site can configure addresses within this prefix.

---

### C. NAT64 / DNS64 Synthetic Address Format (RFC 6052)
DNS64 intercepts DNS AAAA queries from IPv6 clients. If only an IPv4 A record exists for the destination domain, DNS64 synthesizes an artificial AAAA record using the IANA **Well-Known Prefix (WKP)**: `64:ff9b::/96`, or an Enterprise Network-Specific Prefix (NSP).

RFC 6052 defines standard embedding layouts across six permitted prefix lengths:

| Prefix Length | IPv4 Bit Placement in 128-bit IPv6 Address | Suffix / Padding Bits |
| :---: | :--- | :--- |
| **/32** | Bits 32 to 63 | Bits 64-71 (Reserved = 0), Bits 72-127 (Zeros) |
| **/40** | Bits 40 to 71 (excluding bits 64-71) | Bits 64-71 (Reserved = 0), Bits 80-127 (Zeros) |
| **/48** | Bits 48 to 79 (excluding bits 64-71) | Bits 64-71 (Reserved = 0), Bits 88-127 (Zeros) |
| **/56** | Bits 56 to 87 (excluding bits 64-71) | Bits 64-71 (Reserved = 0), Bits 96-127 (Zeros) |
| **/64** | Bits 64 to 71 (Reserved = 0), Bits 72 to 103 | Bits 104-127 (Zeros) |
| **/96 (WKP)** | **Bits 96 to 127 (Lowest 32 bits)** | **None (Full 32-bit suffix)** |

For the Well-Known Prefix `64:ff9b::/96`, the mapping is mathematically straightforward:
$$S(V_4) = \text{0x0064FF9B0000000000000000} \mathbin{\Vert} V_4$$

For example, if the IPv4 server address is `198.51.100.1` (`0xC6336401`), the synthesized IPv6 address is:
$$\text{64:ff9b::198.51.100.1} \implies \text{64:ff9b::c633:6401}$$

### RFC 7915 Header Translation Matrix
When converting packets between IPv4 and IPv6:
- **Version**: 6 $\leftrightarrow$ 4.
- **Traffic Class / DSCP & ECN**: Directly mapped from IPv6 Traffic Class to IPv4 Type of Service (ToS).
- **Hop Limit / TTL**: Decremented by 1 at the NAT64 gateway; if zero, ICMP Time Exceeded is issued.
- **Payload Length**: Calculated as IPv6 Payload Length minus length of any extension headers, or IPv4 Total Length minus IPv4 IHL.
- **Next Header / Protocol**: Maps standard numbers directly: TCP (6) $\leftrightarrow$ TCP (6), UDP (17) $\leftrightarrow$ UDP (17), ICMPv6 (58) $\leftrightarrow$ ICMPv4 (1).

---

### D. Layer-4 Transport Checksum Incremental Adjustment (RFC 1624 / RFC 7915)
When NAT64 translates an IPv6 packet to IPv4 (or vice versa), the layer-4 TCP/UDP pseudo-header changes:
1. In IPv4, the pseudo-header contains 32-bit Source/Destination addresses and a 16-bit protocol length.
2. In IPv6, the pseudo-header contains 128-bit Source/Destination addresses and a 32-bit payload length.

Recomputing the checksum over the entire multi-kilobyte payload would severely degrade NAT64 throughput. Instead, NAT64 gateways utilize **RFC 1624 Incremental Checksum Updates**:

Let:
- $HC$: Original 16-bit one's complement checksum.
- $m$: Original 16-bit word being replaced.
- $m'$: New 16-bit word replacing $m$.
- $HC'$: New checksum.

The new checksum $HC'$ is computed via one's complement addition:
$$HC' = \sim \big(\sim HC + \sim m + m'\big)$$

Where $\sim$ denotes the bitwise one's complement operator.

---

## 3. Stateful NAT64 Translation State Machine

The NAT64 gateway maintains an internal connection binding table mapping IPv6 `(Src IPv6, Src Port)` tuples to pooled IPv4 `(Src IPv4, Src Port)` allocations:

```mermaid
sequenceDiagram
    autonumber
    participant Client as IPv6-Only Client (2001:db8::10)
    participant DNS64 as DNS64 Resolver
    participant NAT64 as Stateful NAT64 Gateway
    participant Server as Legacy IPv4 Server (198.51.100.1)

    Client->>DNS64: DNS Query: AAAA legacy-server.internal
    Note over DNS64: Upstream returns A: 198.51.100.1. No AAAA.<br/>Synthesize AAAA: 64:ff9b::c633:6401
    DNS64-->>Client: AAAA Response: 64:ff9b::c633:6401
    Client->>NAT64: IPv6 Packet (Src: 2001:db8::10, Dst: 64:ff9b::c633:6401, TCP SYN)
    Note over NAT64: Lookup / Allocate Session in Translation Table<br/>Translate IPv6 Header (40B) -> IPv4 Header (20B)<br/>Update Layer-4 TCP Checksum
    NAT64->>Server: IPv4 Packet (Src: 203.0.113.50, Dst: 198.51.100.1, TCP SYN)
    Server-->>NAT64: IPv4 Response (Src: 198.51.100.1, Dst: 203.0.113.50, TCP SYN-ACK)
    Note over NAT64: Match Session: Map 203.0.113.50 -> 2001:db8::10<br/>Synthesize IPv6 Header (40B)<br/>Update Layer-4 TCP Checksum
    NAT64-->>Client: IPv6 Packet (Src: 64:ff9b::c633:6401, Dst: 2001:db8::10, TCP SYN-ACK)
```

---

## 4. Linux Kernel C Data Structures

Stateful NAT64 engines (such as Linux `jool` or OpenBSD `pf`) manage sessions via kernel hashing tables:

```c
/* Stateful NAT64 Session Descriptor */
struct nat64_session {
    struct in6_addr     src_v6;         /* Client IPv6 Address */
    struct in6_addr     dst_v6;         /* Synthetic IPv6 Address (64:ff9b::/96) */
    __be16              src_port_v6;    /* Client Layer-4 Port */
    __be16              dst_port_v6;    /* Destination Layer-4 Port */

    struct in_addr      src_v4;         /* Gateway Leased IPv4 Address */
    struct in_addr      dst_v4;         /* Extracted Target IPv4 Address */
    __be16              src_port_v4;    /* Gateway Translated Port */
    __be16              dst_port_v4;    /* Destination Layer-4 Port */

    __u8                protocol;       /* IPPROTO_TCP or IPPROTO_UDP */
    __u32               state;          /* TCP FSM State (SYN_SENT, ESTABLISHED, etc.) */
    unsigned long       last_activity;  /* Expiration timer */
    struct hlist_node   node_v6;
    struct hlist_node   node_v4;
};

/* RFC 6052 Prefix Mapping Descriptor */
struct rfc6052_prefix {
    struct in6_addr     prefix;         /* e.g. 64:ff9b:: */
    __u8                prefix_len;     /* 32, 40, 48, 56, 64, or 96 */
};
```

---

## 5. Compilable Systems C Implementation: DNS64 Synthesizer & NAT64 Packet Translator

The following compilable C program demonstrates extracting an embedded IPv4 address from a synthesized `64:ff9b::/96` IPv6 address and translating packet headers:

```c
/*
 * nat64_translator.c - Compilable DNS64 Synthesizer & NAT64 Header Translator
 * Compile: gcc -O2 -Wall -Wextra -pthread nat64_translator.c -o nat64_translator
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

#define WELL_KNOWN_PREFIX_HIGH 0x0064FF9BULL

/* Synthesize RFC 6052 AAAA record from IPv4 A record */
void dns64_synthesize(const char *ipv4_str, struct in6_addr *out_v6) {
    struct in_addr v4;
    inet_pton(AF_INET, ipv4_str, &v4);

    memset(out_v6, 0, sizeof(struct in6_addr));
    /* High 32 bits: 64:ff9b:: */
    out_v6->s6_addr[0] = 0x00; out_v6->s6_addr[1] = 0x64;
    out_v6->s6_addr[2] = 0xFF; out_v6->s6_addr[3] = 0x9B;
    /* Bytes 4-11: zeros */
    /* Bytes 12-15: IPv4 address bytes */
    memcpy(&out_v6->s6_addr[12], &v4.s_addr, 4);
}

/* Extract IPv4 address from synthesized RFC 6052 IPv6 */
void nat64_extract_ipv4(const struct in6_addr *in_v6, struct in_addr *out_v4) {
    memcpy(&out_v4->s_addr, &in_v6->s6_addr[12], 4);
}

int main(void) {
    const char *legacy_ipv4 = "198.51.100.1";
    struct in6_addr synth_v6;
    struct in_addr extracted_v4;
    char v6_str[INET6_ADDRSTRLEN];
    char v4_str[INET_ADDRSTRLEN];

    /* 1. DNS64 Synthesis */
    dns64_synthesize(legacy_ipv4, &synth_v6);
    inet_ntop(AF_INET6, &synth_v6, v6_str, sizeof(v6_str));
    printf("DNS64 Synthesis:\n");
    printf("  Original IPv4:       %s\n", legacy_ipv4);
    printf("  Synthesized IPv6:    %s\n\n", v6_str);

    /* 2. NAT64 Address Extraction */
    nat64_extract_ipv4(&synth_v6, &extracted_v4);
    inet_ntop(AF_INET, &extracted_v4, v4_str, sizeof(v4_str));
    printf("NAT64 Header De-encapsulation:\n");
    printf("  Incoming IPv6 Dest:  %s\n", v6_str);
    printf("  Extracted IPv4 Dest: %s\n", v4_str);

    if (strcmp(legacy_ipv4, v4_str) == 0) {
        printf("  [SUCCESS] Bidirectional RFC 6052 Translation Verified.\n");
    } else {
        printf("  [FAILURE] Address mismatch!\n");
    }

    return 0;
}
```

---

## 6. Production War Story: The 464XLAT Mobile Gaming Blackout

### The Incident
In 2018, a major mobile cellular carrier transitioned their nationwide 4G/LTE and 5G cellular network to a pure **IPv6-Only Single-Stack** architecture with NAT64/DNS64. Every subscriber handset received strictly an IPv6 address (`2607:fb90::/64`); zero IPv4 addresses were allocated.

While standard web browsers, streaming platforms, and email clients operated seamlessly, millions of subscribers found that multiplayer mobile games, legacy banking applications, and corporate VPN clients crashed or refused to connect.

### The Investigation
Mobile application traffic captures revealed the root problem:
1. Modern applications perform standard DNS lookups for domain names (e.g. `connect.game.example.com`). The cellular carrier's DNS64 synthesized a `64:ff9b::` address, and the application communicated over IPv6 to the carrier's NAT64 gateway without issue.
2. However, legacy mobile games and VPN clients had bypassed DNS resolution completely. To optimize socket establishment times, developers had hardcoded numeric IPv4 socket literals directly in the source code:
   ```c
   struct sockaddr_in sin;
   sin.sin_family = AF_INET;
   sin.sin_addr.s_addr = inet_addr("203.0.113.10"); // Hardcoded IPv4 literal!
   connect(sock, (struct sockaddr *)&sin, sizeof(sin));
   ```
3. Because the cellular interface possessed zero IPv4 addresses and zero IPv4 routes, the operating system kernel immediately failed the `connect()` system call with `ENETUNREACH` ("Network is unreachable").

### The Root Cause: The IPv4 Literal Trap
DNS64 only functions when applications initiate domain name queries. It cannot intercept raw `AF_INET` system calls targeting numeric IPv4 literals.

### The Remediation: Deployment of 464XLAT (RFC 6877)
The carrier and mobile operating system vendors implemented **464XLAT**:
1. **CLAT (Customer-Side Translator)**: A lightweight daemon running inside the client operating system (Android / iOS) creates a virtual IPv4 loopback interface (`tun0`) and assigns a dummy private IPv4 address (`192.0.0.4`).
2. When legacy applications transmit to an IPv4 literal (`203.0.113.10`), the local CLAT intercepts the raw IPv4 packets and translates them into synthesized IPv6 packets targeting `64:ff9b::203.0.113.10`.
3. The packets traverse the IPv6-only cellular core natively.
4. **PLAT (Provider-Side Translator)**: The carrier's central NAT64 gateway translates the packets back into standard IPv4 onto the public internet.
Deploying CLAT restored 100% backward compatibility for all legacy applications on IPv6-only cellular infrastructure.
