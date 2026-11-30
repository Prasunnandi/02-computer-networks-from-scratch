# Day 71: IPv6 Addressing: 128-Bit Hex Notation & Scopes

The global internet was built upon Internet Protocol Version 4 (IPv4), which defined a 32-bit address space yielding $2^{32} = 4,294,967,296$ unique addresses. The explosive proliferation of smartphones, cloud datacenters, container virtualization, and Internet of Things (IoT) devices exhausted the public IPv4 address pool. While Network Address Translation (NAT) prolonged IPv4's lifespan, it broke end-to-end connectivity, introduced stateful middlebox failures, and degraded real-time peer-to-peer protocols. Internet Protocol Version 6 (IPv6, RFC 8200) restores the foundational architectural principle of end-to-end addressing by expanding the address space to 128 bits while eliminating the need for NAT.

---

## 1. The 128-Bit Address Space & RFC 5952 Canonical Formatting

An IPv6 address consists of **128 bits** (16 bytes), organized into eight 16-bit blocks (hextets or quads) separated by colons:
```text
2001:0db8:0000:0000:0008:0800:200c:417a
```

To eliminate ambiguity across logging parsers, security filters, and text tools, **RFC 5952** mandates the **canonical text representation of IPv6 addresses**:

1. **Leading Zero Suppression**: Leading zeroes within each 16-bit hextet must be suppressed:
   - `0008` becomes `8`
   - `0db8` becomes `db8`
   - `0000` becomes `0`
2. **Double Colon (`::`) Compression**:
   - Exactly one contiguous run of two or more consecutive all-zero hextets (`0:0:...`) **must** be compressed to `::`.
   - If multiple non-adjacent all-zero sequences exist, the `::` operator **must** compress the longest consecutive run.
   - If runs of zeroes have identical length, the `::` operator **must** compress the first occurring sequence.
   - The symbol `::` can appear only **once** in any address.
3. **Lowercase Hexadecimal**: Hexadecimal digits `a` through `f` must strictly use lowercase characters (`2001:db8::1`, not `2001:DB8::1`).

### Canonical Transformation Example

```text
Original:    2001:0db8:0000:0000:0008:0800:200c:417a
Step 1:      2001:db8:0:0:8:800:200c:417a       (Suppress leading zeroes)
Step 2:      2001:db8::8:800:200c:417a          (Compress longest all-zero run)
```

---

## 2. Address Scopes and Architecture

Unlike IPv4, where a network interface typically possesses a single IP address, an IPv6 interface **always possesses multiple concurrent IPv6 addresses**, each serving a distinct scope:

```text
+--------------------------------------------------------------------------+
|                        IPv6 Address Scopes                               |
+------------------------------------+-------------------------------------+
| Link-Local                         | fe80::/10 (fe80:: to febf::)        |
| - Strictly isolated to local wire  | Requires zone index (e.g. %eth0)   |
+------------------------------------+-------------------------------------+
| Unique Local Address (ULA)         | fc00::/7 (fd00::/8 locally assigned)|
| - Private routable within enterprise| Analogous to RFC 1918 IPv4          |
+------------------------------------+-------------------------------------+
| Global Unicast (GUA)               | 2000::/3 (2000:: to 3fff::)         |
| - Globally routable on public web  | Public Internet traffic             |
+------------------------------------+-------------------------------------+
| Multicast                          | ff00::/8                            |
| - 1-to-many communication          | Replaces all IPv4 broadcast traffic |
+------------------------------------+-------------------------------------+
```

### 1. Link-Local Addresses (`fe80::/10`)
Every active IPv6 interface automatically generates a link-local address upon boot. Link-local traffic is never forwarded across routers. Because identical link-local addresses can exist on separate physical interfaces on the same machine, link-local addresses require an explicit **Zone Index** (or Scope ID):
```text
fe80::1ff:fe00:3a10%eth0      (Linux shell syntax)
fe80::1ff:fe00:3a10%1         (Windows interface index syntax)
```

### 2. Unique Local Addresses (ULA, `fc00::/7`)
Defined in RFC 4193, ULAs provide routable private addressing for corporate intranets without requiring global coordination:
- Prefix `fd00::/8`: 40-bit pseudo-random Global ID followed by 16-bit Subnet ID, guaranteeing that overlapping internal mergers rarely suffer IP collisions.

### 3. Global Unicast Addresses (GUA, `2000::/3`)
The public routable internet address space. Standard hierarchical topology:
- **Global Routing Prefix**: Assigned by RIRs/ISPs (typically `/48` or `/32`).
- **Subnet ID**: 16 bits assigned by the organization, providing $2^{16} = 65,536$ distinct subnets.
- **Interface ID**: 64 bits identifying the specific host interface.

### 4. Multicast & Solicited-Node Multicast (`ff02::1:ff00:0/104`)
IPv6 has **zero broadcast addresses**. Broadcast storms that plagued IPv4 are eliminated. Instead, IPv6 uses Multicast:
- `ff02::1`: All-Nodes multicast (replaces `255.255.255.255`).
- `ff02::2`: All-Routers multicast.
- **Solicited-Node Multicast**: Formed by appending the lower 24 bits of an interface's IPv6 address to the prefix `ff02::1:ff00:0/104`. Ethernet NICs hash these 24 bits directly into hardware MAC multicast filter registers (`33:33:xx:xx:xx:xx`), ensuring that host CPUs are never interrupted for neighbor discovery queries meant for other devices on the wire.

---

## 3. Kernel C Data Structures & Binary Interfaces

In the Linux kernel and POSIX socket API, IPv6 addresses are represented by `struct in6_addr`, defined in `<netinet/in.h>`:

```c
#include <netinet/in.h>
#include <stdint.h>

/*
 * struct in6_addr - 128-bit IPv6 address representation
 */
struct in6_addr {
    union {
        uint8_t  __u6_addr8[16];   /* 16 x 8-bit octets */
        uint16_t __u6_addr16[8];   /* 8 x 16-bit words */
        uint32_t __u6_addr32[4];   /* 4 x 32-bit dwords */
    } __in6_u;
};
#define s6_addr   __in6_u.__u6_addr8
#define s6_addr16 __in6_u.__u6_addr16
#define s6_addr32 __in6_u.__u6_addr32

/*
 * struct sockaddr_in6 - IPv6 socket address structure
 * Memory layout: 28 bytes total
 */
struct sockaddr_in6 {
    sa_family_t     sin6_family;    /* Offset:  0, Size: 2 bytes - AF_INET6 */
    in_port_t       sin6_port;      /* Offset:  2, Size: 2 bytes - Port (Network Byte Order) */
    uint32_t        sin6_flowinfo;  /* Offset:  4, Size: 4 bytes - IPv6 Traffic Class & Flow Label */
    struct in6_addr sin6_addr;      /* Offset:  8, Size: 16 bytes - 128-bit IPv6 Address */
    uint32_t        sin6_scope_id;  /* Offset: 24, Size: 4 bytes - Interface index for link-local */
}; /* Total Size: 28 bytes */
```

### The Critical Role of `sin6_scope_id`

When connecting to or binding a link-local address (`fe80::...`), the Linux kernel routing table cannot determine which physical network interface to egress the packet through because all network interfaces share the `fe80::/10` routing prefix. Software **must** set `sin6_scope_id` to the kernel's numerical interface index (`if_nametoindex("eth0")`). Failure to set this field results in immediate `EINVAL` (Invalid argument) or `EHOSTUNREACH` (No route to host).

---

## 4. Mathematical Foundations of IPv6 Capacity

The scale of the 128-bit address space requires mathematical contextualization:

### 1. Total Addressable Magnitudes

The total addressable space of IPv6 is:
$$N_{\text{IPv6}} = 2^{128} = 340,282,366,920,938,463,463,374,607,431,768,211,456 \approx 3.4028 \times 10^{38}$$

Comparing IPv6 capacity to IPv4:
$$\text{Expansion Ratio} = \frac{2^{128}}{2^{32}} = 2^{96} \approx 7.9228 \times 10^{28} \text{ times larger}$$

To appreciate this scale relative to the Earth's total surface area ($A_{\text{Earth}} \approx 5.1 \times 10^{14}\text{ m}^2 = 5.1 \times 10^{20}\text{ mm}^2$):
$$\text{Density} = \frac{3.4028 \times 10^{38}}{5.1 \times 10^{20}\text{ mm}^2} \approx 6.67 \times 10^{17} \text{ unique IP addresses per square millimeter of Earth!}$$

### 2. Standard Subnet Capacity (`/64`)

The standard IPv6 edge subnet is fixed by RFC 4291 to **`/64`** (64 bits of network prefix and 64 bits of host interface ID). A single `/64` local network contains:
$$2^{64} = 18,446,744,073,709,551,616 \text{ hosts}$$

This single `/64` subnet contains **$4.29$ billion times the entire address capacity of the legacy IPv4 global internet**.

---

## 5. Compilable C Implementation: Canonical IPv6 Parser & Scope Resolver

The following compilable C program demonstrates parsing arbitrary IPv6 strings, resolving interface scope IDs, classifying address scopes, and formatting canonical RFC 5952 text representations.

```c
/*
 * ipv6_parser.c - Canonical IPv6 Parser, Classifier & Scope Resolver
 * Compile with: gcc -O2 -Wall -Wextra -pthread ipv6_parser.c -o ipv6_parser
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <netinet/in.h>

/* Classifies IPv6 address scope */
static const char *classify_ipv6_scope(const struct in6_addr *addr) {
    if (IN6_IS_ADDR_LOOPBACK(addr)) {
        return "Loopback (::1)";
    }
    if (IN6_IS_ADDR_UNSPECIFIED(addr)) {
        return "Unspecified (::)";
    }
    if (IN6_IS_ADDR_LINKLOCAL(addr)) {
        return "Link-Local (fe80::/10)";
    }
    if (IN6_IS_ADDR_MULTICAST(addr)) {
        return "Multicast (ff00::/8)";
    }
    /* ULA check: first byte is 0xfc or 0xfd (fc00::/7) */
    if ((addr->s6_addr[0] & 0xfe) == 0xfc) {
        return "Unique Local (ULA fc00::/7)";
    }
    /* Global Unicast: 2000::/3 (first 3 bits are 001) */
    if ((addr->s6_addr[0] & 0xe0) == 0x20) {
        return "Global Unicast (GUA 2000::/3)";
    }
    return "Reserved / Other";
}

/* Derives Solicited-Node Multicast Address from target IPv6 address */
static void get_solicited_node_multicast(const struct in6_addr *in, struct in6_addr *out) {
    memset(out, 0, sizeof(struct in6_addr));
    out->s6_addr[0] = 0xff;
    out->s6_addr[1] = 0x02;
    out->s6_addr[11] = 0x01;
    out->s6_addr[12] = 0xff;
    /* Copy lower 24 bits */
    out->s6_addr[13] = in->s6_addr[13];
    out->s6_addr[14] = in->s6_addr[14];
    out->s6_addr[15] = in->s6_addr[15];
}

int main(void) {
    printf("[+] Initializing Canonical IPv6 Parser and Scope Classifier...\n\n");

    const char *test_addresses[] = {
        "::1",
        "2001:0db8:0000:0000:0000:0000:1428:57ab",
        "fe80::1ff:fe00:3a10",
        "fd12:3456:789a:1::42",
        "ff02::1"
    };

    size_t count = sizeof(test_addresses) / sizeof(test_addresses[0]);

    for (size_t i = 0; i < count; i++) {
        struct in6_addr addr;
        if (inet_pton(AF_INET6, test_addresses[i], &addr) != 1) {
            fprintf(stderr, "[-] Failed to parse address: %s\n", test_addresses[i]);
            continue;
        }

        /* Format into canonical RFC 5952 string */
        char canonical_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &addr, canonical_str, sizeof(canonical_str));

        /* Compute solicited node multicast */
        struct in6_addr snm;
        get_solicited_node_multicast(&addr, &snm);
        char snm_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &snm, snm_str, sizeof(snm_str));

        printf("Input Address   : %s\n", test_addresses[i]);
        printf("Canonical Form  : %s\n", canonical_str);
        printf("Scope           : %s\n", classify_ipv6_scope(&addr));
        printf("Solicited-Node  : %s\n", snm_str);
        printf("--------------------------------------------------------------------\n");
    }

    return 0;
}
```

---

## 6. Production War Story: The Link-Local Zone Index Omission Outage

### The Incident
An enterprise cloud migration team deployed a newly containerized microservices application onto a bare-metal Kubernetes cluster. The team configured internal service discovery to resolve service endpoints using IPv6 link-local addresses (`fe80::...`) to optimize routing without consuming global IP pools.

Immediately following cutover, inter-service communication failed completely:
- Front-end proxy pods attempting to call backend payment services logged hundreds of connection errors per second:
```text
dial tcp [fe80::216:3eff:fe24:9a01]:8080: connect: invalid argument (EINVAL)
```
- Health probes failed across 80 worker pods, and the cluster entered a cascading restart loop.

### The Investigation
Engineers initially suspected that the link-local addresses were mistyped or that iptables firewalls were dropping the packets. However, running `ping` directly from the host terminal also failed:
```bash
ping fe80::216:3eff:fe24:9a01
connect: Invalid argument
```

The team inspected the routing table:
```bash
ip -6 route show
fe80::/64 dev eth0 proto kernel metric 256
fe80::/64 dev veth_c1 proto kernel metric 256
fe80::/64 dev veth_c2 proto kernel metric 256
```

### The Root Cause
A link-local address is topologically ambiguous: because every active network interface possesses a route for `fe80::/64`, the operating system's routing subsystem cannot decide which physical or virtual interface should transmit the packet unless explicitly instructed.

The application's connection string:
```text
proto-clear://[fe80::216:3eff:fe24:9a01]:8080
```
was missing the mandatory **Zone Index (Scope ID)** (`%eth0` or `%veth_c1`). When passing this string to `getaddrinfo()` and `connect()`, the C library left `sin6_scope_id` set to `0`. The Linux kernel rejected the system call with `EINVAL` because an unspecified scope ID is illegal for link-local destinations.

### The Remediation
1. The engineering team updated the internal cluster addressing scheme to use **Unique Local Addresses (ULA `fd00::/8`)** rather than link-local addresses. ULAs are globally scoped within the private routing domain, enabling unambiguous routing without requiring zone indices.
2. For low-level link-local testing, the team updated scripts to append `%eth0` (e.g. `ping fe80::216:3eff:fe24:9a01%eth0`), resolving the connectivity failures immediately.
