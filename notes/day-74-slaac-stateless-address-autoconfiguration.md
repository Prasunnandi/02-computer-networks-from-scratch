# Day 74: Stateless Address Autoconfiguration (SLAAC) & Interface Identifiers

In legacy IPv4 environments, dynamic client network provisioning required either manual static assignment by system administrators or a stateful Dynamic Host Configuration Protocol (DHCPv4) server maintaining transactional state tables of leased IP addresses. IPv6 introduces a paradigm shift known as **Stateless Address Autoconfiguration (SLAAC)**, formally specified in **RFC 4862**.

Under SLAAC, a host configures its own globally routable IPv6 addresses autonomously. The local router periodically announces network prefixes via ICMPv6 **Router Advertisements (RA)**, and each connected host combines the received 64-bit network prefix with an internally derived 64-bit **Interface Identifier (IID)**. Before binding the candidate address to its network interface, the host executes a mandatory **Duplicate Address Detection (DAD)** procedure to guarantee global uniqueness.

---

## 1. Architectural Workflow: The 4-Stage SLAAC Lifecycle

The complete SLAAC lifecycle proceeds through four deterministic stages:

```mermaid
sequenceDiagram
    autonumber
    participant Host as Host Interface
    participant Switch as Layer 2 Switch
    participant Router as Default Gateway (Router)

    Note over Host: Stage 1: Generate Link-Local Address (fe80::/64)
    Host->>Switch: Stage 2: Execute DAD for Link-Local Address (NS Target: fe80::IID, Src: ::)
    Note over Host: Wait 1s (RetransTimer). No collision detected -> Link-Local Address Bound!
    Host->>Router: Stage 3: Send Router Solicitation (RS) to ff02::2 (All-Routers)
    Router->>Host: Router Advertisement (RA) to ff02::1 (Prefix: 2001:db8:1::/64, Flags: A=1, L=1)
    Note over Host: Stage 4: Combine Prefix + IID -> Candidate Global Address (2001:db8:1::IID)
    Host->>Switch: Execute DAD for Global Address (NS Target: 2001:db8:1::IID, Src: ::)
    Note over Host: No collision -> Global Address transitioned from TENTATIVE to PREFERRED!
```

### Prefix Information Option (PIO) Flags
Inside the ICMPv6 Router Advertisement, the router attaches one or more **Prefix Information Options (PIO)** (Type 3). Two crucial 1-bit flags dictate host behavior:
- **`L` (On-Link Flag)**: When set to 1, indicates that addresses within the specified prefix are directly reachable on the local layer-2 segment without traversing a router.
- **`A` (Autonomous Address-Configuration Flag)**: When set to 1, authorizes the host to use the specified 64-bit prefix to autonomously construct a SLAAC IPv6 address.

---

## 2. Mathematical Formalization & Bitwise Derivations

### A. Modified EUI-64 Format (RFC 4291)
Originally, SLAAC generated the 64-bit Interface Identifier directly from the host's 48-bit IEEE 802 MAC address.

Let the 48-bit MAC address be represented as a sequence of six 8-bit octets:
$$\text{MAC} = [m_0, m_1, m_2, m_3, m_4, m_5]$$

The first octet $m_0$ contains two standard IEEE 802 control bits in its least significant bit positions:
$$m_0 = b_7 b_6 b_5 b_4 b_3 b_2 b_1 b_0$$
- Bit 0 ($b_0$): **Individual / Group ($I/G$) bit**. $0 = \text{Unicast}$, $1 = \text{Multicast}$.
- Bit 1 ($b_1$): **Universal / Local ($U/L$) bit**. In IEEE 802, $0 = \text{Universally Administered (OUI globally unique)}$, $1 = \text{Locally Administered}$.

#### The Universal/Local Bit Inversion
In IEEE 802, global uniqueness is represented by $0$. However, in IETF software architectures, developers preferred $1$ to represent global scope (so that manually typed, local interface identifiers like `::1` or `::2` would have $0$ in their local bit). Therefore, RFC 4291 mandates that the $U/L$ bit must be **inverted**:
$$m_0' = m_0 \oplus \text{0x02}$$

#### Octet Insertion
To expand 48 bits to 64 bits, the fixed 16-bit constant $\text{0xFFFE}$ is inserted between octet $m_2$ and octet $m_3$:
$$\text{IID}_{\text{EUI64}} = [m_0', m_1, m_2, \text{0xFF}, \text{0xFE}, m_3, m_4, m_5]$$

#### Worked Numerical Example
Given MAC address `00:1A:2B:3C:4D:5E`:
1. Invert bit 1 of first octet:
   $$m_0 = \text{0x00} = 0000\,0000_2$$
   $$m_0' = \text{0x00} \oplus \text{0x02} = \text{0x02} = 0000\,0010_2$$
2. Insert `0xFFFE` into the middle:
   $$\text{IID} = \text{02:1A:2B:FF:FE:3C:4D:5E}$$
3. Group into 16-bit hex words:
   $$\text{021A:2BFF:FE3C:4D5E}$$
4. Appended to prefix `2001:db8:acad::/64`, the global unicast address is:
   $$\text{2001:db8:acad:0:21a:2bff:fe3c:4d5e}$$

---

### B. RFC 7217 Semantically Opaque Interface Identifiers
Because EUI-64 embeds the physical MAC address directly into every outbound packet, a mobile device roaming across coffee shops, airports, and corporate offices leaks its permanent hardware identifier, enabling pervasive third-party geolocation tracking.

RFC 7217 solves this by defining **Semantically Opaque Interface Identifiers**, generating a cryptographically secure, stable pseudo-random IID per prefix using a Keyed Hash (HMAC-SHA256):

$$\text{IID} = \text{Truncate}_{64}\Big(\text{HMAC-SHA256}_{K}\big(\text{Prefix} \mathbin{\Vert} \text{Net\_Iface} \mathbin{\Vert} \text{Net\_ID} \mathbin{\Vert} \text{DAD\_Counter}\big)\Big)$$

Where:
- $K$: A 128-bit or 256-bit secret key stored permanently on the host and never transmitted over the network.
- $\text{Prefix}$: The 64-bit IPv6 subnet prefix announced by the router.
- $\text{Net\_Iface}$: Operating system interface identifier (e.g., `eth0` or interface index).
- $\text{Net\_ID}$: Network attachment identifier (e.g. Wi-Fi SSID).
- $\text{DAD\_Counter}$: Monotonically increasing collision counter initialized to $0$.

#### Mathematical Properties of RFC 7217
1. **Prefix Isolation**: A different prefix yields a completely uncorrelated IID:
   $$\forall P_1 \neq P_2, \quad \Pr\big(\text{IID}(P_1) = \text{IID}(P_2)\big) = 2^{-64}$$
   Trackers cannot correlate user activity across different networks.
2. **Stable per Subnet**: Within the same subnet prefix $P_1$, the generated IID is deterministic and identical across reboots, preserving stable DNS and firewall configurations.

---

## 3. Duplicate Address Detection (DAD) State Machine

Before an address can be used for communication, RFC 4862 mandates DAD verification:

```mermaid
stateDiagram-v2
    [*] --> TENTATIVE : Generate Candidate Address
    TENTATIVE --> SOLICITING : Join Solicited-Node Multicast Group
    SOLICITING --> DETECTING : Send NS (Src: ::, Target: Candidate)
    DETECTING --> CONFLICT : Received NA or Duplicate NS (Same Target)
    DETECTING --> PREFERRED : RetransTimer (1s) Expired without Conflict
    CONFLICT --> [*] : Disable IPv6 on Interface (or Increment DAD_Counter)
    PREFERRED --> [*] : Address Active & Ready for Transmission
```

1. The address is marked with kernel flag `IFA_F_TENTATIVE`. Outbound data traffic cannot use this address.
2. The host transmits a Neighbor Solicitation with:
   - **Source IPv6**: `::` (Unspecified Address).
   - **Destination IPv6**: Solicited-Node Multicast address of the candidate IP.
   - **Target IPv6**: The candidate address.
3. If any other host on the link already owns the address, it responds with an NA to `ff02::1` (All-Nodes), or if another host is concurrently trying to configure the same address, it transmits an identical NS with `::` source.
4. If a conflict occurs:
   - For EUI-64: Interface autoconfiguration halts permanently.
   - For RFC 7217: $\text{DAD\_Counter}$ increments by $1$, generating a new distinct candidate IID.

---

## 4. Linux Kernel C Data Structures

Kernel implementations in `<net/if_inet6.h>` and `<linux/ipv6.h>` track SLAAC address states via `struct inet6_ifaddr`:

```c
/* Linux Kernel IPv6 Interface Address Descriptor */
struct inet6_ifaddr {
    struct in6_addr     addr;           /* 128-bit IPv6 address */
    __u32               prefix_len;     /* Subnet prefix length (typically 64) */
    __u32               valid_lft;      /* Valid lifetime in seconds */
    __u32               prefered_lft;   /* Preferred lifetime in seconds */
    unsigned long       tstamp;         /* Timestamp of last update */

    __u8                probes;         /* Remaining DAD probes to send */
    __u8                flags;          /* Kernel address flags */
#define IFA_F_SECONDARY     0x01
#define IFA_F_NODAD         0x02
#define IFA_F_OPTIMISTIC    0x04
#define IFA_F_DADFAILED     0x08
#define IFA_F_HOMEADDRESS   0x10
#define IFA_F_DEPRECATED    0x20
#define IFA_F_TENTATIVE     0x40
#define IFA_F_PERMANENT     0x80
#define IFA_F_MANAGETEMPADDR 0x100
#define IFA_F_NOPREFIXROUTE 0x200

    struct net_device   *idev;          /* Associated network interface */
    struct hlist_node   addr_lst;
    refcount_t          refcnt;
};

/* ICMPv6 Prefix Information Option Wire Structure (RFC 4861) */
struct nd_opt_prefix_info {
    __u8   type;               /* 3 = Prefix Information */
    __u8   length;             /* 4 = 32 octets */
    __u8   prefix_len;         /* Typically 64 */
#if defined(__LITTLE_ENDIAN_BITFIELD)
    __u8   reserved1:6,
           autoconf:1,         /* A flag (Autonomous Address) */
           onlink:1;           /* L flag (On-Link) */
#elif defined(__BIG_ENDIAN_BITFIELD)
    __u8   onlink:1,
           autoconf:1,
           reserved1:6;
#endif
    __be32 valid_lifetime;     /* Valid lifetime in seconds */
    __be32 preferred_lifetime; /* Preferred lifetime in seconds */
    __u32  reserved2;
    struct in6_addr prefix;    /* 128-bit IPv6 Subnet Prefix */
} __attribute__((packed));
```

---

## 5. Compilable Systems C Implementation: EUI-64 & RFC 7217 Address Derivations

The following compilable C program computes both legacy Modified EUI-64 and modern RFC 7217 stable opaque identifiers.

```c
/*
 * slaac_derive.c - Compilable SLAAC EUI-64 & RFC 7217 IID Generator
 * Compile: gcc -O2 -Wall -Wextra slaac_derive.c -o slaac_derive
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

/* Convert 48-bit MAC to 64-bit Modified EUI-64 */
void generate_eui64(const uint8_t mac[6], uint8_t iid[8]) {
    /* 1. Copy first 3 octets of MAC */
    iid[0] = mac[0] ^ 0x02; /* Invert Universal/Local bit (Bit 1) */
    iid[1] = mac[1];
    iid[2] = mac[2];

    /* 2. Insert 0xFFFE constant */
    iid[3] = 0xFF;
    iid[4] = 0xFE;

    /* 3. Copy remaining 3 octets of MAC */
    iid[5] = mac[3];
    iid[6] = mac[4];
    iid[7] = mac[5];
}

/* Simplified FNV-1a 64-bit Hash for RFC 7217 Demonstration */
uint64_t fnv1a_64(const void *data, size_t len, uint64_t key) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint64_t hash = key ^ 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        hash ^= bytes[i];
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

int main(void) {
    uint8_t mac[6] = {0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E};
    uint8_t eui64_iid[8];
    uint8_t full_ipv6[16];
    char addr_str[INET6_ADDRSTRLEN];

    /* Subnet prefix: 2001:db8:beef:cafe::/64 */
    uint8_t prefix[8] = {0x20, 0x01, 0x0d, 0xb8, 0xbe, 0xef, 0xca, 0xfe};

    /* 1. Generate EUI-64 */
    generate_eui64(mac, eui64_iid);
    memcpy(full_ipv6, prefix, 8);
    memcpy(full_ipv6 + 8, eui64_iid, 8);

    inet_ntop(AF_INET6, full_ipv6, addr_str, sizeof(addr_str));
    printf("Original MAC Address: %02X:%02X:%02X:%02X:%02X:%02X\n",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    printf("Modified EUI-64 IID:  %02x%02x:%02x%02x:%02x%02x:%02x%02x\n",
           eui64_iid[0], eui64_iid[1], eui64_iid[2], eui64_iid[3],
           eui64_iid[4], eui64_iid[5], eui64_iid[6], eui64_iid[7]);
    printf("Resulting SLAAC IPv6: %s\n\n", addr_str);

    /* 2. Generate RFC 7217 Stable Opaque Address */
    uint64_t secret_key = 0xA1B2C3D4E5F60718ULL;
    uint32_t dad_counter = 0;
    char buffer[64];
    size_t blen = snprintf(buffer, sizeof(buffer), "eth0-office-%u", dad_counter);

    uint64_t opaque_hash = fnv1a_64(buffer, blen, secret_key);
    for (int i = 0; i < 8; ++i) {
        full_ipv6[8 + i] = (uint8_t)((opaque_hash >> ((7 - i) * 8)) & 0xFF);
    }

    inet_ntop(AF_INET6, full_ipv6, addr_str, sizeof(addr_str));
    printf("RFC 7217 Opaque IPv6 (DAD=0): %s\n", addr_str);

    return 0;
}
```

---

## 6. Production War Story: The Global MAC Address Tracking Leak

### The Incident
In 2012, security researchers conducted an extensive measurement study analyzing millions of client IPv6 connections across web search engines and Content Delivery Networks (CDNs). The study revealed that over 85% of mobile laptops and smartphones utilizing native IPv6 SLAAC were leaking their permanent, global IEEE 802 hardware MAC addresses in the lower 64 bits of their IPv6 packets.

Commercial ad-tracking networks took immediate advantage of this vulnerability. Even when users cleared their browser cookies, reset their advertising IDs, connected through private Wi-Fi networks, or utilized incognito browsing sessions, third-party advertising scripts correlated requests originating from the exact same 64-bit EUI-64 interface identifier:
```text
Home Wi-Fi:   2601:280:4000:100:21a:2bff:fe3c:4d5e  <-- Same MAC
Coffee Shop:  2607:fb90:200:40:21a:2bff:fe3c:4d5e   <-- Same MAC
University:   2001:468:180:2:21a:2bff:fe3c:4d5e     <-- Same MAC
```

Because the hardware MAC `00:1A:2B:3C:4D:5E` remained invariant, corporate employees carrying company laptops were systematically tracked across geographical regions, exposing user physical trajectories and home residences.

### The Root Cause
RFC 2462 and RFC 4291 specified Modified EUI-64 as the default mechanism for interface identifier generation without anticipating that IPv6 addresses would be exposed directly to untrusted internet endpoints. Because consumer operating systems at the time had not enabled privacy extensions by default, end-user privacy was fundamentally compromised.

### The Remediation
1. **RFC 4941 Privacy Extensions**: Operating systems (Windows, Linux, macOS, iOS, Android) updated their network stacks to generate short-lived, pseudo-random temporary addresses (valid for 24 hours) for all outbound client connections.
2. **RFC 7217 Stable Semantically Opaque Addresses**: The IETF published RFC 7217, deprecating EUI-64 as the default for SLAAC and replacing it with stable, keyed hashes that vary on every subnet prefix.
3. Linux kernel network defaults were updated in modern distributions:
   ```bash
   sysctl -w net.ipv6.conf.all.addr_gen_mode=2 # IN6_ADDR_GEN_MODE_STABLE_PRIVACY (RFC 7217)
   sysctl -w net.ipv6.conf.all.use_tempaddr=2 # Enable RFC 4941 privacy temporary addresses
   ```
