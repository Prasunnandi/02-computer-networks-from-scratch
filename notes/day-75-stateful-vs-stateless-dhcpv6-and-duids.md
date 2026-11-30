# Day 75: Stateful vs Stateless DHCPv6, DUIDs & Prefix Delegation

While IPv6 SLAAC enables zero-touch autonomous address autoconfiguration, enterprise networks require granular administrative control, predictable IP auditing, centralized DNS search lists, Network Time Protocol (NTP) servers, and automated hierarchical prefix assignment for downstream routers. The **Dynamic Host Configuration Protocol for IPv6 (DHCPv6)**, standardized in **RFC 8415** (obsoleting RFC 3315), fulfills these capabilities.

Unlike DHCPv4, which relied on layer-2 broadcasts over UDP ports 67/68, DHCPv6 operates exclusively over **IPv6 link-local multicast** (`ff02::1:2` for All_DHCP_Relay_Agents_and_Servers) over UDP ports **546** (client) and **547** (server/relay). Furthermore, DHCPv6 separates stateful address management from stateless parameter dissemination, dynamically coordinated through Router Advertisement flags.

---

## 1. Architectural Interaction: The M and O Router Advertisement Flags

A host determines whether to initiate DHCPv6 by inspecting the 1-bit flags inside the ICMPv6 Router Advertisement (RA) header:

```text
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Type      |     Code      |          Checksum             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Cur Hop Limit  |M|O|H|Prf|P|Rsv|       Router Lifetime         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

1. **`M` (Managed Address Configuration Flag)**:
   - When `M = 1`, hosts must utilize **Stateful DHCPv6** to obtain their non-temporary IPv6 addresses.
   - When `M = 0`, address configuration defaults to SLAAC (if the PIO `A` flag is set).
2. **`O` (Other Configuration Flag)**:
   - When `O = 1` and `M = 0`, hosts use SLAAC for IP addresses, but invoke **Stateless DHCPv6** to query network parameters (DNS recursive nameservers, domain search lists, SIP servers).
   - When `O = 0` and `M = 0`, DHCPv6 is completely bypassed (pure SLAAC).

### Summary Matrix of IPv6 Autoconfiguration Modes

| M Flag | O Flag | Mode | Address Source | DNS / NTP Source |
| :---: | :---: | :--- | :--- | :--- |
| **0** | **0** | **Pure SLAAC** | SLAAC (RFC 4862) | RA RDNSS Options (RFC 8106) |
| **0** | **1** | **Stateless DHCPv6** | SLAAC (RFC 4862) | DHCPv6 (Information-Request) |
| **1** | **X** | **Stateful DHCPv6** | DHCPv6 (Solicit/Request) | DHCPv6 (Advertise/Reply) |

---

## 2. Stateless vs. Stateful DHCPv6 Message Exchanges

DHCPv6 defines two distinct operational workflows:

```mermaid
sequenceDiagram
    autonumber
    participant Client as DHCPv6 Client (UDP 546)
    participant Server as DHCPv6 Server / Relay (UDP 547)

    rect rgb(240, 248, 255)
    Note over Client, Server: Stateless DHCPv6 Workflow (M=0, O=1)
    Client->>Server: Information-Request (Transaction ID: 0x1A2B3C, Option: ORO [DNS, Domain])
    Server->>Client: Reply (Transaction ID: 0x1A2B3C, Options: DNS Servers, Search Domains)
    end

    rect rgb(245, 255, 245)
    Note over Client, Server: Stateful DHCPv6 Workflow (M=1)
    Client->>Server: Solicit (Transaction ID: 0x4D5E6F, Client DUID, IA_NA Option)
    Server->>Client: Advertise (Transaction ID: 0x4D5E6F, Server DUID, Leased IP, T1/T2)
    Client->>Server: Request (Transaction ID: 0x7A8B9C, Server DUID, Confirming Lease)
    Server->>Client: Reply (Transaction ID: 0x7A8B9C, Final Binding Confirmed)
    end
```

### Identity Associations: IA_NA vs. IA_PD
Stateful DHCPv6 groups addresses into **Identity Associations (IA)**:
- **`IA_NA` (Option 3 - Identity Association for Non-temporary Addresses)**: Used by ordinary end-hosts to lease individual `/128` unicast addresses.
- **`IA_PD` (Option 25 - Identity Association for Prefix Delegation)**: Used by Customer Premises Equipment (CPE) or edge routers to request an entire network prefix (e.g., `/56` or `/60`) from an upstream Internet Service Provider (ISP) for automated downstream subnetting.

---

## 3. Mathematical Foundations: DUID Formats & Exponential Backoff

### A. DHCP Unique Identifier (DUID) Structures
Every DHCPv6 client and server is uniquely identified by a globally unique DUID. RFC 8415 defines four standardized formats:

1. **DUID-LLT (Type 1: Link-Layer Address Plus Time)**:
   $$\text{DUID} = [\text{Type: 0x0001}] \mathbin{\Vert} [\text{Hardware Type (16 bits)}] \mathbin{\Vert} [\text{Time (32 bits)}] \mathbin{\Vert} [\text{Link-Layer Address}]$$
   The 32-bit timestamp counts seconds elapsed since midnight UTC, January 1, 2000 (Epoch 2000):
   $$\text{Timestamp} = t_{\text{current}} - 946684800$$
2. **DUID-EN (Type 2: Enterprise Number)**:
   $$\text{DUID} = [\text{Type: 0x0002}] \mathbin{\Vert} [\text{IANA Private Enterprise Number (32 bits)}] \mathbin{\Vert} [\text{Vendor Identifier}]$$
3. **DUID-LL (Type 3: Link-Layer Address)**:
   $$\text{DUID} = [\text{Type: 0x0003}] \mathbin{\Vert} [\text{Hardware Type (16 bits)}] \mathbin{\Vert} [\text{Link-Layer Address}]$$
4. **DUID-UUID (Type 4: UUID)**:
   $$\text{DUID} = [\text{Type: 0x0004}] \mathbin{\Vert} [\text{128-bit RFC 4122 UUID}]$$

---

### B. Transmission Backoff Algorithm & Jitter
To prevent synchronization storms where thousands of hosts flood a DHCPv6 server simultaneously after a power failure, retransmission intervals are calculated using an exponential backoff formula with uniform random jitter:

Let:
- $RT$: Retransmission Timeout.
- $IRT$: Initial Retransmission Time (default 1 second for Solicit).
- $MRT$: Maximum Retransmission Time (default 120 seconds).
- $RAND$: A uniform random variable between $-0.1$ and $+0.1$:
  $$RAND \sim \text{Uniform}(-0.1, 0.1)$$

The first retransmission interval $RT_0$ is:
$$RT_0 = IRT + RAND \times IRT$$

For subsequent retransmissions $k \ge 1$:
$$RT_k = 2 \times RT_{k-1} + RAND \times RT_{k-1}$$

If $RT_k > MRT$, the interval is clamped:
$$RT_k = MRT + RAND \times MRT$$

---

## 4. Linux Kernel C Data Structures

DHCPv6 client daemons (`systemd-networkd`, `dhclient`) construct wire messages matching the following C layouts:

```c
/* DHCPv6 Base Message Wire Format (RFC 8415 Section 8) */
struct dhcp6_msg {
    __u8    msg_type;       /* 1 = Solicit, 2 = Advertise, 3 = Request, 7 = Reply, 11 = Info-Request */
    __u8    transaction_id[3]; /* 24-bit random transaction identifier */
    __u8    options[0];     /* Variable length options chain */
} __attribute__((packed));

/* DUID-LLT (Type 1) Wire Structure */
struct dhcp6_duid_llt {
    __be16  type;           /* 0x0001 */
    __be16  hw_type;        /* 0x0001 = Ethernet */
    __be32  time;           /* Seconds since Jan 1, 2000 UTC */
    __u8    lladdr[6];      /* 48-bit MAC address */
} __attribute__((packed));

/* IA_NA Option (Option 3) */
struct dhcp6_ia_na {
    __be16  opt_type;       /* 3 */
    __be16  opt_len;        /* 12 + length of sub-options */
    __be32  iaid;           /* Identity Association Identifier */
    __be32  t1;             /* Renewal time in seconds */
    __be32  t2;             /* Rebind time in seconds */
    __u8    sub_options[0]; /* Enclosed IAADDR options */
} __attribute__((packed));

/* IA Address Option (Option 5) */
struct dhcp6_iaaddr {
    __be16  opt_type;       /* 5 */
    __be16  opt_len;        /* 24 bytes */
    struct in6_addr addr;   /* Leased 128-bit IPv6 address */
    __be32  preferred_lft;  /* Preferred lifetime */
    __be32  valid_lft;      /* Valid lifetime */
} __attribute__((packed));
```

---

## 5. Compilable Systems C Implementation: DUID-LLT Generator & Solicit Packet Builder

The following compilable C program computes an authentic DUID-LLT based on Epoch 2000 time and formats a DHCPv6 Solicit packet:

```c
/*
 * dhcp6_solicit.c - Compilable DHCPv6 DUID-LLT & Solicit Packet Builder
 * Compile: gcc -O2 -Wall -Wextra -pthread dhcp6_solicit.c -o dhcp6_solicit
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <arpa/inet.h>

#define DHCP6_SOLICIT     1
#define OPTION_CLIENTID   1
#define OPTION_IA_NA      3
#define DUID_TYPE_LLT     1
#define HWTYPE_ETHERNET   1
#define EPOCH_2000_OFFSET 946684800ULL

struct dhcp6_header {
    uint8_t  msg_type;
    uint8_t  xid[3];
} __attribute__((packed));

struct duid_llt {
    uint16_t type;
    uint16_t hw_type;
    uint32_t time;
    uint8_t  mac[6];
} __attribute__((packed));

int main(void) {
    uint8_t buffer[512];
    size_t offset = 0;

    /* 1. Header: Solicit with Transaction ID 0x3A2B1C */
    struct dhcp6_header hdr;
    hdr.msg_type = DHCP6_SOLICIT;
    hdr.xid[0] = 0x3A;
    hdr.xid[1] = 0x2B;
    hdr.xid[2] = 0x1C;
    memcpy(buffer + offset, &hdr, sizeof(hdr));
    offset += sizeof(hdr);

    /* 2. Option: Client Identifier (Option 1) */
    uint16_t opt_clientid_code = htons(OPTION_CLIENTID);
    uint16_t opt_clientid_len = htons((uint16_t)sizeof(struct duid_llt));
    memcpy(buffer + offset, &opt_clientid_code, 2); offset += 2;
    memcpy(buffer + offset, &opt_clientid_len, 2);  offset += 2;

    /* 3. Build DUID-LLT */
    struct duid_llt duid;
    duid.type = htons(DUID_TYPE_LLT);
    duid.hw_type = htons(HWTYPE_ETHERNET);

    time_t now = time(NULL);
    uint32_t epoch2000_time = (uint32_t)(now - EPOCH_2000_OFFSET);
    duid.time = htonl(epoch2000_time);

    uint8_t test_mac[6] = {0x00, 0x50, 0x56, 0xC0, 0x00, 0x08};
    memcpy(duid.mac, test_mac, 6);

    memcpy(buffer + offset, &duid, sizeof(duid));
    offset += sizeof(duid);

    printf("DHCPv6 Solicit Packet Constructed:\n");
    printf("  Total Packet Size: %zu bytes\n", offset);
    printf("  Message Type: %u (SOLICIT)\n", hdr.msg_type);
    printf("  Transaction ID: 0x%02X%02X%02X\n", hdr.xid[0], hdr.xid[1], hdr.xid[2]);
    printf("  DUID-LLT Time (Seconds since 2000): %u\n", epoch2000_time);
    printf("  Client MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           test_mac[0], test_mac[1], test_mac[2],
           test_mac[3], test_mac[4], test_mac[5]);

    return 0;
}
```

---

## 6. Production War Story: The Split-Brain RA Flag Disconnect

### The Incident
A multinational media corporation deployed dual-redundant core routers (`Router-A` and `Router-B`) on their production broadcast editing network. Within hours of the deployment, media workstations began intermittently disconnecting from video rendering servers. Packet captures demonstrated that client workstations were flapping their network configuration: workstations would lose their default IPv6 gateway, obtain multiple colliding addresses, or fail to resolve internal company domain names.

### The Investigation
Network engineers captured all ICMPv6 Router Advertisements on the client VLAN:
- **`Router-A` RA Capture**:
  - `M Flag = 0`, `O Flag = 1` (Stateless DHCPv6)
  - Prefix Information Option: `2001:db8:100::/64` with `A=1` (Autonomous autoconfiguration enabled)
- **`Router-B` RA Capture**:
  - `M Flag = 1`, `O Flag = 1` (Stateful DHCPv6)
  - Prefix Information Option: `2001:db8:100::/64` with `A=0` (Autonomous autoconfiguration disabled)

### The Root Cause: Asymmetric Autoconfiguration Conflict
Because `Router-A` and `Router-B` had been configured by different teams during a staggered migration:
1. When `Router-A` broadcasted its RA, workstations initiated SLAAC, configured an address autonomously, and sent an `Information-Request` to DHCPv6 to obtain DNS nameservers.
2. A few seconds later, `Router-B` broadcasted its conflicting RA. Workstations saw `M=1` and `A=0`, launched a stateful `Solicit` transaction to lease a new address from the DHCPv6 cluster, and marked their previous SLAAC address as unmanaged or deprecated.
3. The centralized DHCPv6 server cluster was overwhelmed by thousands of stateful lease allocations occurring in lockstep every time `Router-B` advertised.
4. When workstations transitioned between SLAAC addresses and stateful leased addresses, long-lived TCP sockets were severed.

### The Remediation
1. **Automated Configuration Synchronization**: The network engineering team established continuous CI/CD validation across router configuration scripts, ensuring that all routers in a First-Hop Redundancy Protocol (FHRP) group share identical `M`, `O`, and `A` flag settings.
2. **Standardization on Stateful DHCPv6**: For enterprise compliance and auditability, both routers were locked to `M=1`, `O=1`, and `A=0`, delegating 100% of address and DNS assignments to the redundant DHCPv6 server cluster.
