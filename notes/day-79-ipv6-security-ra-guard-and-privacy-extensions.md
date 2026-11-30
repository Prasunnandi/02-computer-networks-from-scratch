# Day 79: IPv6 Security: RA Guard, Privacy Extensions & Cryptographic Addresses

In legacy IPv4 networks, rogue DHCP servers posed a serious operational hazard, prompting switch vendors to develop DHCP Snooping and Dynamic ARP Inspection (DAI). In IPv6, the threat surface expands significantly due to Stateless Address Autoconfiguration (SLAAC) and the Neighbor Discovery Protocol (NDP).

Because any unauthenticated device on a local layer-2 segment can broadcast ICMPv6 **Router Advertisements (Type 134)**, an attacker—or a misconfigured workstation enabling internet sharing—can inject rogue default gateways, advertise compromised DNS resolvers (RFC 8106), or announce a Router Lifetime of zero to blackhole an entire network. To secure local link segments and safeguard client anonymity, modern networks enforce:
1. **RFC 6105 / RFC 7113 IPv6 RA Guard**: Layer-2 switch hardware inspection that intercepts and filters unauthorized Router Advertisements on client access ports.
2. **RFC 4941 Privacy Extensions**: Generating ephemeral, pseudo-random interface identifiers for outbound connections, deprecating addresses on a scheduled rotation to prevent user tracking.
3. **Cryptographically Generated Addresses (CGA, RFC 3972)**: Binding IPv6 interface addresses cryptographically to public keys to prevent address spoofing without requiring a Public Key Infrastructure (PKI).

---

## 1. Architectural Anatomy: The Rogue Router Advertisement Threat

```mermaid
sequenceDiagram
    autonumber
    participant Attacker as Rogue Node / Laptop (Port 12: UNTRUSTED)
    participant Switch as Layer 2 Switch with RA Guard
    participant Victim as Legitimate Client (Port 5: UNTRUSTED)
    participant Router as Legitimate Gateway (Port 24: TRUSTED)

    Note over Attacker: Attacker transmits Rogue RA<br/>(Prefix: 2001:db8:bad::/64, Router Lifetime: 1800s, Pref: High)
    Attacker->>Switch: Ingress ICMPv6 Type 134 (Router Advertisement)
    Note over Switch: RA Guard Engine intercepts frame on Port 12.<br/>Port 12 is UNTRUSTED!<br/>Drop frame immediately & log security alert.
    Note over Victim: Victim never receives rogue RA.<br/>Traffic flows securely to Port 24.
```

### Layer-2 Switch RA Guard Port Roles
Under RFC 6105 and RFC 7113:
- **`TRUSTED` Ports**: Switch ports connected to authorized network routers or uplinks. Router Advertisements (Type 134) and Router Redirects (Type 137) are forwarded unconditionally.
- **`UNTRUSTED` Ports**: Switch access ports connected to end-user workstations, printers, and virtual machines. Any incoming Router Advertisement or Router Redirect is intercepted, inspected, and dropped directly by hardware ASIC filters before entering the switching fabric.

---

## 2. Mathematical Formalization: RFC 4941 Privacy Extensions & Lifetime Decay

When a client generates a SLAAC address using Modified EUI-64, the permanent hardware MAC address is exposed to every destination server on the internet. RFC 4941 prevents long-term tracking by generating short-lived **Temporary Privacy Addresses**.

### A. The DESYNC_FACTOR Randomization Formula
If multiple workstations on an enterprise campus boots simultaneously, deterministic lifetime expiration would cause all machines to regenerate privacy addresses at the exact same second, generating simultaneous bursts of Duplicate Address Detection (DAD) multicast traffic.

To desynchronize address regeneration, RFC 4941 mandates adding a uniform pseudo-random jitter called $\text{DESYNC\_FACTOR}$:

Let:
- $T_{\text{valid}}$: Valid lifetime advertised by router (default 7 days = 604,800 seconds).
- $T_{\text{pref}}$: Preferred lifetime advertised by router (default 1 day = 86,400 seconds).
- $\text{MAX\_DESYNC\_FACTOR} = 600\text{ seconds}$ (10 minutes).

$$\text{DESYNC\_FACTOR} = \text{Uniform}(0, \text{MAX\_DESYNC\_FACTOR})$$
$$\text{Adjusted\_Preferred\_Lifetime} = \min\big(T_{\text{pref}}, \, T_{\text{valid}} - \text{DESYNC\_FACTOR}\big)$$

### B. Address State Lifecycle & Graceful Socket Drain
A temporary privacy address transitions across three distinct operational states:

```mermaid
stateDiagram-v2
    [*] --> PREFERRED : Generate via Random MD5/SHA Hash + DAD Verification
    PREFERRED --> DEPRECATED : Adjusted_Preferred_Lifetime Expires (24 Hours)
    DEPRECATED --> PURGED : Valid_Lifetime Expires (7 Days)
    PURGED --> [*] : Remove Address from Kernel Interface
```

1. **`PREFERRED`**: The address is active for both inbound reception and newly initiated outbound TCP/UDP sockets.
2. **`DEPRECATED`**: The preferred lifetime has expired. **New** outbound connections are forbidden from selecting this address; a newly generated temporary address is chosen instead. However, existing, long-lived TCP connections already bound to this address continue uninterrupted until they close naturally.
3. **`PURGED`**: The valid lifetime has expired. The address is completely removed from the operating system interface.

### Step-by-Step RFC 4941 Address Generation Algorithm
When a network interface configures a public address via SLAAC, the kernel privacy engine executes the following loop:
1. Initialize a 64-bit seed $S_0$ using a cryptographically secure random number generator (e.g. `/dev/urandom`).
2. Concatenate the seed with the 64-bit interface MAC address or permanent EUI-64 identifier:
   $$D = S_t \mathbin{\Vert} \text{IID}_{\text{permanent}}$$
3. Compute the MD5 or SHA-256 digest of $D$:
   $$H = \text{MD5}(D)$$
4. Extract the leftmost 64 bits of $H$ to serve as the candidate temporary IID.
5. Invert the Universal/Local bit (Bit 1 of octet 0) to ensure the address is flagged as locally administered ($0$).
6. Save the rightmost 64 bits of $H$ as the next iteration seed $S_{t+1}$.
7. Run Duplicate Address Detection (DAD) on the candidate temporary address. If collision occurs, re-seed and repeat.

### Linux Kernel Privacy Configuration Parameters
System administrators configure RFC 4941 behavior using sysctl:
```bash
# Enable RFC 4941 privacy extensions:
# 0 = disabled (use EUI-64 or stable opaque address only)
# 1 = enabled, but prefer public address for outgoing connections
# 2 = enabled and prefer temporary address for outgoing connections
sysctl -w net.ipv6.conf.all.use_tempaddr=2
sysctl -w net.ipv6.conf.default.use_tempaddr=2

# Maximum valid lifetime for temporary addresses (seconds)
sysctl -w net.ipv6.conf.all.temp_valid_lft=604800      # 7 days

# Maximum preferred lifetime for temporary addresses (seconds)
sysctl -w net.ipv6.conf.all.temp_prefered_lft=86400    # 1 day
```

---

### C. Cryptographically Generated Addresses (CGA, RFC 3972)

CGA prevents IP address spoofing without requiring a central Certificate Authority. The 64-bit Interface Identifier (IID) is derived mathematically from the hash of the host's public key $PK$ and a collision multiplier $Sec$:

Let:
- $Sec \in \{0, 1, \dots, 7\}$: Security multiplier parameter.
- $PK$: Host's public key (RSA or ECDSA).
- $Modifier$: 128-bit random integer.

#### Generation Algorithm:
1. Find a $Modifier$ such that the leftmost $16 \times Sec$ bits of $\text{Hash2}$ are all zero:
   $$\text{Hash2} = \text{SHA-1}(Modifier \mathbin{\Vert} \text{0x00}_{72} \mathbin{\Vert} PK)$$
   $$\text{Condition: } \text{Hash2} \pmod{2^{16 \times Sec}} = 0$$
   This imposes a Proof-of-Work computational cost of $\mathcal{O}(2^{16 \times Sec})$ on the creator.
2. Compute the final 64-bit IID using $\text{Hash1}$:
   $$\text{Hash1} = \text{SHA-1}(Modifier \mathbin{\Vert} \text{Prefix} \mathbin{\Vert} PK)$$
3. The 64-bit IID is constructed by taking the leftmost 64 bits of $\text{Hash1}$, encoding the 3-bit $Sec$ value into bits 0–2, and setting the Universal/Local bit to local (0).

An attacker attempting to spoof a victim's CGA address must invert the SHA-1 preimage, which requires $\mathcal{O}(2^{59 + 16 \times Sec})$ operations, rendering impersonation mathematically infeasible.

---

## 3. Linux Kernel C Data Structures

The Linux kernel implements RFC 4941 temporary privacy address management in `<net/if_inet6.h>`:

```c
/* Kernel Address Structure Tracking Temporary Privacy Status */
struct inet6_ifaddr {
    struct in6_addr         addr;           /* 128-bit IPv6 address */
    __u32                   prefix_len;     /* 64 */
    __u32                   valid_lft;      /* Valid lifetime */
    __u32                   prefered_lft;   /* Preferred lifetime */
    unsigned long           tstamp;         /* Update timestamp */

    /* Privacy Extension Linkages (RFC 4941) */
    struct inet6_ifaddr     *ifpub;         /* Pointer to parent public address */
    struct list_head        tmp_list;       /* List of temporary addresses */

    __u8                    flags;
#define IFA_F_TEMPORARY         0x01        /* RFC 4941 Temporary Address */
#define IFA_F_DEPRECATED        0x20        /* Preferred lifetime expired */
#define IFA_F_TENTATIVE         0x40        /* DAD in flight */
#define IFA_F_MANAGETEMPADDR    0x100       /* Generates temporary addresses */
};

/* Network Device IPv6 Configuration (`struct ipv6_devconf`) */
struct ipv6_devconf {
    __s32                   use_tempaddr;   /* 0 = Off, 1 = On, 2 = Force Privacy */
    __s32                   temp_valid_lft; /* Default: 604800 (7 days) */
    __s32                   temp_prefered_lft; /* Default: 86400 (1 day) */
    __s32                   max_desync_factor; /* Default: 600 seconds */
};
```

---

## 4. Compilable Systems C Implementation: RA Guard Packet Filter & RFC 4941 Generator

The following compilable C program demonstrates layer-2 switch RA Guard packet inspection and an RFC 4941 pseudorandom temporary address generator:

```c
/*
 * ra_guard_filter.c - Compilable RA Guard Inspector & Privacy Address Generator
 * Compile: gcc -O2 -Wall -Wextra -pthread ra_guard_filter.c -o ra_guard_filter
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>

#define ICMP6_ROUTER_ADVERT 134
#define ICMP6_REDIRECT      137
#define PORT_TRUSTED        1
#define PORT_UNTRUSTED      0

/* RA Guard Decision Engine */
int ra_guard_inspect_packet(int port_trust, const uint8_t *packet, size_t len) {
    if (len < 48) {
        return 0; /* Drop malformed short frame */
    }

    uint8_t next_header = packet[6];
    if (next_header != 58) {
        return 1; /* Non-ICMPv6 traffic permitted */
    }

    /* Inspect ICMPv6 Header at offset 40 */
    uint8_t icmp_type = packet[40];

    /* Rule: Filter Router Advertisements and Redirects on UNTRUSTED ports */
    if (port_trust == PORT_UNTRUSTED) {
        if (icmp_type == ICMP6_ROUTER_ADVERT || icmp_type == ICMP6_REDIRECT) {
            printf("[SECURITY ALERT] Dropped unauthorized ICMPv6 Type %u on UNTRUSTED port!\n", icmp_type);
            return 0; /* DROP */
        }
    }

    return 1; /* FORWARD */
}

/* RFC 4941 Simple Temporary IID Generator */
void generate_privacy_iid(uint8_t iid[8], uint64_t entropy) {
    for (int i = 0; i < 8; ++i) {
        iid[i] = (uint8_t)((entropy >> (i * 8)) & 0xFF);
    }
    /* Clear Universal/Local bit to signify local/temporary scope */
    iid[0] &= ~0x02;
}

int main(void) {
    uint8_t dummy_ra_pkt[64];
    memset(dummy_ra_pkt, 0, sizeof(dummy_ra_pkt));
    dummy_ra_pkt[0] = 0x60; /* IPv6 Version */
    dummy_ra_pkt[6] = 58;   /* Next Header: ICMPv6 */
    dummy_ra_pkt[40] = ICMP6_ROUTER_ADVERT; /* Type 134 */

    printf("=== Testing Layer-2 RA Guard Filter ===\n");
    int allow_trusted = ra_guard_inspect_packet(PORT_TRUSTED, dummy_ra_pkt, sizeof(dummy_ra_pkt));
    printf("  Port TRUSTED Decision:   %s\n", allow_trusted ? "FORWARD" : "DROP");

    int allow_untrusted = ra_guard_inspect_packet(PORT_UNTRUSTED, dummy_ra_pkt, sizeof(dummy_ra_pkt));
    printf("  Port UNTRUSTED Decision: %s\n\n", allow_untrusted ? "FORWARD" : "DROP");

    printf("=== Testing RFC 4941 Temporary Address Generation ===\n");
    uint8_t iid[8];
    generate_privacy_iid(iid, 0x9A8B7C6D5E4F3A2BULL);
    printf("  Generated Temporary IID: %02x%02x:%02x%02x:%02x%02x:%02x%02x\n",
           iid[0], iid[1], iid[2], iid[3], iid[4], iid[5], iid[6], iid[7]);

    return 0;
}
```

---

## 5. Production War Story: The "Internet Connection Sharing" Campus Blackout

### The Incident
On a Monday morning at a university campus with over 25,000 active devices, the campus Help Desk was inundated with thousands of distress calls. Students, faculty, and administrative staff across four residential dormitories and two engineering buildings lost internet access simultaneously.

Users reported that their network status icon showed an active connection, but web browsers displayed DNS lookup timeouts and generic connection error screens.

### The Investigation
Network engineers captured traffic on the building aggregation switches. Within seconds, packet analyzers revealed an overwhelming volume of ICMPv6 Router Advertisements flooding VLAN 100 at a rate of 10 packets per second.

The rogue advertisements contained:
```text
Source IPv6:      fe80::1a2b:3c4d:5e6f
Router Lifetime:  1800 seconds
Prefix Option:    192.168.137.0/64 (Invalid IPv4 prefix mapped to IPv6)
RDNSS Option:     192.168.137.1 (Non-existent DNS resolver)
Router Priority:  High (0x01)
```

Because the rogue router advertised `Router Priority = High`, all 3,500 Windows and macOS workstations on the VLAN immediately selected the rogue host as their primary default gateway, displacing the university's dual-redundant core routers. When workstations attempted to reach external cloud services, all outbound packets were routed directly into the rogue laptop, which dropped them immediately.

### The Root Cause: Accidental Internet Connection Sharing
The source of the rogue RAs was traced to a student laptop in Dormitory 3. The student had plugged an Ethernet cable into the dormitory wall jack and attempted to bridge the connection to their game console using Windows **Internet Connection Sharing (ICS)**.
Enabling ICS in Windows automatically configures the host as a dynamic routing bridge, launching a background IPv6 router service that broadcasts high-priority Router Advertisements across the entire local layer-2 broadcast domain.

### The Remediation
1. **Immediate Port Quarantine**: The switch port connected to the student's room was automatically shut down via 802.1X port security.
2. **Campus-Wide Deployment of RFC 6105 RA Guard**: The university network operations team enabled hardware RA Guard across all access layer switches:
   ```text
   interface range GigabitEthernet 1/0/1 - 48
     ipv6 nd raguard
     ipv6 nd raguard attach-policy UNTRUSTED_CLIENT_POLICY
   ```
   Under this policy, switch hardware TCAM filters drop any incoming ICMPv6 Type 134 frames at line rate before they can reach the switching plane.
3. **Enforcement of RFC 7113 Extension Header Inspection**: Switch firmware was patched to ensure that fragmented Router Advertisements or packets wrapped in hop-by-hop extension headers could not evade the hardware RA Guard filter.
