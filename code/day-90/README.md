# Day 90 Lab: IXP Route Server, RPKI ROV & Gao-Rexford Peering Engine

## 1. What Are We Building & Why Does It Matter?

At global **Internet Exchange Points (IXPs)**, hundreds of ASes exchange terabits of traffic across shared Layer-2 Ethernet switch fabrics using **Transparent Route Servers (`MLPA`)**. Meanwhile, keeping the internet immune to prefix hijacks and transit route leaks requires **RPKI Route Origin Validation (RFC 6811)**, **Gao-Rexford Valley-Free Economics**, **RFC 9234 `OTC` leak tags**, and **`max-prefix` session limits**.

In this lab, we implement a Python IXP and peering security engine. You will validate BGP updates against Validated ROA Payloads (`VALID`, `NOT_FOUND`, `INVALID`), inspect how an IXP Route Server reflects routes transparently *without* inserting its own ASN or taking data-plane traffic, enforce Valley-Free export rules across Customers, Peers, and Providers, and trigger automatic `max-prefix` shutdown upon route-leak bursts.

---

## 2. Python Concepts for Beginners

### A. Subnet Containment Checks with `ipaddress.IPv4Network.subnet_of`

When checking whether an incoming BGP prefix (`198.51.100.128/25`) falls under a covering RPKI ROA (`198.51.100.0/22`), Python's standard library provides `.subnet_of()` directly:

```python
import ipaddress

roa_net = ipaddress.IPv4Network("198.51.100.0/22")
ann_net = ipaddress.IPv4Network("198.51.100.128/25")
if ann_net.subnet_of(roa_net) and ann_net.prefixlen <= 24:
    print("Prefix length valid under ROA maxLen=24!")
```

### B. Lookup Dictionaries Mapping Business Relationships to `LOCAL_PREF`

Modeling Gao-Rexford revenue priorities via a clean `REL_LOCAL_PREF` dictionary maps `CUSTOMER -> 200`, `PEER -> 150`, and `PROVIDER -> 100` without repetitive `if/elif` chains.

### C. Guarded Set Membership for Quarantined Peers

Once a neighbor breaches `max-prefix` (`3 > limit 2`), recording its ASN inside `self.shutdown_peers` enforces instantaneous drop isolation on all subsequent announcements.

---

## 3. Step-by-Step Code Walkthrough

1. **`RPKIValidator.validate()`**:
   - Checks all covering ROAs: returns `VALID` only if both `origin_asn == roa.origin_asn` AND `prefixlen <= max_length`; returns `INVALID` if covered yet mismatched (catching both Origin hijacks and sub-prefix de-aggregation leaks!), or `NOT_FOUND` if uncovered.

2. **`IXPRouteServer.relay_announcement()`**:
   - Blocks spoofed first ASNs and unauthorized IRR prefixes, drops `RPKI_INVALID` routes, and forwards valid routes to peers with **no Route-Server ASN added** and `next_hop` pointing straight to the sender's IXP Ethernet IP.

3. **`ValleyFreeASPolicyEngine`**:
   - Stamps **RFC 9234 `OTC`** markers on Provider/Peer ingress routes, assigns revenue-ranked `LOCAL_PREF` (`200 > 150 > 100`), blocks Provider/Peer re-exports to non-Customers via `allow_export()`, and enforces `max-prefix` teardown.

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-90/ixp_route_server_and_gao_rexford_peering.py
```

### Expected Output

```text
=== Testing RFC 6811 RPKI Route Origin Validation (ROV) ===
  [PASS] RPKI ROV caught Origin-ASN hijack and MaxLength sub-prefix de-aggregation.

=== Testing Transparent IXP Route Server (MLPA) & Spoof/RPKI Filtering ===
  [PASS] IXP Route Server relayed direct L2 Next-Hop transparently & blocked RPKI hijack.

=== Testing Gao-Rexford Economics, RFC 9234 OTC & Max-Prefix Shutdown ===
  [PASS] Gao-Rexford leak prevention, RFC 9234 OTC & max-prefix teardown verified.

ALL DAY 90 IXP PEERING & BGP SECURITY TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. Treating `RPKI_NOT_FOUND` Identically to `RPKI_INVALID`
- **Cause**: Dropping `NOT_FOUND` routes breaks connectivity to ~50% of legacy IPv4 space whose owners haven't published ROAs yet!
- **Fix**: Drop **strictly `RPKIState.INVALID`** prefixes (`if state == RPKIState.INVALID: reject`), while routing `NOT_FOUND` normally (possibly at lower priority).

### B. `ValueError: networks are not of the same IP version`
- **Cause**: Calling `v6_net.subnet_of(v4_net)` when mixing IPv4 and IPv6 prefixes inside one ROA loop.
- **Fix**: Filter ROAs by IP version (`roa_net.version == tgt_net.version`) before invoking `.subnet_of()`.

### C. Route Server Forwarding Loops (`next_hop = rs_ip`)
- **Cause**: Rewriting `next_hop` to the Route Server's own IP forces terabits of L2 IXP data traffic into a low-capacity control-plane VM!
- **Fix**: Keep `next_hop = self.members[sender_asn]` so switches pass frames straight across L2 hardware.

---

## 6. Beginner Exercises & Challenges

1. **Add ASPA (`AS Provider Authorization`) Path Validation**:
   Register `(customer_asn -> set_of_provider_asns)` pairs and flag any multi-hop `AS_PATH` containing a **valley** (`Provider -> Customer -> Provider` where middle AS claims a peer/provider as its customer!)—stopping route leaks even *without* `OTC` flags!

2. **Simulate RPKI Multi-ROA Covering Prefix Exception**:
   Publish both a broad `/22` ROA (`AS 13335, maxLen 22`) and a second `/24` ROA (`AS 13336, maxLen 24`) inside it, verifying RFC 6811 requires returning `VALID` if **at least one** covering VRP validates cleanly.

3. **Compute IXP vs. Transit Peering ROI Break-Even Calculator**:
   Given metered transit cost ($0.45/Mbps/mo), 100G IXP port cost ($1,200/mo), and bilateral traffic growth curves, compute exact cross-over traffic thresholds for IXP vs PNI migration!
