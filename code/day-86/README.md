# Day 86 Lab: BGP-4 OPEN Codec, 6-State FSM & eBGP/iBGP Engine

## 1. What Are We Building & Why Does It Matter?

The internet connects 75,000+ independent networks via **BGP-4 (RFC 4271)**. Unlike IGP flooding protocols, BGP speaks over **TCP Port 179** and splits into two radically distinct behaviors: external **eBGP** across different Autonomous Systems (default `TTL=1`, prepends ASNs, rewrites `NEXT_HOP`) vs. internal **iBGP** inside a single AS (`TTL=255`, freezes `AS_PATH`, preserves external `NEXT_HOP`, and enforces strict **Split-Horizon** requiring full-mesh peering or `next-hop-self`).

In this lab, we implement a pure Python BGP-4 session simulator featuring RFC 6793 32-bit ASN `OPEN` wire encoding (`AS_TRANS = 23456` + Capability 65), BGP FSM handshake validation, Open collision resolution, `ebgp-multihop` loopback checks, `AS_PATH` loop dropping, and iBGP Split-Horizon / `next-hop-self` testing.

---

## 2. Python Concepts for Beginners

### A. Encoding Binary Synchronization Markers (`b"\xFF" * 16`)

Every BGP-4 wire packet begins with sixteen `0xFF` bytes (`BGP_MARKER`) followed by Big-Endian length and message type (`!16sHB`). Multiplying a single-byte literal `b"\xFF" * 16` generates fixed markers in Python effortlessly.

### B. Parsing Variable Optional Capability TLVs (`while idx + 2 <= len(opts):`)

In BGP `OPEN` messages, extensions (like 32-bit ASNs or Multiprotocol IPv6 support) live inside length-prefixed TLVs appended after fixed fields. Stepping `idx += olen` after inspecting each `(otype, olen)` safely parses arbitrary capabilities without hardcoding packet offsets.

### C. Immutability via Shallow List Copies (`list(route.as_path)`)

When eBGP prepends `[self.local_asn] + list(route.as_path)` before exporting to a peer, creating a fresh list prevents accidentally mutating the local router's own stored RIB entry in place!

---

## 3. Step-by-Step Code Walkthrough

1. **`BGPOpenMessage.pack()` & `unpack()`**:
   - Replaces ASNs $> 65535$ (such as private 32-bit `4200000100`) with placeholder `AS_TRANS = 23456` in the 16-bit field while embedding the true 32-bit integer inside Capability Option `65`.

2. **`BGPRouterNode.connect_session()`**:
   - Models `eBGP` `TTL=1` dropping across multi-hop loopbacks (`hop_distance > ebgp_multihop` stalls in `ACTIVE`), negotiates `eff_hold = min(local, peer)` rejecting invalid values `1` or `2`, and implements RFC 4271 Section 6.8 `max(bgp_id)` collision breaking.

3. **`receive_update()` & `advertise_to_peer()`**:
   - Drops any eBGP update whose `as_path` already contains `self.local_asn` (preventing internet routing loops).
   - Rejects routes whose `next_hop` isn't reachable in `internal_igp` (demonstrating why missing `next-hop-self` renders iBGP routes unusable) and blocks `IBGP -> IBGP` re-advertisement per Split-Horizon.

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-86/bgp_fsm_and_ebgp_ibgp_session_engine.py
```

### Expected Output

```text
=== Testing RFC 6793 BGP OPEN Wire Encoding (AS_TRANS 23456 + Cap 65) ===
  [PASS] 4-octet ASN 4200000100 packed with AS_TRANS & decoded via Capability 65.

=== Testing eBGP Loopback TTL=1 Stall, HoldTime Negotiation & Collision ===
  [PASS] eBGP TTL=1 failure reproduced; ebgp-multihop & Open collision tie-break verified.

=== Testing iBGP Split Horizon & next-hop-self Fix ===
  [PASS] AS_PATH loop guard, next-hop-self & iBGP Split-Horizon rules verified.

ALL DAY 86 BGP AUTONOMOUS SYSTEMS & EBGP/IBGP TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `struct.error: 'H' format requires 0 <= number <= 65535`
- **Cause**: Trying to pack a 32-bit ASN (`4200000100`) directly into BGP `OPEN`'s legacy 16-bit `my_as` field (`!H`).
- **Fix**: Substitute `BGP_AS_TRANS` (`23456`) when `asn > 65535` and pass the true 32-bit integer inside Capability `65` using `!I`.

### B. Shared Reference Bug Mutating `as_path` In Place
- **Cause**: Writing `route.as_path.insert(0, local_asn)` directly on a RIB entry object before sending to an eBGP neighbor.
- **Fix**: Construct a new list (`[self.local_asn] + list(route.as_path)`) per outbound neighbor update.

### C. Stuck `Active` Session During Loopback Peering
- **Cause**: Forgetting that default eBGP originates packets with IP `TTL = 1`, which expires before traversing an extra logical hop to the remote loopback!
- **Fix**: Pass `ebgp_multihop >= hop_distance` (matching Cisco/FRR `neighbor ... ebgp-multihop`).

---

## 6. Beginner Exercises & Challenges

1. **Implement BGP Keepalive & Hold-Timer Expiry Simulation**:
   Add a simulation clock `advance_seconds(dt)` that tears down `ESTABLISHED` sessions back to `IDLE` and flushes learned routes whenever `dt > eff_hold` without an arriving `KEEPALIVE`.

2. **Model Private ASN Removal (`remove-private-AS`) on ISP Egress**:
   Add an export filter that strips private 16-bit (`64512..65534`) and 32-bit (`4200000000..4294967294`) ASNs cleanly before advertising customer routes onto the public internet!

3. **Implement RFC 5082 GTSM (`ttl-security hops 1`) Validation**:
   Instead of sending `TTL=1`, require incoming single-hop eBGP packets to carry `TTL >= 255 - 1 = 254`, blocking off-path multi-hop spoofing attacks cleanly!
