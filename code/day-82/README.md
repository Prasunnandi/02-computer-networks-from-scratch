# Day 82 Lab: RIPv2 Wire Codec, Bellman-Ford Solver & Split Horizon Engine

## 1. What Are We Building & Why Does It Matter?

Before link-state protocols like OSPF and IS-IS dominated backbone routing, **RIPv2 (RFC 2453)** connected millions of LANs using distributed **Bellman-Ford hop-count relaxation**. While wonderfully simple to implement, Distance Vector protocols suffer from a structural blindness: routers hear only neighbor metrics ("Routing by Rumor"), forcing RIPv2 to adopt an explicit `16-hop` infinity ceiling, **Split Horizon with Poison Reverse**, and **Hold-Down Timers** to break loops when links drop.

In this lab, we implement an RFC 2453 compliant RIPv2 binary packet encoder/decoder and distributed multi-router simulator. You will verify 20-byte Route Table Entry (RTE) wire serialization, witness RIP's hard 15-hop diameter limit across a 17-router chain, and test how Split Horizon with Poison Reverse halts loop inflation instantaneously on interface failure.

---

## 2. Python Concepts for Beginners

### A. Fixed Binary Packet Iteration (`range(4, len(raw), 20)`)

Every RIPv2 UDP datagram begins with a 4-byte header (`cmd, version, 0`) followed by $k$ identical 20-byte Route Table Entries. Stepping by 20 bytes in a `range()` loop cleanly unpacks every entry:

```python
for offset in range(4, len(raw), 20):
    entry = RIPv2Entry.unpack(raw[offset : offset + 20])
```

### B. Classless CIDR Reconstruction with `ipaddress.IPv4Network`

Unlike RIPv1, RIPv2 carries an explicit 32-bit `netmask` alongside each IP address. Combining `"10.10.0.0"` and `"255.255.0.0"` via `ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)` cleanly normalizes `"10.10.0.0/16"` as a dictionary key.

### C. Clamping Infinite Metrics via `min(RIP_INFINITY, cost + 1)`

In Bellman-Ford, adding `1` hop on top of an already-unreachable `16` metric would yield `17` unless clamped cleanly with `min(16, metric + 1)`.

---

## 3. Step-by-Step Code Walkthrough

1. **`RIPv2Entry` & `RIPv2Packet`**:
   - Serializes the RFC 2453 wire layout (`!BBH` header + `!HH4s4s4sI` 20-byte RTEs), rejecting unauthenticated packets exceeding 25 RTEs (`504` bytes UDP payload ceiling).

2. **`RIPv2Router.build_update_for_neighbor()`**:
   - Applies **Split Horizon**: checks `r.learned_from == target_neighbor` for every route. If Poison Reverse is active, rewrites the advertised metric to `16` (`RIP_INFINITY`); otherwise omits the entry.

3. **`RIPv2Router.process_wire_update()`**:
   - Implements Bellman-Ford relaxation (`new_metric = min(16, rte.metric + 1)`): installs unknown reachable routes, accepts strictly shorter paths, updates metrics from the current active next-hop (entering Hold-Down if poisoned to `16`), and suppresses worse rumors during Hold-Down.

4. **Verification Scenarios**:
   - Simulates an 18-round flood across a 17-node chain (`R0..R16`), confirming `R14` reaches metric `15` while `R15` marks hop `16` unreachable.

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-82/ripv2_bellman_ford_and_split_horizon.py
```

### Expected Output

```text
=== Testing RIPv2 RFC 2453 Binary Serialization (4B Header + 20B RTE) ===
  [PASS] 44-byte RIPv2 wire packet packed and unpacked accurately.

=== Testing Linear Chain Convergence & 16-Hop Infinity Ceiling ===
  [PASS] 15-hop reachability converged; hop 16 strictly blocked by RIP_INFINITY.

=== Testing Split Horizon with Poison Reverse on 2-Node & Diamond Failover ===
  [PASS] Split Horizon + Poison Reverse eliminated 2-node loop cleanly upon link drop.

ALL DAY 82 RIPV2 BELLMAN-FORD & SPLIT HORIZON TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `ValueError: Unsupported RIP AFI` When Parsing Authenticated Packets
- **Cause**: Encountering `AFI = 0xFFFF` in Entry #0 when MD5/HMAC authentication is enabled on the packet.
- **Fix**: Check `afi == 0xFFFF` on Entry #0 to strip authentication metadata/key ID before parsing routes in Entries `#1..N`.

### B. `ValueError: RFC 2453 allows at most 25 RTEs`
- **Cause**: Putting more than 25 routes inside a single RIPv2 response packet.
- **Fix**: Chunk `entries` into slices of length 25 (`entries[i:i+25]`) and emit multiple UDP datagrams.

### C. Accidental Auto-Summarization Across Discontiguous Classful Subnets
- **Cause**: Truncating masks to `/8`, `/16`, or `/24` classful boundaries like RIPv1.
- **Fix**: Preserve full VLSM/CIDR `netmask` bytes inside every `RIPv2Entry` just as `no auto-summary` enforces on modern routers.

---

## 6. Beginner Exercises & Challenges

1. **Multi-Packet Pagination (> 25 Routes)**:
   Upgrade `RIPv2Packet.pack_response()` into `pack_chunked_responses()` that splits 60 routes automatically into 3 separate RFC-compliant UDP payloads (25 + 25 + 10 entries).

2. **Reproduce the 3-Node Triangle Loop Counterexample**:
   Wire three routers (`A - B - C`) in a triangle and simulate a dropped Poison Update packet between `A` and `C` when `A`'s link drops, observing metric counts climbing step-by-step up to `16` before stabilizing!

3. **Add RFC 2082 HMAC-MD5 Authentication Entry (`AFI = 0xFFFF`)**:
   Implement an optional `auth_key` parameter appending the 20-byte header entry and trailing 16-byte cryptographic digest to prevent rogue neighbor route injection.
