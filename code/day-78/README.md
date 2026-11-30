# Day 78 Lab: OSPFv3 LSA & MP-BGP Routing Table Engine

## 1. What Are We Building & Why Does It Matter?

In IPv4 OSPFv2, the protocol was architected around IP subnets: whenever an IP address or subnet mask was modified on a router interface, every router in the entire area had to rerun Dijkstra's Shortest Path First (SPF) algorithm from scratch. On backbones with thousands of subnets, this caused severe CPU thrashing.

**OSPFv3 (RFC 5340)** revolutionizes Interior Gateway Routing by running **per-link rather than per-subnet**:
1. The physical network graph $G=(V, E)$ is computed purely between 32-bit Router IDs without containing any IP addresses.
2. IP prefixes are detached from the physical graph and advertised via **Type 9 Intra-Area-Prefix-LSAs**. When an IP address changes, routers execute an instantaneous **Partial Route Calculation (PRC)** rather than a full Dijkstra graph rebuild.

Meanwhile, internet edge routers utilize **Multiprotocol BGP (MP-BGP, RFC 4760)**. MP-BGP carries 128-bit IPv6 prefixes using the `MP_REACH_NLRI` (Attribute 14) encoding with dual next-hops: a Global Unicast Next-Hop and a Link-Local Next-Hop.

In this lab, we build a Python routing engine that encodes and decodes OSPFv3 Link-LSAs (Type 8) and Intra-Area-Prefix-LSAs (Type 9), executes decoupled Dijkstra SPF with Partial Route Calculation, and encodes MP-BGP `MP_REACH_NLRI` wire attributes.

---

## 2. Python Concepts for Beginners

### A. Graph Traversal with `heapq` Priority Queues

Dijkstra's shortest path algorithm greedily explores the vertex with the lowest cumulative cost. Python's `heapq` module provides a binary min-heap implementation where `heappop()` retrieves the lowest cost item in logarithmic $\mathcal{O}(\log |V|)$ time:

```python
import heapq

# Priority queue stores tuples of (current_cost, vertex_id)
priority_queue = []
heapq.heappush(priority_queue, (0, "1.1.1.1"))

cost, u = heapq.heappop(priority_queue)
```

### B. Serializing Variable-Length Bitfields with Compact Byte Slices

In MP-BGP, IPv6 prefixes are not transmitted as fixed 16-byte blocks. Instead, the prefix length (e.g. `/48`) is sent, followed by only the number of bytes required to store that prefix:
$$\text{Needed Bytes} = \lceil \text{Prefix Length} / 8 \rceil = (\text{Prefix Length} + 7) // 8$$

```python
prefix_len = 48
needed_bytes = (prefix_len + 7) // 8  # 6 bytes

raw_ip_bytes = b"\x20\x01\x0d\xb8\xac\xad\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
compact_prefix = raw_ip_bytes[:needed_bytes]  # 6 bytes
```

### C. Invariant 32-Bit Router IDs in IPv6

Even though IPv6 addresses are 128 bits, OSPFv3 Router IDs are strictly 32-bit unsigned integers. We format them using `ipaddress.IPv4Address`:

```python
import ipaddress

router_id_str = "1.1.1.1"
router_id_bytes = ipaddress.IPv4Address(router_id_str).packed  # 4 bytes
```

---

## 3. Step-by-Step Code Walkthrough

The script `ospfv3_lsa_and_routing_table_engine.py` consists of four main architectural modules:

1. **`OSPFv3LinkLSA` (Type 0x0008)**:
   - Encodes link-scoped attributes: Router Priority, 128-bit Link-Local IP address (`fe80::...`), and all on-link subnet prefixes.
   - Flooded exclusively on the local physical link without crossing routers.

2. **`IntraAreaPrefixLSA` (Type 0x2009)**:
   - Associates lists of IPv6 prefixes and routing metrics with a referenced 32-bit Router ID.
   - Decouples prefix propagation from topology computation.

3. **`MPReachNLRI` (Attribute 14)**:
   - Packs and unpacks MP-BGP attributes for AFI 2 (IPv6) and SAFI 1 (Unicast).
   - Serializes dual next-hops: Global Unicast (16 bytes) followed by Link-Local (16 bytes).

4. **`OSPFv3RoutingEngine`**:
   - `add_link()`: Constructs the physical adjacency graph between 32-bit Router IDs.
   - `run_decoupled_spf()`: Executes Dijkstra's algorithm to compute next-hop routers and interfaces to every router vertex. Then executes Partial Route Calculation (PRC) by attaching prefix leaves to populate the final FIB routing table.

---

## 4. How to Run & Expected Output

Run the test suite using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-78/ospfv3_lsa_and_routing_table_engine.py
```

### Expected Output

```text
=== Testing OSPFv3 Link-LSA (Type 8) Serialization & Parsing ===
  [PASS] OSPFv3 Link-LSA binary serialization and unpack verified.

=== Testing MP-BGP MP_REACH_NLRI (Attribute 14) Encoding & Decoding ===
  [PASS] MP-BGP MP_REACH_NLRI dual next-hops and prefix decoding verified.

=== Testing Decoupled OSPFv3 SPF & Partial Route Calculation (PRC) ===
  [PASS] Route 2001:db8:200::/64 -> NH: 2.2.2.2 (Cost: 12)
  [PASS] Route 2001:db8:300::/64 -> NH: 2.2.2.2 (Cost: 35)

ALL DAY 78 OSPFv3 & MP-BGP ROUTING ENGINE TESTS PASSED CLEANLY (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `struct.error: unpack requires a buffer of 20 bytes`
- **Cause**: Parsing truncated LSA headers without checking minimum length.
- **Fix**: Guard unpacking with `if len(data) < 20: raise ValueError(...)`.

### B. Infinite Loops in Dijkstra's Algorithm
- **Cause**: Re-evaluating nodes when a longer path is pulled from the priority queue.
- **Fix**: Always include the distance check: `if current_cost > dist[u][0]: continue`.

### C. Prefix Byte Offset Truncation
- **Cause**: Hardcoding prefix slices to 16 bytes rather than using dynamic lengths `(plen + 7) // 8`.
- **Fix**: Wire formats compress prefixes by omitting trailing zero octets. Always read only the declared prefix octets.

---

## 6. Beginner Exercises & Challenges

1. **Equal-Cost Multi-Path (ECMP) Support**:
   Modify `OSPFv3RoutingEngine` to detect equal-cost paths to a destination router. If two paths have identical cumulative metric, install both next-hop interfaces into the routing table to enable load balancing.

2. **MP-BGP `MP_UNREACH_NLRI` (Attribute 15) Decoder**:
   Implement a class `MPUnreachNLRI` that parses withdrawn IPv6 prefix lists and automatically purges invalidated routes from the routing table.

3. **Incremental Prefix Update Benchmark**:
   Write a benchmark script that generates a 50-router graph. Measure the execution time of a full SPF recalculation versus an incremental Partial Route Calculation (PRC) when adding a new prefix to Router 50.
