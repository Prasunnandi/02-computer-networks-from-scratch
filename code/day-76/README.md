# Day 76 Lab: IPv6 Path MTU Discovery (PMTUD) & Packet Fragmentation Engine

## 1. What Are We Building & Why Does It Matter?

In IPv4, when a packet was too large for an intermediate router's interface, that router was responsible for cutting the packet into smaller fragments on the fly. While this kept packet drops to a minimum, it placed an immense processing burden on intermediate router CPUs and degraded internet performance.

IPv6 eliminates in-flight router fragmentation completely:
1. **Routers never fragment**: If a packet exceeds a link's MTU, the router discards it immediately and sends back an ICMPv6 **Packet Too Big (PTB)** message containing the link's exact MTU.
2. **Hosts fragment at the source**: Only the transmitting host slices the packet, appending an **IPv6 Fragment Extension Header (Type 44)**.
3. **1280-byte architectural minimum**: Every link across the IPv6 internet must guarantee a Minimum Transmission Unit of at least 1280 bytes.

In this lab, we build a Python Path MTU Discovery and fragmentation engine that parses ICMPv6 Packet Too Big messages, updates destination PMTU caches with 1280-byte clamping, dynamically calculates 8-octet aligned fragment offsets, and implements an out-of-order reassembly buffer.

---

## 2. Python Concepts for Beginners

### A. Floor Division for 8-Octet Alignment

In IPv6, the Fragment Offset field counts payload offset in units of **8 octets (64 bits)**. This means every fragment except the very last one must have a payload length that is an exact multiple of 8:

```python
pmtu = 1420
unfrag_overhead = 48  # 40 bytes (Base) + 8 bytes (Fragment Header)
available_space = pmtu - unfrag_overhead  # 1372 bytes

# Floor divide by 8 and multiply by 8 to get the largest 8-byte multiple
max_payload_chunk = (available_space // 8) * 8  # 1368 bytes
```

### B. Bitwise Packing of Offset and the More Fragments (M) Flag

The 16-bit `frag_off` field packs two pieces of data:
- High 13 bits: Fragment Offset (in 8-byte units)
- Low 1 bit: `M` (More Fragments) flag ($1 = \text{more to follow}$, $0 = \text{final fragment}$)

```python
offset_8octet = 171
more_fragments = True

# Shift offset left by 3 bits to make room for flags, OR with M bit
offset_m_word = (offset_8octet << 3) | (1 if more_fragments else 0)

# Unpacking: Shift right by 3 bits to retrieve offset, mask with 0x01 for M flag
unpacked_offset = offset_m_word >> 3
unpacked_m_flag = bool(offset_m_word & 0x01)
```

### C. Dictionary-Based Reassembly Buffers with Tuples

Because multiple distinct nodes can fragment packets concurrently, reassembly buffers index packets using a composite key tuple: `(src_ip, dst_ip, identification)`.

```python
key = ("2001:db8::1", "2001:db8::2", 0xCAFEBABE)
reassembly_buffer = {}
reassembly_buffer[key] = {0: b"chunk_1", 1368: b"chunk_2"}
```

---

## 3. Step-by-Step Code Walkthrough

The script `ipv6_pmtud_and_fragmentation_engine.py` consists of four main architectural modules:

1. **`PacketTooBigMessage` Class**:
   - Encodes and decodes ICMPv6 Type 2 Code 0 messages.
   - Extracts the 32-bit `next_hop_mtu` field and preserves as much of the invoking packet as allowed by the 1280-byte limit.

2. **`FragmentHeader` Class**:
   - Represents the fixed 8-byte IPv6 Fragment Extension Header (Type 44).
   - Packs and unpacks the 13-bit offset, the 1-bit `M` flag, and the 32-bit identification tag.

3. **`PMTUDiscoveryEngine`**:
   - Manages the destination PMTU cache.
   - When a PTB message arrives, clamps the new PMTU to at least `IPV6_MIN_MTU` (1280 bytes).
   - `fragment_payload()` slices arbitrarily large application data into 8-octet aligned chunks, assigns unique identification numbers, and constructs serialized `IPv6FragmentedPacket` instances.

4. **`IPv6ReassemblyEngine`**:
   - Collects incoming fragments, stores them by byte offset, and tracks the expected total payload length once the final fragment (`M = False`) arrives.
   - Reassembles the payload into a contiguous byte stream even when fragments arrive out of order.

---

## 4. How to Run & Expected Output

Run the test suite using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-76/ipv6_pmtud_and_fragmentation_engine.py
```

### Expected Output

```text
=== Testing ICMPv6 Packet Too Big Message Packing & Parsing ===
  [PASS] ICMPv6 Packet Too Big wire serialization and parsing verified.

=== Testing Fragment Header Bitfield Operations ===
  [PASS] Fragment Header (13-bit offset, M flag, 32-bit ID) verified.

=== Testing PMTUD Update & 8-Byte Aligned Payload Slicing ===
  [PASS] 3000-byte payload sliced into 3 8-octet aligned fragments.

=== Testing End-to-End Fragmentation, Serialization & Reassembly ===
  [PASS] Out-of-order fragment reassembly perfectly reconstructed original 3000-byte stream.

=== Testing Architectural Minimum MTU 1280 Rule ===
  [PASS] IPv6 1280-byte architectural minimum MTU enforcement verified.

ALL DAY 76 PMTUD & FRAGMENTATION ENGINE TESTS PASSED CLEANLY (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `ValueError: Fragment offset out of 13-bit range`
- **Cause**: Passing a byte offset directly rather than converting to 8-octet units (`byte_offset // 8`).
- **Fix**: The offset field stores units of 8 bytes. For a byte offset of 1440, pass $1440 / 8 = 180$.

### B. Incomplete Reassembly Hangs
- **Cause**: Out-of-order arrival causing premature reassembly checks before all gap offsets have arrived.
- **Fix**: Sort the accumulated offset keys (`sorted(buffer.keys())`) and verify that contiguous byte offsets cover the range from `0` to `total_expected`.

### C. MTU Values Below 1280 Dropping Sockets
- **Cause**: Trusting a rogue or misconfigured router advertising MTU < 1280.
- **Fix**: Always enforce RFC 8201 clamping: `new_pmtu = max(ptb.next_hop_mtu, 1280)`.

---

## 6. Beginner Exercises & Challenges

1. **Jumbo Payload Slicing (RFC 2675)**:
   Modify `PMTUDiscoveryEngine` to support Jumbo MTUs (e.g. 9000 bytes). If PMTU is 9000, verify that chunks expand to $((9000 - 48) // 8) \times 8 = 8944$ bytes.

2. **Reassembly Timeout Garbage Collector**:
   Extend `IPv6ReassemblyEngine` with a timestamp per fragment queue. If a packet is not fully reassembled within 60 seconds (Linux `ip6frag_time`), purge the queue and generate an ICMPv6 Time Exceeded (Type 3, Code 1: Fragment reassembly time exceeded) message.

3. **Packetization Layer Path MTU Discovery (PLPMTUD) Simulator**:
   Implement RFC 4821 binary search probing: without relying on ICMPv6 PTB messages, dynamically find the bottleneck MTU between 1280 and 1500 by sending simulated TCP probe segments and inspecting simulated ACKs.
