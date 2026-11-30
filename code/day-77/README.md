# Day 77 Lab: NAT64 & DNS64 Translation Proxy Engine

## 1. What Are We Building & Why Does It Matter?

IPv4 and IPv6 are fundamentally incompatible at layer 3: an IPv6 packet cannot be read by an IPv4 socket, and an IPv4 packet cannot travel across an IPv6-only router. However, modern mobile cellular networks (4G/5G) and hyperscale cloud providers run pure **IPv6-Only Single-Stack** networks to eliminate the complexity and cost of managing scarce, expensive private IPv4 address pools.

To allow modern IPv6-only devices to communicate seamlessly with legacy IPv4-only web servers and APIs without modifying either endpoint, the internet relies on **NAT64 (RFC 6146)** and **DNS64 (RFC 6147)**:
1. **DNS64**: When an IPv6 client looks up a domain that only has an IPv4 `A` record, the DNS64 resolver synthesizes an artificial `AAAA` record by embedding the 32-bit IPv4 address into the IANA Well-Known Prefix `64:ff9b::/96`.
2. **NAT64**: When the client sends an IPv6 packet to `64:ff9b::...`, an intermediate NAT64 gateway strips the 40-byte IPv6 header, constructs an authentic 20-byte IPv4 header, translates ports, recalculates transport checksums, and dispatches the packet onto the public IPv4 internet. When the response returns, it reverses the process.

In this lab, we build an end-to-end Python engine that performs DNS64 synthesis, bidirectional RFC 6052 address translation, stateful session port mapping, and full layer-3 / layer-4 checksum updating.

---

## 2. Python Concepts for Beginners

### A. Slicing and Embedding 32-Bit Addresses in 128-Bit IPv6

Using Python's standard `ipaddress` module, we can convert between string IP notation and raw binary bytes. In an RFC 6052 `/96` prefix, the first 12 bytes (96 bits) are fixed, and the last 4 bytes (32 bits) hold the IPv4 address:

```python
import ipaddress

# The fixed 12-byte Well-Known Prefix (64:ff9b::/96)
prefix_bytes = ipaddress.IPv6Address("64:ff9b::").packed[:12]

# The target IPv4 address (4 bytes)
ipv4_bytes = ipaddress.IPv4Address("198.51.100.1").packed

# Concatenate to form a 16-byte (128-bit) IPv6 address
synthetic_v6_bytes = prefix_bytes + ipv4_bytes
synthetic_v6 = str(ipaddress.IPv6Address(synthetic_v6_bytes))
# Result: "64:ff9b::c633:6401"
```

### B. Mutable Binary Buffers with `bytearray` and `struct.pack_into`

When rewriting packet headers (such as swapping port numbers or updating checksums), Python `bytes` objects are immutable. Converting to a `bytearray` lets us overwrite fields in place using `struct.pack_into()`:

```python
import struct

packet_buffer = bytearray(b"\x00" * 20)

# Overwrite bytes 0-3 with two 16-bit integers (src_port, dst_port)
struct.pack_into("!HH", packet_buffer, 0, 40000, 80)
```

### C. Stateful Session Mapping with Dictionary Keys

A NAT gateway must remember which internal IPv6 client sent an outbound connection so it can direct return packets back to that client. In Python, composite tuples make excellent hash table keys:

```python
# Outbound tracking key: (client_ip, client_port, target_v4, target_port, proto)
outbound_key = ("2001:db8::10", 54321, "198.51.100.1", 80, 6)

# Inbound tracking key: (allocated_nat_port, proto)
inbound_key = (40000, 6)
```

---

## 3. Step-by-Step Code Walkthrough

The script `nat64_and_dns64_translation_proxy.py` contains three main architectural modules:

1. **`DNS64Synthesizer`**:
   - `synthesize_aaaa()`: Embeds any 32-bit IPv4 address into the `64:ff9b::/96` prefix.
   - `extract_ipv4()`: Checks if an IPv6 destination belongs to the synthetic prefix and extracts the embedded IPv4 address.
   - `create_ipv4_mapped()`: Constructs standard `::ffff:a.b.c.d` addresses used by dual-stack sockets.

2. **`NAT64Translator.translate_v6_to_v4()`**:
   - Strips the 40-byte IPv6 base header.
   - Allocates an ephemeral public IPv4 port and creates a stateful session record.
   - Decrements Hop Limit to produce the IPv4 Time-to-Live (TTL).
   - Recalculates the TCP checksum using the new IPv4 pseudo-header.
   - Calculates the IPv4 20-byte base header checksum and outputs a valid IPv4 wire packet.

3. **`NAT64Translator.translate_v4_to_v6()`**:
   - Intercepts inbound IPv4 replies, matches the destination port against active session records, and retrieves the client's original IPv6 address and source port.
   - Generates the synthetic IPv6 source address (`64:ff9b::<server_ipv4>`).
   - Recalculates the TCP checksum across the 40-byte IPv6 pseudo-header and packages the 40-byte IPv6 base header.

---

## 4. How to Run & Expected Output

Run the test suite using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-77/nat64_and_dns64_translation_proxy.py
```

### Expected Output

```text
=== Testing DNS64 Synthetic AAAA Record Generation ===
  [PASS] IPv4 198.51.100.1 -> Synthetic IPv6 64:ff9b::c633:6401
  [PASS] Extracted IPv4 198.51.100.1 perfectly matches original.
  [PASS] RFC 4291 IPv4-mapped address verified: ::ffff:192.0.2.1

=== Testing NAT64 Stateful Translation: IPv6 -> IPv4 ===
  [PASS] Outbound IPv6 -> IPv4 translation and session allocation verified.

=== Testing NAT64 Inbound Response Translation: IPv4 -> IPv6 ===
  [PASS] Inbound IPv4 -> IPv6 response translation verified.

ALL DAY 77 NAT64 & DNS64 TESTS PASSED CLEANLY (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `ValueError: Destination is not a valid synthetic NAT64 address`
- **Cause**: Passing an IPv6 packet with a native global address (e.g. `2001:db8::1`) instead of a synthesized address (`64:ff9b::...`).
- **Fix**: Verify that the destination address matches `DNS64Synthesizer.extract_ipv4(dst) is not None`.

### B. TCP Checksum Validation Failures on Receiver
- **Cause**: Leaving the old IPv6 TCP checksum intact when swapping headers.
- **Fix**: The TCP pseudo-header includes IP addresses. You must clear the checksum to `0` and recompute over the new IPv4 pseudo-header + TCP segment.

### C. `struct.error: unpack requires a buffer of 20 bytes`
- **Cause**: Passing a truncated or malformed IP packet shorter than the minimum header size (20 bytes for IPv4, 40 bytes for IPv6).
- **Fix**: Guard unpacking with explicit length boundary checks: `if len(packet) < 40: raise ValueError(...)`.

---

## 6. Beginner Exercises & Challenges

1. **UDP NAT64 Translation**:
   Extend `NAT64Translator` to support UDP datagrams (`protocol = 17`). Unlike TCP, UDP checksums are optional in IPv4 (value `0x0000`), but strictly mandatory in IPv6 (RFC 8200). Ensure zero checksums are recalculated to valid values when translating IPv4 to IPv6.

2. **Custom Network-Specific Prefix (NSP) Support**:
   Modify `DNS64Synthesizer` to support enterprise `/48` and `/64` prefixes according to the RFC 6052 bit placement matrix (accounting for reserved bits 64–71).

3. **Session Idle-Timeout Garbage Collector**:
   Add a `last_seen` timestamp to `NAT64Session`. Implement a method `clean_expired_sessions(max_idle_seconds)` that frees allocated NAT ports for TCP connections that have been idle for more than 300 seconds.
