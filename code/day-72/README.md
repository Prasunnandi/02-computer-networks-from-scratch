# Day 72 Lab: IPv6 Header Anatomy & Extension Chain Parser

## 1. What Are We Building & Why Does It Matter?

In IPv4, the packet header length was variable (between 20 and 60 bytes) because optional fields were tacked directly onto the end of the base header. This design forced every intermediate internet router to inspect the `IHL` (Internet Header Length) field, calculate offsets dynamically, and recompute the 16-bit header checksum at every single hop.

IPv6 revolutionizes packet processing speed by introducing an invariant **fixed 40-byte base header**. All variable and optional behaviors (such as packet fragmentation, hop-by-hop options, and routing headers) are moved out of the base header into modular **Extension Headers**. These extension headers form a singly linked list in wire binary format, connected by the `Next Header` field.

In this lab, we build a pure Python packet parsing and serialization engine that:
1. Packs and unpacks the 40-byte invariant IPv6 base header into wire-level binary data.
2. Extracts multi-bit fields (`Version`, `Traffic Class`, `Flow Label`) using bitwise shift and mask operations.
3. Walks arbitrary linked chains of extension headers (such as Hop-by-Hop Options and Fragment Headers).
4. Decapsulates the upper-layer payload (such as TCP, UDP, or ICMPv6).

---

## 2. Python Concepts for Beginners

### A. Bitwise Packing and Unpacking

In IPv6, the first 32 bits of the header are shared between three distinct fields:
- `Version` (4 bits)
- `Traffic Class` (8 bits)
- `Flow Label` (20 bits)

In Python, we pack them into a single 32-bit unsigned integer using the left-shift (`<<`) and bitwise OR (`|`) operators:

```python
# Packing: Shift Version left by 28 bits, Traffic Class by 20 bits, OR with Flow Label
v_tc_fl = ((version & 0x0F) << 28) | ((traffic_class & 0xFF) << 20) | (flow_label & 0x0FFFFF)

# Unpacking: Shift right and apply bitwise AND (&) mask
version = (v_tc_fl >> 28) & 0x0F
traffic_class = (v_tc_fl >> 20) & 0xFF
flow_label = v_tc_fl & 0x0FFFFF
```

### B. Standard Library `struct` Module

The `struct` module translates between Python values and C structs represented as Python `bytes`.
- `!` specifies network byte order (big-endian).
- `I` represents an unsigned 32-bit integer (4 bytes).
- `H` represents an unsigned 16-bit integer (2 bytes).
- `B` represents an unsigned 8-bit integer (1 byte).
- `16s` represents a 16-byte raw byte array (used for 128-bit IPv6 addresses).

```python
import struct

# Pack base header prefix (v_tc_fl, payload_len, next_hdr, hop_limit)
header_prefix = struct.pack("!IHBB", v_tc_fl, payload_length, next_header, hop_limit)
```

### C. `ipaddress.IPv6Address` for Wire Conversion

Python's built-in `ipaddress` module parses string IPv6 addresses (e.g. `2001:db8::1`) into 16 raw binary bytes using `.packed`, and parses 16 raw bytes back into standard text notation:

```python
import ipaddress

raw_bytes = ipaddress.IPv6Address("fe80::1").packed  # 16 bytes
text_addr = str(ipaddress.IPv6Address(raw_bytes))     # "fe80::1"
```

---

## 3. Step-by-Step Code Walkthrough

The script `ipv6_header_and_extension_chain_parser.py` is structured into three primary architectural components:

1. **`IPv6BaseHeader` Data Class**:
   - Manages the eight standard fields of the IPv6 base header.
   - `pack()` serializes the header into an exact 40-byte wire representation.
   - `unpack()` takes raw bytes, verifies that at least 40 bytes are present, extracts bitfields, and converts source and destination addresses.

2. **Extension Header Hierarchy (`ExtensionHeader`, `FragmentHeader`, `GenericExtensionHeader`)**:
   - `FragmentHeader` models the fixed 8-byte IPv6 fragment header (Type 44), decoding the 13-bit fragment offset, the 1-bit `M` (More Fragments) flag, and the 32-bit identification tag.
   - `GenericExtensionHeader` models 8-octet unit headers (Hop-by-Hop Type 0, Routing Type 43, Destination Options Type 60) where length is specified as `(Hdr Ext Len + 1) * 8` bytes.

3. **`IPv6PacketParser` Engine**:
   - `parse_packet()` accepts raw wire bytes, slices the 40-byte base header, and iteratively walks the `Next Header` pointer across each extension header until reaching an upper-layer protocol (TCP, UDP, ICMPv6).
   - Validates that the total packet length matches the declared `Payload Length` field in the base header.
   - `assemble_packet()` wires together base headers, extension header chains, and payload data into a single coherent binary buffer.

---

## 4. How to Run & Expected Output

Run the script using standard Python 3 from your terminal:

```bash
python 02-computer-networks-from-scratch/code/day-72/ipv6_header_and_extension_chain_parser.py
```

### Expected Output

```text
=== Testing IPv6 Base Header Serialization & Parsing ===
  [PASS] Base header 40-byte packing and bitfield unpacking verified.

=== Testing Direct Base -> TCP (No Extensions) ===
  [PASS] Direct base -> TCP packet parsed successfully.

=== Testing Complex Extension Chain: Hop-by-Hop -> Fragment -> TCP ===
  [PASS] Hop-by-Hop -> Fragment -> TCP chain walked and verified.

=== Testing Malformed / Truncated Boundary Violations ===
  [PASS] Malformed and truncated boundary protections verified.

ALL DAY 72 IPV6 EXTENSION CHAIN TESTS PASSED CLEANLY (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `struct.error: unpack requires a buffer of 40 bytes`
- **Cause**: The input byte buffer passed to `IPv6BaseHeader.unpack()` has fewer than 40 bytes.
- **Fix**: Always guard slicing with an explicit boundary check: `if len(data) < 40: raise ValueError(...)`.

### B. `ValueError: Flow label out of 20-bit range`
- **Cause**: Passing a `flow_label` integer exceeding `0xFFFFF` (1,048,575).
- **Fix**: Ensure flow label generation masks out higher bits using `flow_label & 0x0FFFFF`.

### C. `KeyError` when encountering unfamiliar Next Header numbers
- **Cause**: Encountering an upper layer or extension header value not present in known lookup dictionaries.
- **Fix**: Use dictionary `.get()` with a descriptive fallback: `cls.UPPER_LAYER_NAMES.get(next_hdr, f"Unknown ({next_hdr})")`.

---

## 6. Beginner Exercises & Challenges

1. **Jumbogram Extension Parser (RFC 2675)**:
   Extend `GenericExtensionHeader` to inspect Hop-by-Hop options for the Jumbo Payload option (Option Type `0xC2`). If base header `payload_length == 0`, read the 32-bit jumbo payload length field from the option.

2. **IPv6 Reassembly Buffer**:
   Create a class `IPv6ReassemblyEngine` that collects `FragmentHeader` chunks sharing the same `identification` and source/destination addresses, sorts them by `fragment_offset * 8`, and reassembles the full original payload once the final fragment (`more_fragments == False`) arrives.

3. **Routing Header Type 0 Deprecation Guard**:
   Add a security policy method `audit_packet_security(packet)` that inspects extension chains and raises a security alert if Routing Header Type 0 (deprecated by RFC 5095 due to traffic amplification vulnerabilities) is detected in the chain.
