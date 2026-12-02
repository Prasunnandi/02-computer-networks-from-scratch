# Day 87 Lab: BGP-4 `UPDATE` Wire Codec, Path Attributes & Communities Engine

## 1. What Are We Building & Why Does It Matter?

BGP routes don't carry simple scalar costs like OSPF or RIP; they carry extensible binary **Path Attributes** packed inside **`UPDATE`** messages. Every path attribute encodes 4 control flags (`Optional`, `Transitive`, `Partial`, `Extended Length`) that dictate whether non-supporting routers propagate unknown attributes across the internet with the `Partial` bit flipped, drop optional non-transitive metrics (`MED`) at AS borders, or expand length headers from 1 to 2 bytes (`EXT_LEN`) when carrying large BGP Communities or `AS_PATH` lists.

In this lab, we implement an RFC 4271 compliant BGP-4 `UPDATE` binary codec and policy engine in pure Python. You will serialize multi-prefix compressed NLRIs, decode `AS_SEQUENCE` and `AS_SET` segments (`AS_SET` always counts as 1 hop), test extended-length (> 255 byte) attributes, verify `Partial` bit propagation, and enforce RFC 1997 `NO_EXPORT` / `NO_ADVERTISE` Community rules.

---

## 2. Python Concepts for Beginners

### A. Bitwise Flag Inspection (`&`, `|`, `~`) on Attribute Headers

Every BGP Path Attribute begins with a single flag byte packing four booleans (`0x80`, `0x40`, `0x20`, `0x10`). When packing values > 255 bytes, we set bit 4 (`flags | 0x10`) and serialize a 16-bit Big-Endian length (`!BBH`) rather than 8-bit (`!BBB`).

### B. Prefix Bit-Length Compression for BGP NLRIs

A BGP `UPDATE` packs CIDR routes compactly: a single length byte (`plen = 16` for `/16`) followed by only `ceil(plen / 8)` prefix bytes (`(plen + 7) // 8`), saving 2 bytes per `/16` and 1 byte per `/24` prefix across 950,000 internet routes!

### C. Packing 32-Bit BGP Communities (`ASN:Value`)

A standard RFC 1997 Community shifts the 16-bit operator ASN into the upper 16 bits and the policy value into the lower 16 bits: `(65100 << 16) | 200`, while well-known communities occupy `0xFFFFFF01..03`.

---

## 3. Step-by-Step Code Walkthrough

1. **`PathAttribute.pack()` & `unpack_all()`**:
   - Dynamically toggles `FLAG_EXT_LEN` (`0x10`) for attributes exceeding 255 bytes and unpacks variable streams of mixed 8-bit and 16-bit length attributes cleanly.

2. **`ASPathSegment` (`AS_SEQUENCE` vs `AS_SET`)**:
   - Decodes 32-bit ASN lists and computes `effective_length()`, treating an unordered aggregated `AS_SET` (`seg_type == 1`) strictly as 1 hop regardless of element count.

3. **`BGPUpdateBuilder.pack_update()` & `unpack_update()`**:
   - Packs Withdrawn Prefixes + Shared Path Attributes + Variable NLRI Prefixes into a valid 19-byte marker-prefixed BGP `UPDATE` frame.

4. **`AttributePolicyProcessor`**:
   - Propagates unknown **Optional Transitive** attributes with `FLAG_PARTIAL` (`0x20`) enabled, strips unknown **Optional Non-Transitive** attributes (`None`), and filters `NO_EXPORT` / `NO_ADVERTISE` communities safely.

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-87/bgp_path_attributes_and_wire_codec.py
```

### Expected Output

```text
=== Testing BGP-4 UPDATE Binary Encoding & Compressed Multi-Prefix NLRI ===
  [PASS] Full BGP UPDATE packed (102B); 3 NLRIs shared attrs; AS_PATH eff_len=3.

=== Testing Optional Transitive Partial Bit & Extended Length (>255B) ===
  [PASS] Extended-length (>255B), Partial bit propagation, and Non-Transitive drop verified.

=== Testing RFC 1997 Community Export Scoping (NO_EXPORT / NO_ADVERTISE) ===
  [PASS] NO_EXPORT blocked eBGP while permitting iBGP; NO_ADVERTISE blocked all peers.

ALL DAY 87 BGP PATH ATTRIBUTES TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `struct.error: ubyte format requires 0 <= number <= 255`
- **Cause**: Trying to pack a 280-byte Community list using `!BBB` (8-bit length) without checking `len(value) > 255`.
- **Fix**: Set `FLAG_EXT_LEN` (`0x10`) and switch format string to `!BBH` automatically when payload length exceeds `255`.

### B. `ValueError: Truncated NLRI prefix bytes`
- **Cause**: Iterating past `attr_len` or miscomputing `(plen + 7) // 8` (remember `/0` default route uses `0` prefix bytes after the `0x00` length byte!).
- **Fix**: `(0 + 7) // 8 == 0`, which cleanly handles `0.0.0.0/0` without reading extra octets!

### C. Incorrect `AS_SET` Path Length
- **Cause**: Summing `len(seg.asns)` blindly across all segments instead of checking `seg.seg_type == 1`.
- **Fix**: Return `1` for any non-empty `AS_SET` (`seg_type == 1`), matching RFC 4271 best-path comparison rules.

---

## 6. Beginner Exercises & Challenges

1. **Add RFC 8092 Large BGP Communities (Type Code 32: 12-Byte Tuples)**:
   Implement a `LargeCommunity(global_admin_asn, local_data_1, local_data_2)` encoder packing 96-bit triples (`!III`) supporting 32-bit private and public ASNs cleanly.

2. **Simulate Malformed Attribute `RFC 7606` Resilience**:
   Inject an invalid `ORIGIN` byte (`value = 99`) or malformed `NEXT_HOP` (`length = 2` bytes) into `unpack_update()` and implement **treat-as-withdraw** (converting all associated NLRIs to withdrawals without raising an exception that resets the TCP session!).

3. **Measure Multi-Prefix Wire Savings Ratio**:
   Benchmark sending 500 `/24` prefixes inside a single shared `BGPUpdateBuilder` packet vs 500 individual single-NLRI `UPDATE` packets and compute the exact bandwidth compression factor.
