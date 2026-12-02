# Day 85 Lab: IS-IS Core Engine: ISO NET, TLV 135 & Overload Bit

## 1. What Are We Building & Why Does It Matter?

Global telecom carriers and cloud backbones rely on **Integrated IS-IS (ISO 10589 / RFC 5305)** for its modularity, Layer-2 isolation, and native multi-protocol **TLV** extensibility. Unlike OSPF (where routers sit inside multiple areas on interface boundaries), IS-IS assigns each router as a whole (`L1_ONLY`, `L2_ONLY`, or `L1_L2`), differentiates `1G/10G/100G` fiber using 24/32-bit **Wide Metrics**, prevents route-leaking loops via the **Up/Down (`U/D`) bit**, and prevents BGP cold-boot blackholes using the **Overload Bit (`OL`)**.

In this lab, we construct an Integrated IS-IS core routing simulator that parses NSAP NET identifiers, serializes compressed TLV 135 wire packets, validates Level-1/Level-2 adjacencies, enforces `U/D` loop protection, and diverts transit traffic automatically around booting routers with `OL = 1`.

---

## 2. Python Concepts for Beginners

### A. Compact Prefix Serialization (`(plen + 7) // 8`)

IS-IS TLV 135 transmits only the significant network octets of a CIDR prefix (for `/16`, only 2 bytes instead of 4!). Padding back to 4 bytes on decode uses simple arithmetic:

```python
pbytes = (plen + 7) // 8
raw_slice = packed_ip[:pbytes]
padded_4b = raw_slice + (b"\x00" * (4 - pbytes))
```

### B. Bitmask Flag Extraction in TLV Control Octets

Inside TLV 135, byte 4 packs the `Up/Down (U/D)` loop-prevention flag into bit 7 and the 6-bit prefix length (`0..32`) into bits `0..5`:

```python
ctrl = ((1 if up_down_bit else 0) << 7) | (plen & 0x3F)
# Unpacking:
up_down = bool((ctrl >> 7) & 1)
plen = ctrl & 0x3F
```

### C. Node Transit Filtering Inside Dijkstra SPF

Handling the IS-IS Overload Bit (`OL=1`) requires just **two lines** inside Dijkstra's priority-queue loop: allow `r_core` itself to be reached as a leaf (`nd = d + metric`), yet execute `if u != root_id and router.overload_bit: continue` before relaxing `u`'s outgoing transit neighbors!

---

## 3. Step-by-Step Code Walkthrough

1. **`ISISNetAddress.parse()`**:
   - Extracts the variable-length hexadecimal `Area ID`, fixed 6-byte `System ID`, and 1-byte `NSEL` (`00`) from dotted strings like `49.0001.1921.6800.1001.00`.

2. **`WideIPv4TLV135` Pack & Unpack**:
   - Serializes Type `135`, Length, 32-bit Wide Metric, `[U/D][PrefixLen]` byte, and truncated prefix bytes into an exact 9-byte wire record for `10.240.0.0/16`.

3. **`ISISBackboneDomain.check_adjacency_levels()`**:
   - Enforces Area-ID equality strictly for `L1` adjacencies while permitting cross-area `L2` adjacencies across `L2` and `L1/L2` core nodes.

4. **`leak_l2_to_l1()`, `propagate_l1_to_l2()` & `run_spf()`**:
   - Blocks `U/D = 1` leaked routes from ever propagating back into Level 2, and shifts L2 traffic cleanly from a 20-cost `r_core` path onto a 200-cost `r_backup` path when `r_core.overload_bit = True`.

---

## 4. How to Run & Expected Output

Execute the test script directly from the workspace root:

```bash
python 02-computer-networks-from-scratch/code/day-85/isis_net_tlv_and_l1_l2_lsp_engine.py
```

### Expected Output

```text
=== Testing ISO NSAP NET Parsing & Wide Metric TLV 135 Wire Codec ===
  [PASS] NSAP NET parsed; 9-byte TLV 135 packed & decoded with U/D bit intact.

=== Testing Area-Boundary Adjacency Rules (L1 Same-Area vs L2 Cross-Area) ===
  [PASS] Same-Area L1 and Cross-Area L2 adjacency constraints verified.

=== Testing U/D Bit Loop Prevention & Overload Bit Transit Exclusion ===
  [PASS] U/D=1 loop barrier & OL=1 BGP-wait transit avoidance verified.

ALL DAY 85 IS-IS CORE ROUTING TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `RuntimeError: IS-IS adjacency rejected`
- **Cause**: Trying to peer an `L1_ONLY` router in area `49.0001` directly with another area (`49.0002`), or with an `L2_ONLY` router.
- **Fix**: Level-1 requires **matching Area IDs**; place an `L1_L2` router at area borders to join the Level-2 backbone.

### B. `ValueError: Invalid NSAP NET length`
- **Cause**: Omitting the trailing `.00` NSEL selector byte or passing an uneven number of hex digits.
- **Fix**: Ensure every IS-IS NET ends in `.00` and spans between 8 and 20 total octets (`16..40` hex characters).

### C. Routing Loops Across Dual `L1/L2` Borders
- **Cause**: Ignoring the `up_down_bit` when leaking prefixes between Level 1 and Level 2.
- **Fix**: Mark all $L2 \to L1$ routes with `up_down_bit = True` and filter them cleanly before advertising $L1 \to L2$ routes upward.

---

## 6. Beginner Exercises & Challenges

1. **Add TLV 236 (IPv6 Reachability) Serializer**:
   Implement an `IPv6ReachabilityTLV236` dataclass packing 128-bit prefixes (`16` octets sliced to `(plen + 7) // 8`) with both `U/D` and External (`X`) control bits per RFC 5308.

2. **Simulate DIS Preemptive Pseudo-Node Election**:
   Create a multi-access Ethernet LAN with 4 IS-IS routers and verify that unlike OSPF DRs, adding a newcomer with higher priority immediately **preempts** the existing DIS!

3. **CSNP Range Synchronization Validator**:
   Implement `sync_csnp(local_lsdb, peer_csnp)` that compares `(lsp_id, seq_num)` tuples against a peer CSNP snapshot and emits a `PSNP` list requesting strictly outdated or missing LSPs.
