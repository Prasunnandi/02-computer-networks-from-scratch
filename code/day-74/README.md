# Day 74 Lab: SLAAC EUI-64 & RFC 7217 Opaque IID Generator

## 1. What Are We Building & Why Does It Matter?

In IPv4 networks, every host required a centralized DHCPv4 server to obtain an IP address, subnet mask, and default gateway. If the DHCP server crashed or ran out of lease pools, newly booted devices could not communicate.

IPv6 introduces **Stateless Address Autoconfiguration (SLAAC)** (RFC 4862). Under SLAAC, routers announce network prefixes via periodic ICMPv6 Router Advertisements, and client devices autonomously generate their own globally routable 64-bit **Interface Identifiers (IIDs)** without any centralized server storing transactional state.

Historically, IIDs were constructed using **Modified EUI-64**, embedding the device's permanent 48-bit hardware MAC address directly into every IPv6 packet. Because this leaked permanent hardware identifiers across the internet (enabling commercial ad-trackers to follow users everywhere), the IETF developed **RFC 7217 Semantically Opaque Interface Identifiers**. RFC 7217 replaces the MAC address with a keyed HMAC hash that is cryptographically stable per subnet, but completely random and uncorrelated across different networks.

In this lab, we build a Python engine that:
1. Derives Modified EUI-64 interface identifiers from 48-bit MAC addresses with Universal/Local bit inversion.
2. Implements RFC 7217 keyed HMAC-SHA256 opaque interface identifier generation.
3. Decodes Router Advertisement Prefix Information Options (PIO) and evaluates the `Autonomous (A)` and `On-link (L)` flags.
4. Executes the Duplicate Address Detection (DAD) collision-resolution loop.

---

## 2. Python Concepts for Beginners

### A. Inverting Bits with the Bitwise XOR (`^`) Operator

In Modified EUI-64, the 7th most significant bit (bit index 1 from the left, representing Universal/Local scope) of the first byte must be inverted. The XOR operator (`^`) toggles specific bits without altering any other bits:

```python
# First octet of MAC address
octet_0 = 0x00  # Binary: 0000 0000

# XOR with 0x02 (Binary: 0000 0010) to toggle bit 1
inverted_octet = octet_0 ^ 0x02  # Result: 0x02 (Binary: 0000 0010)

# If the bit was already 1, XOR toggles it back to 0
local_octet = 0x02
toggled_back = local_octet ^ 0x02  # Result: 0x00
```

### B. Cryptographic Hashes with `hmac` and `hashlib`

RFC 7217 requires a keyed pseudo-random function (PRF). Python's standard library provides `hmac` for key-authenticated hashing:

```python
import hashlib
import hmac

secret_key = b"my_secret_random_key_32_bytes"
message = b"2001:db8::/64" + b"eth0" + b"home_wifi"

# Generate 32-byte HMAC-SHA256 signature
digest = hmac.new(secret_key, message, hashlib.sha256).digest()

# Truncate to the first 8 bytes (64 bits) for an IPv6 IID
iid_bytes = digest[:8]
```

### C. Converting Hex Strings to Bytearrays

To manipulate raw network addresses, Python provides `bytearray.fromhex()`:

```python
mac_string = "00:1A:2B:3C:4D:5E"
clean_hex = mac_string.replace(":", "")  # "001A2B3C4D5E"
raw_bytes = bytearray.fromhex(clean_hex)  # bytearray(b'\x00\x1a+<M^')
```

---

## 3. Step-by-Step Code Walkthrough

The script `slaac_eui64_and_opaque_iid_generator.py` is divided into four modular components:

1. **`generate_modified_eui64()`**:
   - Takes a 6-byte MAC address, applies the Universal/Local bit flip (`octets[0] ^= 0x02`), splits the address in half, inserts `b"\xff\xfe"`, and formats the resulting 8 bytes into standard IPv6 colon-hexadecimal notation.

2. **`generate_rfc7217_opaque_iid()`**:
   - Computes a cryptographically secure 64-bit identifier by feeding the 64-bit subnet prefix, interface name, network ID, and integer DAD counter into an HMAC-SHA256 engine keyed by a private host key.
   - Preserves address stability on the same Wi-Fi or Ethernet network while ensuring complete address privacy across roaming locations.

3. **`PrefixInformationOption` Class**:
   - Serializes and deserializes the 32-byte ICMPv6 Prefix Information Option (Type 3).
   - Validates the `A` (Autonomous Address-Configuration) and `L` (On-Link) bit flags.

4. **`SLAACInterfaceEngine` Simulation**:
   - Manages the complete lifecycle: generating a Link-Local `fe80::` address, parsing incoming Router Advertisements, and tracking candidate address states (`TENTATIVE`, `PREFERRED`, `DUPLICATE`).
   - Simulates Duplicate Address Detection (DAD): if a collision is reported, it increments the DAD counter and generates a fresh, collision-free candidate address.

---

## 4. How to Run & Expected Output

Run the script directly using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-74/slaac_eui64_and_opaque_iid_generator.py
```

### Expected Output

```text
=== Testing Modified EUI-64 Generation ===
  [PASS] MAC 00:1A:2B:3C:4D:5E -> EUI-64 021a:2bff:fe3c:4d5e verified.
  [PASS] U/L bit flip on locally administered MAC verified.

=== Testing RFC 7217 Semantically Opaque IID Generation ===
  [PASS] Deterministic stability verified: 2830:6b2c:a929:3f25
  [PASS] Subnet prefix privacy isolation verified: 2830:6b2c:a929:3f25 != d8a6:1215:8196:1a19

=== Testing PIO Wire Packing and Unpacking ===
  [PASS] PIO wire serialization and flag verification complete.

=== Testing SLAAC Interface Lifecycle & DAD Collision Engine ===
  [PASS] Link-local autoconfiguration and DAD promotion complete: fe80::21a:2bff:fe3c:4d5e
  [PASS] Autonomous global address candidate generated: 2001:db8:acad:0:e6c0:9395:d6f4:b206
  [PASS] Collision resolved: DAD counter incremented, new candidate: 2001:db8:acad:0:11f9:12a3:d076:36c7
  [PASS] Second candidate successfully promoted to PREFERRED.
  [PASS] A=0 correctly prevents autonomous address autoconfiguration.

ALL DAY 74 SLAAC & IID GENERATOR TESTS PASSED CLEANLY (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `ValueError: non-hexadecimal number found in fromhex()`
- **Cause**: Passing MAC strings with hyphens (`00-1A-2B-...`) or colons directly into `fromhex()`.
- **Fix**: Sanitize formatting before parsing: `mac.replace(":", "").replace("-", "")`.

### B. `TypeError: key must be bytes or bytearray` in HMAC
- **Cause**: Passing a Python `str` as the secret key to `hmac.new()`.
- **Fix**: Encode text strings to bytes first: `secret_key.encode("utf-8")` or provide raw byte literals (`b"..."`).

### C. DAD Infinite Loop on Collisions
- **Cause**: Failing to increment `dad_counter` after receiving a collision notification.
- **Fix**: Always pass `dad_counter + 1` into `generate_rfc7217_opaque_iid()` to produce a distinct cryptographic hash on retry.

---

## 6. Beginner Exercises & Challenges

1. **RFC 4941 Temporary Address Generator**:
   Build a class `TemporaryPrivacyAddressGenerator` that maintains a pseudorandom temporary address derived from MD5/SHA256, resets it every 86,400 seconds (24 hours), and marks older addresses as `DEPRECATED` for existing connections.

2. **Multi-Prefix Router Advertisement Handler**:
   Extend `SLAACInterfaceEngine` to accept Router Advertisements containing multiple distinct Prefix Information Options (e.g. an ISP prefix and an enterprise internal prefix), autoconfiguring separate global addresses for each autonomous prefix.

3. **EUI-64 MAC Extractor (Reverse Function)**:
   Write a function `extract_mac_from_eui64(iid_str)` that checks whether the embedded constant `0xFFFE` is present, removes it, inverts the Universal/Local bit, and reconstructs the original 48-bit hardware MAC address.
