# Day 75 Lab: Stateful vs Stateless DHCPv6 and DUID Engine

## 1. What Are We Building & Why Does It Matter?

While IPv6 SLAAC empowers hosts to autoconfigure IP addresses autonomously, enterprise and service provider networks require centralized control: corporate security auditing, consistent DNS search domains, NTP servers, static lease reservations, and hierarchical IPv6 Prefix Delegation.

The **Dynamic Host Configuration Protocol for IPv6 (DHCPv6)**, standardized in **RFC 8415**, operates over link-local multicast (`ff02::1:2`) using UDP ports 546 (client) and 547 (server/relay). DHCPv6 introduces two major architectural modes coordinated by router advertisement flags:
1. **Stateless DHCPv6** (`M=0, O=1`): Clients configure their IP addresses via SLAAC, but perform a lightweight 2-way handshake (`Information-Request` / `Reply`) with a DHCPv6 server to retrieve auxiliary parameters like DNS recursive nameservers and domain search lists.
2. **Stateful DHCPv6** (`M=1`): Clients perform a full 4-way transaction (`Solicit` -> `Advertise` -> `Request` -> `Reply`) to lease managed `/128` IPv6 addresses with transactional leases and renewal timers (`T1`, `T2`).

Furthermore, DHCPv6 deprecates MAC address identifiers in favor of **DHCP Unique Identifiers (DUIDs)**, providing persistent hardware-independent client identities across network adapters.

In this lab, we build a complete Python engine that parses and generates all 4 standardized DUID types, evaluates Router Advertisement `M` and `O` flags, encodes binary DHCPv6 wire packets, and simulates both stateless and stateful client-server exchanges.

---

## 2. Python Concepts for Beginners

### A. Epoch 2000 Timestamp Arithmetic

Standard UNIX timestamps measure seconds since January 1, 1970 UTC. However, DHCPv6 DUID-LLT (Type 1) timestamps measure seconds elapsed since midnight UTC, **January 1, 2000** (an offset of `946,684,800` seconds). We calculate this in Python:

```python
import time

EPOCH_2000_OFFSET = 946684800  # Seconds between 1970 and 2000
current_unix_time = int(time.time())
dhcp6_timestamp = current_unix_time - EPOCH_2000_OFFSET
```

### B. Managing 24-Bit (3-Byte) Transaction Identifiers

Standard integers in Python are arbitrary precision, but binary protocols often use 3-byte fields (such as the 24-bit DHCPv6 Transaction ID). To extract a 24-bit value from a byte stream:

```python
# Unpack 3 bytes from data stream at indices 1, 2, 3
xid = (data[1] << 16) | (data[2] << 8) | data[3]

# Pack a 24-bit integer into 3 bytes
xid_bytes = ((xid >> 16) & 0xFF, (xid >> 8) & 0xFF, xid & 0xFF)
raw_bytes = bytes(xid_bytes)
```

### C. Type-Length-Value (TLV) Option Encoding

DHCPv6 messages serialize options using a standard 4-byte header:
- Option Code (16-bit integer)
- Option Length (16-bit integer)
- Option Value (variable bytes)

```python
import struct

option_code = 23      # DNS Recursive Name Server Option
option_data = b"..."  # Encoded IPv6 addresses
packed_option = struct.pack("!HH", option_code, len(option_data)) + option_data
```

---

## 3. Step-by-Step Code Walkthrough

The script `dhcpv6_stateful_and_duid_engine.py` is structured into five cohesive components:

1. **`DUID` Class & Factory Constructors**:
   - `create_llt()`: Creates Type 1 (Link-Layer Address Plus Time) using Epoch 2000 time and MAC bytes.
   - `create_en()`: Creates Type 2 (Vendor-assigned Enterprise Number).
   - `create_ll()`: Creates Type 3 (Link-Layer Address without timestamp).
   - `create_uuid()`: Creates Type 4 (RFC 4122 UUID).
   - `pack()` and `unpack()` handle wire serialization.

2. **`evaluate_ra_flags()`**:
   - Evaluates incoming Router Advertisement `M` (Managed) and `O` (Other) flags to select `PURE_SLAAC`, `STATELESS_DHCPV6`, or `STATEFUL_DHCPV6`.

3. **`DHCPv6Message` Binary Packet Handler**:
   - Serializes the 4-byte message header (`msg_type` and 24-bit `transaction_id`) and chains arbitrary TLV options.
   - Decodes wire packets while preventing buffer-overflow exploits.

4. **`IANARecord` (Identity Association for Non-temporary Addresses)**:
   - Packs and unpacks Option 3 (`IA_NA`), including renewal timer `T1`, rebind timer `T2`, and nested `IAADDR` sub-options containing leased IPv6 addresses and lifetimes.

5. **`DHCPv6Server` Transaction Simulator**:
   - Handles `INFO_REQUEST` messages by returning DNS server records.
   - Handles `SOLICIT` messages by proposing candidate leases via `ADVERTISE`.
   - Handles `REQUEST` messages by allocating sequential addresses from the pool and recording client DUID bindings in its lease database.

---

## 4. How to Run & Expected Output

Run the script from your terminal:

```bash
python 02-computer-networks-from-scratch/code/day-75/dhcpv6_stateful_and_duid_engine.py
```

### Expected Output

```text
=== Testing DUID Formats Generation & Unpacking ===
  [PASS] DUID-LLT (Type 1) serialization and unpack verified.
  [PASS] DUID-EN (Type 2) verified.
  [PASS] DUID-LL (Type 3) verified.
  [PASS] DUID-UUID (Type 4) verified.

=== Testing RA M and O Flag Evaluation ===
  [PASS] All 4 RA flag combinations correctly evaluated.

=== Testing Stateless DHCPv6 (Info-Request -> Reply) ===
  [PASS] Stateless DHCPv6 exchange completed and DNS extracted.

=== Testing Stateful DHCPv6 4-Way Exchange (Solicit -> Advertise -> Request -> Reply) ===
  [PASS] Server Advertised candidate IP: 2001:db8:100::64
  [PASS] Server Confirmed lease binding: 2001:db8:100::64

ALL DAY 75 DHCPV6 & DUID ENGINE TESTS PASSED CLEANLY (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `struct.error: 'I' format requires 0 <= number <= 4294967295`
- **Cause**: Passing a negative number or a 64-bit integer into a 32-bit `I` format specifier.
- **Fix**: Ensure timestamps and IAIDs are clamped to 32 bits: `val & 0xFFFFFFFF`.

### B. `KeyError: 1` when extracting Client ID
- **Cause**: Trying to access `msg.options[OPT_CLIENTID]` on a message where the client omitted its DUID.
- **Fix**: Use dictionary `.get(OPT_CLIENTID, b"")` with default fallback.

### C. Leased Address Collisions on Multi-Homed Clients
- **Cause**: Indexing leases by MAC address rather than full binary DUIDs.
- **Fix**: Always key server lease records by the client's packed binary DUID, ensuring multi-homed devices maintain separate identities.

---

## 6. Beginner Exercises & Challenges

1. **DHCPv6 Prefix Delegation (IA_PD Option 25) Parser**:
   Extend the simulator to construct Option 25 (`IA_PD`) and Option 26 (`IAPREFIX`), allowing a simulated downstream home router to request a `/56` prefix delegation from an ISP server.

2. **Exponential Backoff Re-transmission Simulator**:
   Implement the RFC 8415 exponential backoff calculation: start with `IRT = 1.0` second, add uniform jitter between -10% and +10%, double the interval on each missed `Advertise`, and clamp at `MRT = 120.0` seconds.

3. **DUID-LLT Time-Drift Validator**:
   Write a utility that parses a client's DUID-LLT, converts the Epoch 2000 timestamp back into standard UTC datetime, compares it against the local system clock, and logs a warning if clock drift exceeds 300 seconds.
