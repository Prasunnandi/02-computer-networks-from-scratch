# Day 73 Lab: ICMPv6 Neighbor Discovery Protocol (NDP) & Neighbor Cache

## 1. What Are We Building & Why Does It Matter?

In IPv4, mapping an IP address to a physical Ethernet MAC address relied on ARP (Address Resolution Protocol), which blasted broadcast packets (`ff:ff:ff:ff:ff:ff`) across the entire local area network. Every connected computer had to wake up its main CPU to inspect the packet, creating massive broadcast storms in modern datacenters.

IPv6 completely eliminates broadcast frames. In its place, the **Neighbor Discovery Protocol (NDP)** uses targeted **Solicited-Node Multicast** groups and formal state machine tracking. When a host wants to communicate with an IPv6 neighbor:
1. It maps the target IPv6 address to a narrow 24-bit multicast group (`ff02::1:ffxx:xxxx`) and Ethernet MAC (`33:33:ff:xx:xx:xx`).
2. Only devices matching those low-order 24 bits receive the packet at the hardware network card (NIC) layer; all other machines ignore it without touching their CPU.
3. The operating system kernel tracks the health of on-link neighbors across five states: `INCOMPLETE`, `REACHABLE`, `STALE`, `DELAY`, and `PROBE`.

In this lab, we build an end-to-end Python simulator that computes multicast mappings, packs and unpacks ICMPv6 Neighbor Solicitation (NS) and Neighbor Advertisement (NA) packets with one's complement pseudo-header checksums, and executes the complete RFC 4861 Neighbor Cache state machine.

---

## 2. Python Concepts for Beginners

### A. Extracting Binary Slices from IPv6 Addresses

An IPv6 address consists of 16 raw bytes (128 bits). The built-in `ipaddress.IPv6Address` class gives us direct access to these raw bytes via the `.packed` attribute. To extract the low-order 24 bits (3 bytes):

```python
import ipaddress

addr = ipaddress.IPv6Address("2001:db8:85a3::8a2e:370:7334")
packed_bytes = addr.packed  # 16 bytes total

# Slice the last 3 bytes (indices 13, 14, 15)
low_24_bits = packed_bytes[13:16]

# Prefix with fixed 13-byte Solicited-Node prefix ff02::1:ff00:0/104
solicited_prefix = b"\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xff"
solicited_address = ipaddress.IPv6Address(solicited_prefix + low_24_bits)
```

### B. Python `enum.Enum` for State Machines

A state machine transitions between a discrete set of known conditions. In Python, the `Enum` class creates readable, self-documenting constants:

```python
from enum import Enum

class NeighborState(Enum):
    INCOMPLETE = "INCOMPLETE"
    REACHABLE = "REACHABLE"
    STALE = "STALE"
    DELAY = "DELAY"
    PROBE = "PROBE"

current_state = NeighborState.INCOMPLETE
if current_state == NeighborState.INCOMPLETE:
    print("Address resolution is currently pending.")
```

### C. Calculating 16-Bit One's Complement Checksums

Internet protocols (TCP, UDP, ICMPv6) verify transmission integrity using a 16-bit one's complement sum. We iterate through the byte buffer in 2-byte (16-bit) words, accumulate them into an integer, fold high-order carry bits back into the low 16 bits, and invert all bits:

```python
def calculate_internet_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"  # Pad odd byte with zero
    s = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        s += word
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)  # Fold carry bits
    return (~s) & 0xFFFF              # Bitwise NOT invert
```

---

## 3. Step-by-Step Code Walkthrough

The script `icmpv6_ndp_and_neighbor_cache_simulator.py` contains four core architectural building blocks:

1. **Multicast Mapping Helpers (`compute_solicited_node_multicast`, `compute_ethernet_multicast_mac`)**:
   - Computes RFC 4861 Solicited-Node IPv6 addresses and maps them to RFC 2464 Ethernet multicast MAC addresses prefixed with `33:33`.

2. **Packet Builders (`NeighborSolicitation`, `NeighborAdvertisement`)**:
   - `NeighborSolicitation` (Type 135) serializes target addresses and optional Source Link-Layer Address (SLLA) options.
   - `NeighborAdvertisement` (Type 136) serializes the 3-bit flag field (`Router`, `Solicited`, `Override`) and the Target Link-Layer Address (TLLA) option.
   - Both classes dynamically construct the 40-byte IPv6 pseudo-header to compute RFC 4443 compliant checksums.

3. **`NeighborCacheEngine` State Machine**:
   - Manages neighbor entries across the five RFC 4861 states.
   - `send_packet_to_neighbor()` triggers address resolution on unknown peers and transitions `STALE` entries to `DELAY`.
   - `receive_neighbor_advertisement()` resolves pending `INCOMPLETE` entries upon receiving a valid NA.
   - `upper_layer_reachability_hint()` simulates forward progress notifications (e.g., incoming TCP ACK) that restore entries to `REACHABLE`.
   - `advance_time()` advances simulated wall-clock time, handling `ReachableTime` expiration, transitioning `DELAY` to `PROBE`, and evicting neighbors when probe retries are exhausted.

---

## 4. How to Run & Expected Output

Execute the script directly with Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-73/icmpv6_ndp_and_neighbor_cache_simulator.py
```

### Expected Output

```text
=== Testing Solicited-Node Multicast & L2 MAC Mapping ===
  [PASS] Target 2001:0db8:85a3:0000:0000:8a2e:0370:7334 -> Solicited Multicast ff02::1:ff70:7334 -> MAC 33:33:ff:70:73:34

=== Testing NS and NA Packet Serialization & Checksums ===
  [PASS] Neighbor Solicitation serialized and unpacked cleanly.
  [PASS] Neighbor Advertisement serialized and unpacked cleanly.

=== Testing Neighbor Cache 5-State Machine ===
  [PASS] Unresolved packet generated INCOMPLETE entry and multicast NS.
  [PASS] Valid NA moved state INCOMPLETE -> REACHABLE.
  [PASS] ReachableTime expiry moved state REACHABLE -> STALE.
  [PASS] Outbound packet moved state STALE -> DELAY.
  [PASS] Delay timer expired -> PROBE with unicast NS probe sent.
  [PASS] Upper-layer reachability hint restored state PROBE -> REACHABLE.
  [PASS] Probe retransmit exhaustion resulted in neighbor eviction.

ALL DAY 73 ICMPV6 NDP TESTS PASSED (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. `struct.error: required argument is not an integer`
- **Cause**: Passing boolean flags directly into integer bitmask operations without converting to `int` or bit shifting.
- **Fix**: Use explicit conditional bit shifts: `(1 << 31 if self.router else 0)`.

### B. `ValueError: unconverted data remains: ...`
- **Cause**: Trying to unpack a MAC address string containing colons (`00:11:22:33:44:55`) directly with `bytes.fromhex()`.
- **Fix**: Strip colons before converting hex to bytes: `bytes.fromhex(mac_str.replace(":", ""))`.

### C. Checksum Mismatch on Wire Decapsulation
- **Cause**: Computing the checksum over the ICMPv6 packet alone without including the IPv6 pseudo-header.
- **Fix**: RFC 4443 strictly requires including the 40-byte pseudo-header (Source IP, Destination IP, Payload Length, and Next Header = 58) in the checksum sum.

---

## 6. Beginner Exercises & Challenges

1. **Gratuitous Neighbor Advertisement Generator**:
   Create a function `send_gratuitous_na(ip, new_mac)` that builds an unsolicited NA (`solicited = False`, `override = True`) addressed to the All-Nodes Multicast group (`ff02::1`) to inform all local network switches of a live MAC address migration.

2. **Router Advertisement (RA) Option Parser**:
   Extend the simulator to parse ICMPv6 Type 134 (Router Advertisement) packets, extracting Prefix Information Options (Option Type 3, length 4) and printing valid prefixes along with `Autonomous Address-Configuration (A)` flags.

3. **Neighbor Cache Maximum Size & LRU Eviction**:
   To prevent denial-of-service state exhaustion attacks (as discussed in Day 73's war story), modify `NeighborCacheEngine` to enforce a hard maximum capacity (e.g. 100 entries). When full, automatically evict the oldest `STALE` or `INCOMPLETE` entry before inserting a new neighbor.
