# Day 79 Lab: IPv6 RA Guard & RFC 4941 Privacy Address Manager

## 1. What Are We Building & Why Does It Matter?

In IPv6 local networks, devices configure their default gateway and DNS servers by listening to ICMPv6 **Router Advertisements (Type 134)**. Because standard Ethernet switches broadcast these frames freely, any rogue laptop or misconfigured workstation (such as one accidentally enabling internet connection sharing) can broadcast fake RAs, instantly hijacking traffic for thousands of users or blackholing internet access.

To protect local networks and preserve user anonymity, modern enterprise networks rely on two critical security controls:
1. **RFC 6105 / RFC 7113 IPv6 RA Guard**: Layer-2 switches designate ports as `TRUSTED` (uplinks to real routers) or `UNTRUSTED` (user access ports). The switch hardware inspects frames at line rate and drops any Router Advertisement or Redirect arriving on an untrusted port before it reaches the switching fabric.
2. **RFC 4941 Privacy Extensions**: Operating systems rotate ephemeral, pseudo-random interface identifiers for all outbound internet connections, desynchronizing address expiration via `DESYNC_FACTOR` jitter and allowing long-lived TCP sockets to drain gracefully during the `DEPRECATED` phase.

In this lab, we build a Python security engine that implements switch-level RA Guard packet inspection and an RFC 4941 temporary privacy address lifecycle manager.

---

## 2. Python Concepts for Beginners

### A. Python Properties (`@property`) for Dynamic State Calculation

Instead of manually calculating an address's lifecycle state whenever time advances, Python's `@property` decorator lets us compute the current state dynamically whenever the attribute is read:

```python
from enum import Enum

class AddressLifecycleState(Enum):
    PREFERRED = "PREFERRED"
    DEPRECATED = "DEPRECATED"
    PURGED = "PURGED"

class TemporaryAddress:
    def __init__(self, pref_lifetime, valid_lifetime):
        self.elapsed_time = 0.0
        self.pref_lifetime = pref_lifetime
        self.valid_lifetime = valid_lifetime

    @property
    def state(self) -> AddressLifecycleState:
        if self.elapsed_time >= self.valid_lifetime:
            return AddressLifecycleState.PURGED
        elif self.elapsed_time >= self.pref_lifetime:
            return AddressLifecycleState.DEPRECATED
        else:
            return AddressLifecycleState.PREFERRED
```

### B. Bitwise Operations to Clear the Universal/Local Bit

In RFC 4941, temporary interface identifiers must be flagged as locally administered (setting bit 1 of the first octet to 0). In Python, we clear a bit by applying a bitwise AND (`&`) with the bitwise NOT (`~`) of the mask:

```python
octet = 0xFE  # Binary: 1111 1110
mask = 0x02   # Binary: 0000 0010 (~mask is 1111 1101)

# Clear bit 1 without altering any other bits
cleared_octet = octet & ~mask  # Binary: 1111 1100
```

### C. Filtering Lists with List Comprehensions

When cleaning up expired addresses from the kernel table, list comprehensions provide clean, expressive filtering:

```python
# Keep only addresses that are NOT (purged with 0 active sockets)
active_addresses = [
    addr for addr in addresses
    if not (addr.state == AddressLifecycleState.PURGED and addr.active_sockets == 0)
]
```

---

## 3. Step-by-Step Code Walkthrough

The script `ra_guard_and_temp_address_manager.py` contains two main architectural systems:

1. **`RAGuardSwitchEngine`**:
   - `configure_port()`: Assigns ports as `PortRole.TRUSTED` or `PortRole.UNTRUSTED`.
   - `inspect_ingress_frame()`: Inspects incoming IPv6 packets at layer 2.
   - If Next Header is `58` (ICMPv6), it parses the message type.
   - If an unauthorized Router Advertisement (Type 134) or Redirect (Type 137) is detected on an `UNTRUSTED` port, it drops the frame, increments `dropped_count`, and creates an `RAGuardViolation` security alert.
   - Legitimate Router Solicitations (Type 133) and standard data packets are permitted.

2. **`RFC4941PrivacyAddressManager`**:
   - `generate_random_iid()`: Generates a cryptographically random 64-bit temporary identifier using SHA-256 and clears the U/L bit.
   - `rotate_temporary_address()`: Computes `DESYNC_FACTOR` jitter to randomize the preferred lifetime and creates a new `TemporaryAddressRecord`.
   - `select_source_address_for_new_socket()`: Binds outbound sockets to the active `PREFERRED` temporary address.
   - `advance_time()`: Advances simulated time, transitioning expired addresses to `DEPRECATED`, generating fresh preferred addresses, and cleanly purging addresses once their valid lifetime expires and all open sockets have closed.

---

## 4. How to Run & Expected Output

Run the test suite using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-79/ra_guard_and_temp_address_manager.py
```

### Expected Output

```text
=== Testing Layer-2 Switch RA Guard Engine ===
  [PASS] Authorized Router Advertisement on TRUSTED port forwarded.
  [PASS] Rogue Router Advertisement on UNTRUSTED port blocked and logged.
  [PASS] Rogue ICMPv6 Redirect on UNTRUSTED port blocked and logged.
  [PASS] Legitimate Router Solicitation from client port forwarded.

=== Testing RFC 4941 Temporary Privacy Address Manager ===
  [PASS] Initial temporary address generated: 2001:db8:beef:0:1ce7:4a0a:8036:cb86
  [PASS] Outbound socket bound to PREFERRED address: 2001:db8:beef:0:1ce7:4a0a:8036:cb86
  [PASS] Initial address transitioned PREFERRED -> DEPRECATED.
  [PASS] Rotated fresh PREFERRED address: 2001:db8:beef:0:4d4d:33db:9e64:eb35
  [PASS] New outgoing socket successfully selected the fresh address.
  [PASS] Expired address cleanly purged from kernel address table.

ALL DAY 79 RA GUARD & PRIVACY EXTENSION TESTS PASSED CLEANLY (100% SUCCESS)!
```

---

## 5. Common Python Errors & Troubleshooting

### A. Premature Termination of Long-Lived Connections
- **Cause**: Immediately removing a temporary address from the interface when its preferred lifetime expires.
- **Fix**: Never delete an address upon reaching `DEPRECATED`. Only purge it once `valid_lifetime` expires AND `active_socket_count == 0`.

### B. `IndexError: string index out of range` on Ingress Packet Slicing
- **Cause**: Attempting to inspect `packet[40]` on a truncated frame shorter than 44 bytes.
- **Fix**: Guard all slicing operations with explicit length checks: `if len(packet) < 44: return False`.

### C. Synchronized Address Rotation Storms
- **Cause**: Omitting `DESYNC_FACTOR` jitter, causing all hosts to regenerate addresses simultaneously.
- **Fix**: Subtract a random uniform jitter value between 0 and 600 seconds from `base_preferred_lft`.

---

## 6. Beginner Exercises & Challenges

1. **IPv6 DHCPv6 Shield (RFC 7610)**:
   Extend `RAGuardSwitchEngine` to implement DHCPv6-Shield: drop DHCPv6 `ADVERTISE` and `REPLY` messages (UDP destination port 546) arriving on `UNTRUSTED` ports to block rogue DHCPv6 servers.

2. **CGA (Cryptographically Generated Address) Verifier**:
   Write a validation function `verify_cga_address(ipv6_addr, public_key, modifier, sec)` that hashes the public key and verifies that the leftmost 64 bits match the candidate address IID according to RFC 3972.

3. **Dynamic Source Address Selection (RFC 6724)**:
   Implement a source address selection comparator that evaluates multiple candidate addresses (Link-Local, Public Permanent, and Temporary Privacy) and picks the correct address based on the destination's scope and connection requirements.
