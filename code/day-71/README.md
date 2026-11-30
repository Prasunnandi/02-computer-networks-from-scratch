# Day 71: IPv6 Address Parser & RFC 5952 Canonical Formatter

Welcome to Day 71 of the Computer Networks From Scratch track! In today's lab, we construct an RFC 5952-compliant IPv6 address parsing engine from scratch in pure Python, implementing 128-bit integer conversions, canonical zero compression (`::`), address scope classification, and Solicited-Node Multicast address derivation.

---

## 1. What Are We Building & Why Does It Matter?

IPv4's 32-bit address space yielded only 4.3 billion addresses, resulting in global IPv4 address exhaustion. Internet Protocol Version 6 (IPv6) expands the address space to **128 bits** ($3.4 \times 10^{38}$ addresses), restoring end-to-end direct connectivity across the internet.

However, displaying 128 bits as 32 hexadecimal characters introduces formatting ambiguities. For example, `2001:0db8:0000:0000:0000:0000:0000:0001` can be written in dozens of different valid ways. To prevent string matching bugs across firewalls, access control lists, and logging tools, **RFC 5952** establishes strict canonical rules:
1. Leading zeroes inside each 16-bit hextet must be suppressed (`0db8` becomes `db8`).
2. The longest contiguous run of two or more all-zero hextets must be replaced with `::`.
3. Hexadecimal digits must be strictly lowercase.
4. Link-local addresses (`fe80::/10`) must support interface Zone Indices (e.g. `%eth0`).

In this lab, we build a parser and canonical formatting engine that enforces these standards.

---

## 2. Python Concepts for Beginners

Let's review the fundamental Python programming techniques used in today's lab:

### 1. 128-Bit Integer Bit Shifting
Python integers have arbitrary precision, allowing 128-bit numbers to be manipulated cleanly using bitwise shifts (`<<` and `>>`):
```python
# Shift 16 bits left to incorporate each subsequent hextet
res = 0
for hextet in hextets:
    res = (res << 16) | hextet
```

### 2. Binary Unpacking with `struct.unpack("!8H", bytes)`
The `struct` module translates raw bytes into numbers. The format string `!8H` unpacks 16 bytes into eight 16-bit unsigned big-endian integers:
```python
import struct

# ! = Network byte order (big-endian), 8H = eight 16-bit integers
hextets = list(struct.unpack("!8H", raw_16_bytes))
```

### 3. Finding Consecutive Runs with Loops
To locate the longest run of zeroes for `::` compression, we iterate through the list of hextets, recording the start index and length of each all-zero sequence:
```python
runs = []
current_start, current_len = None, 0
for i, h in enumerate(hextets):
    if h == 0:
        if current_start is None:
            current_start, current_len = i, 1
        else:
            current_len += 1
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `ipv6_address_parser_and_scope_engine.py` contains the following architecture:

1. **`IPv6AddressEngine`**:
   - `_parse_to_int(s)`: Handles optional zone indices (`%eth0`), expands compressed `::` notation into exactly eight 16-bit hextets, and packs them into a 128-bit integer.
   - `to_expanded_string()`: Returns the fully zero-padded 39-character canonical string (e.g. `2001:0db8:...:0001`).
   - `to_canonical_string()`: Implements RFC 5952 rules: suppresses leading zeroes, locates the single longest run of zeroes ($\ge 2$), applies tie-breaking (compressing the first run), and converts to lowercase hex.
   - `classify_scope()`: Checks prefix bitmasks to identify Loopback (`::1`), Link-Local (`fe80::/10`), Unique Local (`fc00::/7`), Global Unicast (`2000::/3`), and Multicast (`ff00::/8`).
   - `get_solicited_node_multicast()`: Extracts the lowest 24 bits of the address and appends them to `ff02::1:ff00:0/104`.
2. **`main()`**: Executes positive tests for canonical compression, validates that single-zero runs are not compressed, checks tie-breaking logic, validates link-local zone indices, and derives solicited-node multicast addresses.

---

## 4. How to Run & Expected Output

Run the script from your terminal using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-71/ipv6_address_parser_and_scope_engine.py
```

Expected terminal output:
```text
[+] Initializing IPv6 Address Parser & RFC 5952 Canonical Formatter...
[*] Raw Input : 2001:0db8:0000:0000:0008:0800:200c:417a
[*] Expanded  : 2001:0db8:0000:0000:0008:0800:200c:417a
[*] Canonical : 2001:db8::8:800:200c:417a
[+] Link-Local address and zone index validated: fe80::1ff:fe00:3a10%eth0
[*] Host GUA Address       : 2001:db8::2aa:ff:fe28:9c5a
[*] Derived Solicited-Node : ff02::1:ff28:9c5a

[*] All IPv6 Address Parser & RFC 5952 Canonical Engine assertions passed!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: multiple '::' occurrences`**:
   - *Cause*: An invalid IPv6 address string containing more than one `::` (e.g. `2001::1::2`).
   - *Fix*: The `::` compression symbol is ambiguous if repeated; validate that `s.count("::") <= 1`.
2. **`ValueError: invalid literal for int() with base 16`**:
   - *Cause*: A hextet containing non-hex characters or colon misplacement.
   - *Fix*: Strip non-hex characters and validate hextet length before parsing.
3. **`AssertionError: Single zero run must not compress`**:
   - *Cause*: Compressing a single zero (e.g. `2001:db8:0:1:...` into `2001:db8::1:...`).
   - *Fix*: RFC 5952 Section 4.2.2 strictly forbids compressing runs of only one all-zero hextet.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: IPv4-Mapped IPv6 Formatter**: Implement support for IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`), decoding the lower 32 bits into dotted-quad notation.
2. **Challenge 2: Subnet Range Calculator**: Add a `get_subnet_range(prefix_len)` method that returns the first address, last address, and total host capacity for any given CIDR prefix.
3. **Challenge 3: Reverse DNS Pointer Generator**: Write a method that formats the address into its reverse DNS `ip6.arpa` domain string (e.g. `b.a.7.5...1.0.0.2.ip6.arpa`).
