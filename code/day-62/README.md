# Day 62: HMAC-SHA256 Message Authenticator & Timing Attack Guard

Welcome to Day 62 of the Computer Networks From Scratch track! In today's lab, we construct an RFC 2104-compliant Hash-based Message Authentication Code (HMAC) engine using SHA-256, build a constant-time comparison validator to protect against timing attacks, and implement an enterprise API request signer.

---

## 1. What Are We Building & Why Does It Matter?

Cryptographic hash functions like SHA-256 compress arbitrary data into a fixed-size digest. However, hashes alone cannot verify authenticity or sender identity because anyone can compute the hash of any message.

A naive attempt to authenticate messages is secret prefixing: $H(secret \parallel message)$. But Merkle-Damgard hash constructions (such as MD5, SHA-1, and SHA-256) are fundamentally vulnerable to **Length Extension Attacks**: an adversary who intercepts $H(secret \parallel message)$ can append arbitrary commands to the message and compute the valid hash for the extended data without ever discovering the secret!

To solve this, RFC 2104 defines HMAC:
$$HMAC(K, m) = H\Big((K' \oplus opad) \;\parallel\; H((K' \oplus ipad) \;\parallel\; m)\Big)$$
Because the outer hash encrypts/digests the inner hash result, length extension is mathematically impossible. Furthermore, when checking signatures, naive string comparison (`==`) leaks secret bytes through timing side channels. In this lab, we build an end-to-end HMAC engine with constant-time verification.

---

## 2. Python Concepts for Beginners

Before inspecting the source code, let's review the fundamental Python patterns used in this lab:

### 1. XOR Byte Manipulation with Generator Expressions
To XOR every byte of the key with padding bytes (`0x36` for inner padding, `0x5C` for outer padding), we use generator expressions inside the `bytes()` constructor:
```python
# Inner pad: XOR each byte of the 64-byte key with 0x36
ipad = bytes((b ^ 0x36) for b in key)

# Outer pad: XOR each byte of the 64-byte key with 0x5C
opad = bytes((b ^ 0x5C) for b in key)
```

### 2. Right-Padding Bytes with `ljust()`
If a secret key is shorter than the cipher's block size (64 bytes for SHA-256), RFC 2104 requires padding the key with zeroes on the right:
```python
# Pad key to 64 bytes with null bytes (0x00)
key = key.ljust(64, b"\x00")
```

### 3. Constant-Time Accumulators
Python's standard string comparison (`a == b`) aborts on the first mismatched byte, taking less time when the first byte fails than when the last byte fails. A constant-time check iterates across all bytes regardless of mismatches:
```python
def constant_time_compare(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for byte_a, byte_b in zip(a, b):
        diff |= (byte_a ^ byte_b)
    return diff == 0
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `hmac_sha256_authenticator_and_timing_guard.py` is organized into the following functional units:

1. **`custom_hmac_sha256(key, msg)`**:
   - Takes arbitrary key and message byte strings.
   - If `len(key) > 64`, hashes it down to 32 bytes with SHA-256. If `len(key) < 64`, pads with zeroes to 64 bytes.
   - Computes `ipad` ($K \oplus 0x36$) and `opad` ($K \oplus 0x5C$).
   - Calculates the inner digest $H(ipad \parallel msg)$ and feeds it into the outer digest $H(opad \parallel inner\_digest)$.
2. **`constant_time_compare(a, b)`**:
   - Compares two byte sequences without branching early, eliminating timing variance that remote attackers could use to recover signatures byte-by-byte.
3. **`naive_vulnerable_compare(a, b)`**:
   - Demonstrates the vulnerability of early-abort comparisons by returning the exact cycle cost of the loop.
4. **`ApiRequestAuthenticator`**:
   - Implements canonical HTTP request signing: concatenates HTTP method, URL path, timestamp, and body.
   - Rejects requests whose timestamp deviates from current server time by more than `max_clock_skew_seconds` (replay prevention).
   - Validates signatures using constant-time verification.

---

## 4. How to Run & Expected Output

Execute the script from your command prompt or terminal:

```bash
python 02-computer-networks-from-scratch/code/day-62/hmac_sha256_authenticator_and_timing_guard.py
```

Expected terminal output:
```text
[+] Testing RFC 2104 HMAC-SHA256 Implementation against Standard Library...
[*] HMAC-SHA256 (32 bytes): b67265ebcfbb2d043d9a9cb84f932f91fa8b5321f64483d73507119299b9cfcd
[+] Constant-time comparison verified for match and mismatch cases.
[*] Naive compare leak: Early abort=1 cycles, Late abort=32 cycles (32x difference)
[*] Generated API Signature: a5e3c81121...
[+] Valid API request verified successfully.
[+] Replay attack caught: REQUEST EXPIRED: Clock skew (500s) exceeds threshold.
[+] Tampered payload successfully rejected.
[*] All HMAC-SHA256 and timing guard test assertions passed successfully!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`TypeError: string argument without an encoding`**:
   - *Cause*: Attempting to pass Python strings (`str`) directly into `hashlib` or bitwise operators without converting to `bytes`.
   - *Fix*: Always encode strings using `.encode("utf-8")`.
2. **`ValueError: non-hexadecimal number found in fromhex()`**:
   - *Cause*: Passing an invalid hexadecimal string containing spaces or non-hex characters to `bytes.fromhex()`.
   - *Fix*: Sanitize user input with `.strip()` and validate hex string length.
3. **`AssertionError: Custom HMAC must match RFC 2104`**:
   - *Cause*: Incorrect block size (e.g. using 128 bytes instead of 64 bytes for SHA-256) or incorrect padding values.
   - *Fix*: Verify that $B = 64$, $ipad = 0x36$, and $opad = 0x5C$.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: HMAC-SHA512 Extension**: Extend `custom_hmac_sha256` to support SHA-512, which uses a 128-byte block size ($B = 128$) instead of 64 bytes.
2. **Challenge 2: Nonce-Based Replay Protection**: Modify `ApiRequestAuthenticator` to record unique random UUID nonces in an in-memory set with a sliding expiration window so that even within the clock-skew allowance, identical requests cannot be submitted twice.
3. **Challenge 3: Statistical Timing Attack Simulator**: Write a test harness that runs `naive_vulnerable_compare` 10,000 times against candidate byte guesses, records `time.perf_counter_ns()`, and graphs how timing variations can leak correct candidate characters.
