# Day 61: ChaCha20-Poly1305 AEAD Engine & Nonce Reuse Guard

Welcome to Day 61 of the Computer Networks From Scratch track! In today's lab, we will build a pure Python implementation of modern Authenticated Encryption with Associated Data (AEAD) using the ChaCha20 stream cipher and the Poly1305 message authentication code.

---

## 1. What Are We Building & Why Does It Matter?

In legacy cryptography, encryption and authentication were handled independently (e.g. Encrypt-then-MAC or MAC-then-Encrypt). Developers frequently introduced subtle timing flaws, padding oracle vulnerabilities, and integrity bypasses. 

Modern protocols like TLS 1.3, WireGuard, and SSH mandate AEAD (Authenticated Encryption with Associated Data). An AEAD cipher guarantees two vital properties simultaneously:
1. **Confidentiality**: Eavesdroppers cannot read the plaintext payload.
2. **Authenticity & Integrity**: An attacker cannot modify even a single bit of the ciphertext or unencrypted protocol headers (Associated Data) without causing decryption to fail immediately.

In this lab, we build an AEAD engine implementing ChaCha20 quarter-rounds, 64-byte keystream block expansion, Poly1305 MAC tag generation, constant-time authentication verification, and stateful nonce-reuse defense.

---

## 2. Python Concepts for Beginners

Before exploring the code, let's understand the core Python features used in this project:

### 1. 32-bit Integer Bitwise Rotation
Unlike languages like C, Python integers have arbitrary precision and do not automatically overflow at 32 bits. We implement bitwise left rotation (`rotl32`) using shifts and 32-bit masks:
```python
def _rotl32(v: int, c: int) -> int:
    # (v << c) shifts bits left; (v >> (32 - c)) brings top bits to the bottom
    return ((v << c) & 0xFFFFFFFF) | ((v & 0xFFFFFFFF) >> (32 - c))
```

### 2. Packing and Unpacking Binary Words with `struct`
The `struct` module translates Python numbers into native binary byte sequences:
```python
import struct

# Pack sixteen 32-bit little-endian unsigned integers into 64 bytes
state_bytes = struct.pack("<16I", *state_words)

# Unpack 32 raw bytes into eight 32-bit little-endian integers
key_words = struct.unpack("<8I", key_bytes)
```

### 3. Arbitrary-Precision Modular Arithmetic
Poly1305 requires arithmetic modulo the large prime $p = 2^{130} - 5$. In Python, `int` supports arbitrarily large numbers out of the box, making modular reduction clean and readable:
```python
p = (1 << 130) - 5
accumulator = ((accumulator + chunk_int) * r) % p
```

---

## 3. Step-by-Step Code Walkthrough

Our implementation in `aes_gcm_and_chacha20_aead_engine.py` consists of several coordinated functions and classes:

1. **`chacha20_quarter_round(a, b, c, d)`**: Implements the fundamental ARX (Addition-Rotation-XOR) operation. It modifies four state words through 4 additions modulo $2^{32}$, 4 bitwise XORs, and rotations by 16, 12, 8, and 7 bits.
2. **`chacha20_block(key, counter, nonce)`**: Initializes the $4 \times 4$ 32-bit matrix with constant magic strings, key words, block counter, and nonce. It executes 10 iterations (20 rounds) of alternating column and diagonal quarter-rounds, and adds the original initial state back to prevent inversion.
3. **`chacha20_crypt(key, counter, nonce, data)`**: Generates sequential 64-byte keystream blocks and XORs them with the plaintext or ciphertext.
4. **`poly1305_mac(key, msg)`**: Implements the Carter-Wegman polynomial authenticator. It clamps the multiplier key $r$, processes data in 16-byte polynomial blocks, and evaluates the Horner accumulator modulo $2^{130}-5$.
5. **`ChaCha20Poly1305Engine`**:
   - `encrypt(nonce, plaintext, associated_data)`: Validates that the nonce has never been used, derives the one-time Poly1305 key from counter 0, encrypts data starting from counter 1, binds associated data and lengths, and outputs the ciphertext and 16-byte tag.
   - `decrypt(nonce, ciphertext, tag, associated_data)`: Reconstructs the authentication payload, performs a constant-time accumulator check on the tag, raises an exception on tamper, and decrypts the payload.

---

## 4. How to Run & Expected Output

Run the script directly from your terminal using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-61/aes_gcm_and_chacha20_aead_engine.py
```

Expected terminal output:
```text
[+] Initializing ChaCha20-Poly1305 AEAD Engine...
[*] Ciphertext (54 bytes): 39682ad4e3dfcf35198421c4307efda0...
[*] Auth Tag   (16 bytes): c1e0bcfb300455799a70f3f20dcfb94d
[+] Decryption successful! Plaintext verified: GET /admin/vault HTTP/1.1
Host: internal.corp


[+] Tamper successfully caught: TAMPER DETECTED: Authentication tag verification failed!
[+] AAD tamper successfully caught: TAMPER DETECTED: Authentication tag verification failed!
[+] Nonce reuse attempt successfully rejected: CRITICAL FAULT: Nonce reuse detected for nonce: 000000000000000000000001!
[*] All ChaCha20-Poly1305 AEAD test assertions passed successfully!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: ChaCha20 key must be exactly 32 bytes`**:
   - *Cause*: Passing a string or improperly sized bytearray instead of a 32-byte `bytes` object.
   - *Fix*: Always encode strings to bytes and ensure length equals 32 using `key.encode("utf-8")[:32]`.
2. **`struct.error: unpack requires a buffer of 32 bytes`**:
   - *Cause*: Attempting to unpack an incorrect number of bytes for `<8I` (which requires exactly $8 \times 4 = 32$ bytes).
   - *Fix*: Verify the slice size before calling `struct.unpack`.
3. **`ValueError: TAMPER DETECTED`**:
   - *Cause*: Altering even a single bit in the ciphertext or associated data prior to calling `decrypt`.
   - *Fix*: This is expected behavior under cryptographic attack or corruption. Ensure transport channels preserve exact byte sequences.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: Counter Rollover Detector**: Modify `chacha20_crypt` to track the 32-bit block counter and raise an `OverflowError` if the counter attempts to exceed $2^{32} - 1$ (which would encrypt more than 256 GiB under one key/nonce pair).
2. **Challenge 2: Multi-Part Streaming AEAD**: Extend `ChaCha20Poly1305Engine` with an incremental chunk encryption method that splits large files into 64 KiB chunks, appending a 1-byte sequence flag to each chunk's associated data.
3. **Challenge 3: GHASH Polynomial Simulator**: Implement a basic Galois Field multiplier over $GF(2^{128})$ with reduction polynomial $x^{128} + x^7 + x^2 + x + 1$ to demonstrate how AES-GCM calculates its authentication tag.
