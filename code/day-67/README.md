# Day 67: TLS 1.3 1-RTT Handshake & HKDF Key Schedule Engine

Welcome to Day 67 of the Computer Networks From Scratch track! In today's lab, we design and construct a pure Python implementation of the modern RFC 8446 TLS 1.3 protocol, featuring the 1-RTT handshake, the HKDF cryptographic key schedule, and record layer padding security.

---

## 1. What Are We Building & Why Does It Matter?

TLS 1.3 represents the most significant redesign of Internet security transport in two decades. While TLS 1.2 required two round trips (2-RTT) before application data could flow, TLS 1.3 slashes connection latency in half by completing the cryptographic handshake in just **one round trip (1-RTT)**:

1. In `ClientHello`, the client proactively sends its ephemeral key shares (e.g. Curve25519) inside the `key_share` extension.
2. The server responds with its own `key_share` in `ServerHello`. At this exact instant, both parties independently compute the identical Diffie-Hellman shared secret!
3. All remaining server messages (`EncryptedExtensions`, `Certificate`, `CertificateVerify`, and `Finished`) are completely encrypted under the newly derived `server_handshake_traffic_secret`.
4. Eavesdroppers and middleboxes cannot see the server's X.509 certificate, defending against surveillance and censorship.
5. In the record layer, TLS 1.3 moves the true content type into the inner encrypted plaintext and permits variable-length padding, hiding message sizes and traffic patterns from packet inspection.

In this lab, we build an automated simulator executing the full RFC 8446 key schedule and record parsing pipeline.

---

## 2. Python Concepts for Beginners

Let's review the fundamental Python mechanisms utilized in today's implementation:

### 1. Constructing Byte Sequences with Prefixed Lengths
TLS 1.3 HKDF labels require 2-byte big-endian integers and 1-byte length prefixes for label and context strings:
```python
import struct

hkdf_label = bytearray()
hkdf_label.extend(struct.pack("!H", desired_length))  # 2-byte length
full_label = b"tls13 " + label
hkdf_label.append(len(full_label))                    # 1-byte label length
hkdf_label.extend(full_label)
```

### 2. Reverse Iteration for Padding Removal
In TLS 1.3, arbitrary numbers of null bytes (`0x00`) can pad the end of a record. We scan backwards from the end of the byte array using negative indices or decreasing offsets:
```python
offset = len(payload) - 1
while offset >= 0 and payload[offset] == 0:
    offset -= 1
# payload[offset] is the true ContentType!
content_type = payload[offset]
content = payload[:offset]
```

### 3. Progressive Key Schedule Stages
In Python dictionaries, we store derived secrets progressively as the handshake transitions between states (Early Secret $\rightarrow$ Handshake Secret $\rightarrow$ Master Secret).

---

## 3. Step-by-Step Code Walkthrough

Our lab script `tls13_1rtt_handshake_and_hkdf_engine.py` is structured into several modular routines:

1. **`hkdf_extract(salt, ikm)`**: Extracts a fixed-length pseudorandom key (PRK) from salt and input keying material using HMAC-SHA256.
2. **`hkdf_expand_label(secret, label, context, length)`**: Implements RFC 8446 Section 7.1 by building the `HkdfLabel` structure and expanding it to output keying material.
3. **`derive_secret(secret, label, transcript_hash)`**: Specializes label expansion by binding the running handshake transcript hash.
4. **`TLS13HandshakeEngine`**:
   - Manages client and server ephemeral key pairs.
   - Computes shared secret and drives the key schedule transitions.
   - Derives Handshake Traffic Keys (`client_hs_key`, `server_hs_key`) to encrypt the handshake flights.
   - Derives Application Traffic Keys (`client_app_key`, `server_app_key`) once the handshake completes.
   - Calculates `Finished` verification data via `finished_key`.
5. **`unpad_tls13_record(payload_with_padding)`**: Strips zero-padding, extracts the true inner content type, and isolates the application payload.
6. **`main()`**: Executes the 1-RTT flow, verifies all derived keys, tests record layer unpadding, and asserts tamper resistance.

---

## 4. How to Run & Expected Output

Run the script from your terminal using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-67/tls13_1rtt_handshake_and_hkdf_engine.py
```

Expected terminal output:
```text
[+] Simulating TLS 1.3 1-RTT Handshake and HKDF Schedule...
[*] ClientHello sent with X25519 key_share (32 bytes)
[*] ServerHello received with server key_share. Shared secret established!
[*] Server Handshake Key: 7a8b1c2d3e4f...
[*] Client Handshake Key: f4e3d2c1b0a9...
[*] Server Finished verified: 9b2a1c...
[*] Client Finished sent: 3e8f4a...
[*] Transitioned to Application Traffic Keys: ClientKey=a1b2c3d4...
[+] Record unpadding verified: ContentType=23, Extracted 44 bytes.
[+] Cryptographic tamper detection verified!
[*] All TLS 1.3 1-RTT Handshake & HKDF Engine assertions passed successfully!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: Invalid TLS 1.3 record: empty payload`**:
   - *Cause*: A record containing only `0x00` padding bytes without an inner content type byte.
   - *Fix*: Ensure at least one non-zero content type byte is appended prior to record padding.
2. **`AssertionError: Tampered transcript must fail Finished verify_data check`**:
   - *Cause*: Handshake transcript hash not being updated between message flights.
   - *Fix*: Call `record_message()` after transmitting each flight so the SHA-256 state reflects the exact wire bytes.
3. **`struct.error: 'H' format requires 0 <= number <= 65535`**:
   - *Cause*: Passing an output length exceeding 64 KiB into `hkdf_expand_label`.
   - *Fix*: Cryptographic key expansion lengths are typically 16 bytes (AES-128), 32 bytes (AES-256/ChaCha), or 12 bytes (IVs).

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: HelloRetryRequest (HRR) Simulator**: Implement a scenario where the client sends a `key_share` on an unaccepted curve (e.g. secp256r1) and the server sends `HelloRetryRequest` requesting X25519.
2. **Challenge 2: Traffic Key Update Protocol**: Implement the post-handshake `KeyUpdate` message that triggers ratcheting of application traffic keys using `derive_secret(app_key, b"traffic upd", b"")`.
3. **Challenge 3: Real AES-GCM Integration**: Integrate the `ChaCha20Poly1305Engine` from Day 61 to encrypt the server's certificate and certificate verify messages using `server_hs_key`.
