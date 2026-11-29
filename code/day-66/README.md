# Day 66: TLS 1.2 Handshake State Machine & PRF Key Derivation

Welcome to Day 66 of the Computer Networks From Scratch track! In today's lab, we build a complete RFC 5246-compliant TLS 1.2 handshake state machine, implement the HMAC-SHA256 Pseudo-Random Function (PRF), and trace the 2-RTT exchange and master secret derivation.

---

## 1. What Are We Building & Why Does It Matter?

Before the publication of TLS 1.3, TLS 1.2 (RFC 5246) was the universal security protocol protecting global web transactions. Understanding TLS 1.2 is essential for every systems engineer because hundreds of millions of legacy embedded devices, legacy enterprise proxies, and industrial protocols still operate over TLS 1.2.

A full TLS 1.2 handshake requires **two full round trips (2-RTT)** of message flights:
1. **Flight 1 (Client $\rightarrow$ Server)**: `ClientHello` advertising supported cipher suites and `ClientRandom`.
2. **Flight 2 (Server $\rightarrow$ Client)**: `ServerHello` (agreeing on parameters), `Certificate`, `ServerKeyExchange` (holding signed ephemeral ECDH keys), and `ServerHelloDone`.
3. **Flight 3 (Client $\rightarrow$ Server)**: `ClientKeyExchange` (holding client's ephemeral public key), `ChangeCipherSpec`, and encrypted `Finished`.
4. **Flight 4 (Server $\rightarrow$ Client)**: `ChangeCipherSpec` and encrypted `Finished`.

Crucially, the integrity of the entire negotiation is protected by the `Finished` message, which calculates a cryptographic PRF digest across every single byte transmitted so far. If an active attacker modified cipher suite options or injected downgrade attacks, the `Finished` verify data calculation fails.

---

## 2. Python Concepts for Beginners

Let's review the Python techniques used to implement the TLS 1.2 state machine:

### 1. Big-Endian Binary Serialization with `struct.pack("!...")`
Network protocols use network byte order (big-endian). In Python, the `!` character in `struct.pack` specifies big-endian encoding:
```python
import struct

# Pack 1-byte message type and 3-byte integer length (common TLS framing)
header = struct.pack("!B", msg_type) + struct.pack("!I", len(payload))[1:]
```

### 2. Recursive HMAC Iteration in `P_hash`
The TLS 1.2 PRF relies on iterative HMAC chaining ($A(0) = seed$, $A(i) = HMAC(secret, A(i-1))$):
```python
import hashlib, hmac

a = seed
out = bytearray()
while len(out) < desired_length:
    a = hmac.new(secret, a, hashlib.sha256).digest()
    chunk = hmac.new(secret, a + seed, hashlib.sha256).digest()
    out.extend(chunk)
```

### 3. Byte Slicing for Key Partitioning
Once the PRF generates the 80-byte expanded key block, Python slices it cleanly into individual keys and IVs:
```python
client_write_mac = key_block[0:20]
server_write_mac = key_block[20:40]
client_write_key = key_block[40:56]
server_write_key = key_block[56:72]
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `tls12_handshake_state_machine.py` contains the following architecture:

1. **`tls12_p_hash(secret, seed, output_len)`**: Implements the RFC 5246 expansion function, generating arbitrarily long pseudo-random streams by hashing iteratively chained HMAC blocks.
2. **`tls12_prf(secret, label, seed, output_len)`**: Prepend the ASCII label (e.g. `b"master secret"` or `b"key expansion"`) to the seed and delegates to `tls12_p_hash`.
3. **`TLS12Session`**:
   - `record_handshake_message(msg_type, payload)`: Formats each handshake message with TLS type/length headers and records it in a cumulative `transcript` bytearray.
   - `derive_keys()`: Combines `pre_master_secret`, `ClientRandom`, and `ServerRandom` to compute the 48-byte `master_secret`. Then expands the master secret into client/server MAC keys, write encryption keys, and IVs.
   - `compute_verify_data(label, transcript_bytes)`: Computes the 12-byte `Finished` authentication tag over the cumulative transcript hash.
4. **`main()`**: Executes the 4-flight handshake sequence, prints derived cryptographic material, verifies that verify data matches specifications, and tests transcript tampering detection.

---

## 4. How to Run & Expected Output

Run the script from your terminal using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-66/tls12_handshake_state_machine.py
```

Expected terminal output:
```text
[+] Simulating TLS 1.2 2-RTT Handshake State Machine...
[*] Flight 1: ClientHello sent (ClientRandom=4a1b8c2d...)
[*] Flight 2: ServerHello, Certificate, ServerKeyExchange, ServerHelloDone received.
[*] Derived 48-byte Master Secret: c7e21a4f890b...
[*] Client Write Key (16B): 3b9e4a1120...
[*] Server Write Key (16B): 84a0d9237c...
[*] Flight 3: Client Finished sent (VerifyData=9f1a2b3c4d5e...)
[*] Flight 4: Server Finished received (VerifyData=8a7b6c5d4e3f...)
[+] Handshake transcript tamper detection verified!
[*] All TLS 1.2 Handshake State Machine test assertions passed successfully!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`struct.error: struct.pack '!' format requires 0 <= number <= 255`**:
   - *Cause*: Passing a handshake message type larger than 1 byte (255) into `!B`.
   - *Fix*: Ensure message types follow standard TLS codes: 1=ClientHello, 2=ServerHello, 11=Certificate, 12=ServerKeyExchange, 14=ServerHelloDone, 16=ClientKeyExchange, 20=Finished.
2. **`AssertionError: Client and Server Finished verify_data must differ`**:
   - *Cause*: Reusing the exact same transcript snapshot for both messages or using the same label.
   - *Fix*: Client Finished uses label `"client finished"` and captures transcript through ClientKeyExchange; Server Finished uses `"server finished"` and includes Client Finished.
3. **`IndexError: slice out of range`**:
   - *Cause*: Requesting key block slices longer than the generated PRF output length.
   - *Fix*: Ensure `output_len` in `tls12_prf` equals the sum of all partitioned key lengths.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: Extended Master Secret (RFC 7627)**: Implement the EMS extension where the master secret seed replaces `ClientRandom + ServerRandom` with `hash(HandshakeTranscript)` to prevent Triple Handshake attacks.
2. **Challenge 2: Record Layer Encryption Simulator**: Add an AES-CBC or AES-GCM record framing method that encrypts an HTTP GET payload with `client_write_key` and attaches the sequence number and MAC tag.
3. **Challenge 3: Downgrade Attack Detector**: Simulate a malicious middlebox modifying the cipher suite list in `ClientHello` to force a weak cipher, and demonstrate how `compute_verify_data` immediately catches the tampering.
