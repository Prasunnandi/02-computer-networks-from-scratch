# Day 63: X25519 ECDHE Key Exchange & Forward Secrecy Simulator

Welcome to Day 63 of the Computer Networks From Scratch track! In today's lab, we implement the state-of-the-art Curve25519 Montgomery ladder from scratch in pure Python, simulate an Elliptic Curve Diffie-Hellman Ephemeral (ECDHE) key exchange, derive session keys using the TLS 1.3 HKDF key schedule, and demonstrate Perfect Forward Secrecy (PFS).

---

## 1. What Are We Building & Why Does It Matter?

In legacy TLS 1.0–1.2 configurations, servers often used static RSA key transport: the client encrypted a pre-master secret using the server's public RSA key. If an intelligence agency or cybercriminal recorded all encrypted traffic and, years later, compromised the server's private key, they could retroactively decrypt every historical session ever recorded.

To eliminate this vulnerability, TLS 1.3 completely banishes static RSA key exchange and mandates **Ephemeral Diffie-Hellman (ECDHE)**. In ECDHE:
1. Both client and server generate temporary (ephemeral) keypairs for each connection.
2. They exchange only their public points over the untrusted network.
3. Both derive an identical shared secret using elliptic curve point multiplication.
4. Both immediately destroy their ephemeral private keys from memory.

Even if an attacker subsequently seizes the server's long-term identity keys, historical session traffic remains cryptographically unbreakable because the ephemeral private keys were discarded.

---

## 2. Python Concepts for Beginners

Let's review the mathematical and programming techniques used in our Montgomery ladder implementation:

### 1. Scalar Clamping via Bitwise Operators
RFC 7748 mandates scalar clamping to prevent small-subgroup attacks and timing leakage. In Python, we modify the raw 32-byte private key:
```python
k = bytearray(raw_private_bytes)
k[0] &= 248   # Clear lowest 3 bits (ensures multiple of 8, subgroup cofactor)
k[31] &= 127  # Clear bit 255
k[31] |= 64   # Set bit 254 (ensures constant execution length)
```

### 2. Fast Modular Inversion via Fermat's Little Theorem
In the prime field $\mathbb{F}_p$ where $p = 2^{255} - 19$, the multiplicative inverse $z^{-1} \pmod p$ equals $z^{p-2} \pmod p$. Python's built-in 3-argument `pow(base, exp, mod)` function computes this in $O(\log p)$ time:
```python
P = (1 << 255) - 19
# Computes (1 / z) mod P using modular exponentiation
z_inv = pow(z, P - 2, P)
```

### 3. Converting Integers to Little-Endian Bytes
Curve25519 specifies little-endian byte ordering. Python makes integer serialization explicit and straightforward:
```python
# Convert 32 bytes to Python integer
num = int.from_bytes(raw_bytes, byteorder="little")

# Convert integer back to 32 bytes
raw_bytes = num.to_bytes(32, byteorder="little")
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `ecdhe_x25519_key_exchange_simulator.py` contains the following components:

1. **`clamp_scalar(k_bytes)`**: Clears bits 0, 1, 2, and 255, and sets bit 254, guaranteeing that scalar multiplication avoids small-subgroup attacks.
2. **`x25519_ladder(k_bytes, u_bytes)`**: Implements the Montgomery ladder without requiring $Y$-coordinates. It maintains two points $(X_2, Z_2)$ and $(X_3, Z_3)$, performing differential addition and point doubling in 255 constant-time iterations. Finally, it computes $X_2 \cdot Z_2^{-1} \pmod P$.
3. **`generate_keypair()`**: Generates 32 random bytes for private scalar $k$ and multiplies it against the standard base point generator $u = 9$.
4. **`hkdf_extract` & `hkdf_expand`**: Implements RFC 5869 HMAC-based Extract-and-Expand Key Derivation Function.
5. **`TLS13KeySchedule`**: Implements the TLS 1.3 state transitions, deriving the Client Handshake Traffic Secret, Server Handshake Traffic Secret, 32-byte AES/ChaCha write keys, and 12-byte initialization vectors (IVs).
6. **`main()`**: Simulates client and server ephemeral key generation, exchanges public points, verifies shared secret equality, and analyzes forward secrecy.

---

## 4. How to Run & Expected Output

Run the lab script directly using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-63/ecdhe_x25519_key_exchange_simulator.py
```

Expected terminal output:
```text
[+] Simulating X25519 Elliptic Curve Diffie-Hellman Ephemeral (ECDHE)...
[*] Client Ephemeral Public Key: b429037c89ee492e85ab89d311...
[*] Server Ephemeral Public Key: e7128540c119e831ad78ffbc40...
[*] Client Shared Secret: c8a391f7c22934857b11d87e55...
[*] Server Shared Secret: c8a391f7c22934857b11d87e55...
[+] Mathematical Diffie-Hellman agreement verified successfully!
[*] Client Write Key (32B): d18b45645a27891...
[*] Client IV        (12B): 78ef3a9089bc213456781200
[*] Server Write Key (32B): a9e871239c4a856...
[*] Server IV        (12B): 192837465019283746501234
[+] Forward Secrecy Validated: Stealing long-term identity keys provides zero capability to decrypt past sessions.
[*] All X25519 ECDHE and TLS 1.3 Key Schedule test assertions passed!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: base is not invertible for the given modulus`**:
   - *Cause*: Attempting to invert $Z_2 = 0 \pmod P$ (occurs if an attacker sends an invalid low-order point or point at infinity).
   - *Fix*: Detect whether the computed shared secret is all zeroes and reject the connection.
2. **`OverflowError: int too large to convert to float`**:
   - *Cause*: Using standard `/` division instead of modular arithmetic (`% P` and `pow()`).
   - *Fix*: Always perform field operations using modular multiplication and modular inverse.
3. **`AssertionError: Both parties must arrive at identical shared secret`**:
   - *Cause*: Swapping scalar and base point arguments in `x25519_ladder`.
   - *Fix*: Ensure client computes `x25519_ladder(client_priv, server_pub)` and server computes `x25519_ladder(server_priv, client_pub)`.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: RFC 7748 Test Vector Validation**: Add an automated test against the official RFC 7748 Section 6.1 test vectors for X25519 scalar multiplication to verify bit-level precision.
2. **Challenge 2: Man-in-the-Middle (MITM) Interceptor**: Simulate an active attacker (Eve) sitting on the network wire who intercepts the client's public key, replaces it with Eve's public key, and observe how cryptographic certificate signatures prevent this attack.
3. **Challenge 3: Key Refresh / Renegotiation**: Implement a session key rotation method that periodically generates fresh ephemeral keys over an active TCP socket without interrupting user application traffic.
