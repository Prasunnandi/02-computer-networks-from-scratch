# Day 62: Hash Functions & HMAC Message Authentication

Cryptographic hash functions form the unshakeable bedrock of digital signatures, message integrity verification, key derivation functions (KDFs), and proof-of-work consensus systems. However, naive uses of cryptographic hashes for authentication (such as `hash(key || message)`) suffer from devastating mathematical vulnerabilities such as length extension attacks. This masterclass deconstructs the internal mechanics of the Merkle-Damgard hash construction, the SHA-256 compression engine, the Keccak sponge architecture (SHA-3), the mathematical necessity of HMAC (RFC 2104), and constant-time signature comparison.

---

## 1. Architectural Taxonomy of Cryptographic Hash Functions

A cryptographic hash function $H: \{0, 1\}^* \to \{0, 1\}^n$ compresses an arbitrary-length message $M$ into a fixed-size digest of $n$ bits. To be deemed cryptographically secure, $H$ must satisfy three distinct security properties:

1. **Pre-image Resistance (One-Wayness)**:
   Given a digest $h$, it is computationally infeasible to find any message $m$ such that $H(m) = h$.
   $$\text{Complexity: } \mathcal{O}(2^n)$$
2. **Second Pre-image Resistance (Weak Collision Resistance)**:
   Given an input $m_1$, it is computationally infeasible to find a distinct input $m_2 \neq m_1$ such that $H(m_1) = H(m_2)$.
   $$\text{Complexity: } \mathcal{O}(2^n)$$
3. **Collision Resistance (Strong Collision Resistance)**:
   It is computationally infeasible to find *any* pair of distinct messages $m_1 \neq m_2$ such that $H(m_1) = H(m_2)$.
   Due to the Birthday Paradox, finding collisions requires substantially less effort:
   $$\text{Complexity: } \mathcal{O}(2^{n/2})$$
   For SHA-256 ($n = 256$), collision resistance provides a $2^{128}$ operational security barrier.

---

## 2. The Merkle-Damgard Construction & SHA-256 Internals

MD5, SHA-1, and the SHA-2 family (SHA-256, SHA-512) utilize the **Merkle-Damgard** iterative structure:

```text
Message M -> [ Pad & Length Append ] -> Split into 512-bit blocks (M_1, M_2, ..., M_k)

 IV (256-bit) ---> [ Compression f ] ---> [ Compression f ] ---> ... ---> Final Digest
                          ^                       ^
                          |                       |
                         M_1                     M_2
```

### The SHA-256 Compression Round
SHA-256 operates on eight 32-bit working state variables $(a, b, c, d, e, f, g, h)$ initialized with fractional cube roots of the first 8 prime numbers.
For each 512-bit chunk, the algorithm expands the chunk into 64 message schedule words $W_0, \dots, W_{63}$ and executes 64 transformation rounds:

$$\begin{aligned}
T_1 &= h + \Sigma_1(e) + \text{Ch}(e, f, g) + K_t + W_t \\
T_2 &= \Sigma_0(a) + \text{Maj}(a, b, c) \\
h &= g, \quad g = f, \quad f = e, \quad e = d + T_1 \\
d = c, \quad c = b, \quad b = a, \quad a = T_1 + T_2
\end{aligned}$$

Where:
- $\text{Ch}(x, y, z) = (x \wedge y) \oplus (\neg x \wedge z)$
- $\text{Maj}(x, y, z) = (x \wedge y) \oplus (x \wedge z) \oplus (y \wedge z)$
- $\Sigma_0(x) = (x \ggg 2) \oplus (x \ggg 13) \oplus (x \ggg 22)$
- $\Sigma_1(x) = (x \ggg 6) \oplus (x \ggg 11) \oplus (x \ggg 25)$

---

## 3. Kernel & Cryptographic C Struct: HMAC & SHA-256 State

The Linux kernel cryptographic subsystem (`include/crypto/hash.h`) and OpenSSL define hash state contexts as follows:

```c
struct sha256_state {
    uint32_t state[8];                 /* Current 256-bit chaining hash digest */
    uint64_t count;                    /* Total bytes processed across stream */
    uint8_t  buf[64];                  /* 512-bit staging block buffer */
} __attribute__((aligned(8)));

struct hmac_ctx {
    struct sha256_state inner_hash;    /* Hash initialized with (Key ^ ipad) */
    struct sha256_state outer_hash;    /* Hash initialized with (Key ^ opad) */
    uint8_t  opad[64];                 /* Outer padding key block */
    uint8_t  digest[32];               /* Final 256-bit authentication tag */
} __attribute__((aligned(8)));
```

### Member Alignment & Buffer Allocation
- `buf[64]` stores incomplete 512-bit message blocks. When filled with 64 bytes, `sha256_transform()` processes the block and resets the buffer index.
- In `hmac_ctx`, precomputing `inner_hash` and `outer_hash` state vectors allows servers to verify thousands of request signatures per second without re-hashing the secret key on every transaction.

---

## 4. The Length Extension Vulnerability in Merkle-Damgard Hashes

Why can we NOT authenticate messages using a simple prefix hash:
$$\text{AuthTag} = H(K \parallel M)$$

### The Attack Vector
Because Merkle-Damgard is iterative, the final output digest $H(K \parallel M)$ is **identical to the internal chaining state vector** $(a, b, c, d, e, f, g, h)$ of the compression function after processing the final block!

An attacker who observes $M$ and $\text{AuthTag}$—even without knowing secret key $K$—can:
1. Initialize the compression function state directly with $\text{AuthTag}$.
2. Append arbitrary malicious payload extensions:
   $$M_{\text{forged}} = M \parallel \text{Padding} \parallel \text{MaliciousData}$$
3. Compute the valid cryptographic hash for $M_{\text{forged}}$:
   $$\text{AuthTag}_{\text{forged}} = f(\text{AuthTag}, \text{MaliciousData})$$

The server accepts $M_{\text{forged}}$ as authentic, allowing attackers to elevate permissions, forge admin commands, and tamper with signed web requests.

---

## 5. The HMAC Construction: Formal Security Proof

To neutralize length extension attacks permanently, RFC 2104 introduced **HMAC (Hash-based Message Authentication Code)**. HMAC employs a nested, dual-pass hashing structure with two fixed padding constants:
- **`ipad` (Inner Pad)**: Byte `0x36` repeated 64 times (0x363636...).
- **`opad` (Outer Pad)**: Byte `0x5C` repeated 64 times (0x5C5C5C...).

### The HMAC Formula
Given key $K$ (padded or hashed to block size $B = 64$ bytes) and message $M$:

$$\text{HMAC}(K, M) = H\Big( (K \oplus \text{opad}) \parallel H\big( (K \oplus \text{ipad}) \parallel M \big) \Big)$$

### Mathematical Proof Against Length Extension
Let $h_{\text{inner}} = H((K \oplus \text{ipad}) \parallel M)$.
The attacker who observes the final tag:
$$T = H((K \oplus \text{opad}) \parallel h_{\text{inner}})$$
Attempts to append data to the input. However:
1. The message $M$ is locked inside the *inner* hash. The inner hash digest $h_{\text{inner}}$ is never exposed on the wire.
2. The outer hash operates on $K \oplus \text{opad}$, which the attacker cannot forge because $K$ is unknown.
3. Appending data to the outer hash merely calculates $H(T \parallel \text{ext})$, which does NOT correspond to an authentic HMAC of any message!
4. The nested structure completely severs the Merkle-Damgard state extension chain.

---

## 6. Compilable C Implementation: Constant-Time Digest Comparator

A critical security flaw in authentication verification is using `strcmp()` or `memcmp()` to validate HMAC tags. Because `memcmp()` terminates on the first non-matching byte, attackers can deduce secret tags byte-by-byte using microsecond **timing side-channel attacks**.

The following implementation demonstrates a production-grade constant-time memory comparison.

Compile with: `gcc -O2 -Wall -Wextra constant_time_cmp.c -o constant_time_cmp`

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* Constant-Time Buffer Comparison (Resistant to Cache and Branch Timing Attacks) */
int crypto_verify_32(const uint8_t *a, const uint8_t *b) {
    uint8_t diff = 0;
    /* Unconditionally compare every single byte */
    for (size_t i = 0; i < 32; i++) {
        diff |= (a[i] ^ b[i]);
    }
    /* Returns 0 if identical, non-zero if different */
    return (int)diff;
}

int main(void) {
    uint8_t tag_valid[32] = {0xAA};
    uint8_t tag_candidate1[32] = {0xAA};
    uint8_t tag_candidate2[32] = {0xBB};

    /* Matching tags */
    if (crypto_verify_32(tag_valid, tag_candidate1) == 0) {
        printf("[PASS] Identical tags verified in constant time.
");
    } else {
        printf("[FAIL] Matching tags reported as different!
");
    }

    /* Mismatched tags */
    if (crypto_verify_32(tag_valid, tag_candidate2) != 0) {
        printf("[PASS] Mismatched tags correctly rejected in constant time.
");
    } else {
        printf("[FAIL] Mismatched tags falsely accepted!
");
    }

    return EXIT_SUCCESS;
}
```

---

## 7. Production Post-Mortem: The Flickr API Signature Forgery Vulnerability

In 2009, security researchers audited the REST API authentication protocol of Flickr.

### The Vulnerability Architecture
Flickr authenticated API requests by calculating an MD5 hash across the shared secret key concatenated with parameter key-value pairs:
$$\text{api\_sig} = \text{MD5}(\text{api\_secret} \parallel \text{"api\_key=123"} \parallel \text{"method=read"})$$

### The Length Extension Exploit
1. An attacker generated an unprivileged read-only API request and obtained the corresponding `api_sig`.
2. Using the standard Merkle-Damgard length extension algorithm, the attacker took the MD5 digest, loaded it as the internal state of the MD5 compressor, and appended:
   $$\text{Padding} \parallel \text{"&perms=admin&action=delete\_all"}$$
3. The resulting forged signature was mathematically valid according to Flickr's backend server!
4. The attacker attained complete administrative control over victim accounts without knowing Flickr's `api_secret`.

### Remediation
Flickr completely deprecated prefix hashing, migrating all API endpoints to industry-standard HMAC-SHA256 and OAuth 2.0.
---

## 8. The Keccak Sponge Construction (SHA-3)

To diversify cryptography away from the Merkle-Damgard architecture shared by MD5, SHA-1, and SHA-2, NIST standardized **SHA-3 (Keccak)** in FIPS 202.

### Sponge Architecture: Absorbing and Squeezing
Keccak operates on a fixed 1600-bit state ($b = r + c$) structured as a $5 	imes 5$ matrix of 64-bit words:
- **Bitrate ($r$)**: Bandwidth of data absorbed per round ($r = 1088$ bits for SHA3-256).
- **Capacity ($c$)**: Security buffer guaranteeing security level $c/2$ ($c = 512$ bits for SHA3-256).

```text
Message M -> [ Pad into r-bit blocks M_0, M_1 ... ]

State (1600b) -> [ XOR M_0 ] -> [ Permutation f ] -> [ XOR M_1 ] -> [ Permutation f ] ---> [ Squeeze Digest ]
                 |<-- r -->|                         |<-- r -->|
                 |<------- c ------->|               |<------- c ------->|
                 (Absorbing Phase)                                                    (Squeezing Phase)
```

### Immunity to Length Extension
Because the capacity $c = 512$ bits is never exposed to the output during the squeezing phase, an attacker observing a 256-bit SHA-3 digest has zero knowledge of the remaining 1344 bits of internal state! Consequently, **SHA-3 is mathematically immune to length extension attacks**, allowing keyed prefix constructions (`SHA3(Key || Message)`) to function as secure MACs without HMAC padding.
