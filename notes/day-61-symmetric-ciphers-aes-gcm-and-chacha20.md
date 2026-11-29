# Day 61: Symmetric Ciphers: AES-GCM and ChaCha20-Poly1305

Modern transport layer security relies on Authenticated Encryption with Associated Data (AEAD). Historically, cryptographic protocols attempted to combine separate primitives for confidentiality (encryption) and integrity/authenticity (MAC), leading to catastrophic implementation vulnerabilities such as padding oracle attacks and timing side-channels. AEAD ciphers unify privacy and authenticity into a single atomic cryptographic operation. This masterclass deconstructs the two premier AEAD algorithms powering the modern internet: AES-GCM (Galois/Counter Mode) and ChaCha20-Poly1305.

---

## 1. Architectural Principles of Authenticated Encryption (AEAD)

An AEAD cipher takes four primary inputs:
1. **Secret Key ($K$)**: 128-bit or 256-bit shared symmetric key.
2. **Initialization Vector / Nonce ($N$)**: A unique number used exactly once per key.
3. **Plaintext ($P$)**: Confidential application payload to be encrypted.
4. **Associated Data ($AD$)**: Unencrypted header data (such as packet sequence numbers or protocol version flags) whose authenticity must be cryptographically guaranteed alongside the ciphertext.

The AEAD primitive produces two outputs:
1. **Ciphertext ($C$)**: Encrypted payload having identical length to the plaintext.
2. **Authentication Tag ($T$)**: Fixed-size cryptographic tag (typically 128 bits / 16 bytes) verifying that neither $C$ nor $AD$ was tampered with in transit.

$$	ext{AEAD\_Encrypt}(K, N, P, AD) \longrightarrow (C, T)$$
$$	ext{AEAD\_Decrypt}(K, N, C, AD, T) \longrightarrow P \quad 	ext{or} \quad ot 	ext{ (Authentication Failure)}$$

If an adversary alters even a single bit of $C$ or $AD$, the decryption algorithm halts immediately, returning an authentication error ($ot$) without releasing any decrypted bytes.

---

## 2. AES-GCM: Hardware-Accelerated Galois/Counter Mode

AES-GCM pairs the Advanced Encryption Standard (AES) operating in Counter (CTR) mode with a high-throughput polynomial universal hash function named **GHASH**, evaluated over the binary Galois Field $\text{GF}(2^{128})$.

### The Encryption & Authentication Pipeline
1. **CTR Mode Keystream**: AES encrypts counter blocks initialized from the 96-bit Nonce concatenated with a 32-bit counter:
   $$Y_i = N \parallel 	ext{uint32}(i), \quad S_i = 	ext{AES}_K(Y_i)$$
   $$C_i = P_i \oplus S_i$$
2. **Galois Field Hash (GHASH)**: The authentication hash key $H$ is derived by encrypting a block of zeros:
   $$H = 	ext{AES}_K(0^{128})$$
3. **Tag Generation**: GHASH compresses $AD$, $C$, and length descriptors into a field element, which is encrypted with the initial counter block:
   $$T = 	ext{GHASH}_H(AD \parallel C \parallel 	ext{len}(AD) \parallel 	ext{len}(C)) \oplus 	ext{AES}_K(Y_0)$$

---

## 3. Kernel & Cryptographic C Struct: AES-GCM State Context

High-performance cryptographic engines (such as OpenSSL, BoringSSL, and kernel crypto API) manage AES-GCM state using aligned memory buffers:

```c
struct gcm_cipher_ctx {
    uint8_t  key[32];                  /* 256-bit symmetric encryption key */
    uint8_t  h_key[16];                /* 128-bit GHASH subkey H = AES_K(0) */
    uint8_t  nonce[12];                /* 96-bit initialization vector */
    uint32_t counter;                  /* 32-bit CTR block invocation counter */
    uint64_t aad_len;                  /* Accumulated bytes of Associated Data */
    uint64_t ciphertext_len;           /* Accumulated bytes of Ciphertext */
    uint8_t  ghash_state[16];          /* Current 128-bit GHASH accumulator */
    uint8_t  tag[16];                  /* Computed 128-bit authentication tag */
} __attribute__((aligned(16)));
```

### Alignment & Register Mechanics
- The entire context is aligned to 16-byte boundaries (`__attribute__((aligned(16)))`), enabling direct loading into 128-bit Intel SSE/AVX (`__m128i`) or ARM NEON registers.
- `h_key[16]` enables carry-less multiplication via dedicated CPU instructions (`PCLMULQDQ` on x86_64, `PMULL` on ARM64), evaluating GHASH in less than $0.5$ CPU cycles per byte.

---

## 4. Mathematical Foundations of $\text{GF}(2^{128})$ Galois Field Arithmetic

GHASH operates in the finite field $\text{GF}(2^{128})$ defined by the irreducible polynomial:

$$f(x) = x^{128} + x^7 + x^2 + x + 1$$

Elements in the field are 128-bit binary polynomials:
$$A(x) = \sum_{i=0}^{127} a_i x^i, \quad a_i \in \{0, 1\}$$

### Field Addition & Multiplication
1. **Addition**: Performed as bitwise XOR (zero carry):
   $$A(x) + B(x) = A(x) \oplus B(x)$$
2. **Multiplication**: Polynomial multiplication modulo $f(x)$:
   $$A(x) \cdot B(x) \pmod{f(x)}$$

### The GHASH Accumulator Equation
Given input blocks $X_1, X_2, \dots, X_m$, the GHASH function evaluates a Horner polynomial:

$$	ext{GHASH}_H(X_1, \dots, X_m) = \sum_{i=1}^{m} X_i \cdot H^{m - i + 1}$$

$$	ext{Step } k: \quad S_k = (S_{k-1} \oplus X_k) \cdot H \pmod{f(x)}$$

---

## 5. ChaCha20-Poly1305: Software-Optimized AEAD

While AES-GCM achieves astronomical speeds on servers with AES-NI instructions, low-power mobile devices, microcontrollers, and older hardware lack specialized silicon. On systems without AES-NI, software AES implementations are vulnerable to **cache-timing side-channel attacks** because S-box table lookups leak secret key bits via CPU L1 cache hits.

To resolve this, RFC 7539 standardized **ChaCha20-Poly1305**:
- Built exclusively from simple, constant-time operations: **Add, Rotate, XOR (ARX)**.
- Operates on a $4 	imes 4$ matrix of 32-bit words ($512$ bits of internal state).
- Paired with the **Poly1305** authenticator evaluated modulo the Mersenne prime $2^{130} - 5$.

### The ChaCha20 Quarter-Round Function
The fundamental permutation step takes four 32-bit state words $(a, b, c, d)$ and transforms them using cyclic rotations:

$$egin{aligned}
a &\leftarrow a + b, \quad d \leftarrow (d \oplus a) \lll 16 \
c &\leftarrow c + d, \quad b \leftarrow (b \oplus c) \lll 12 \
a &\leftarrow a + b, \quad d \leftarrow (d \oplus a) \lll 8 \
c &\leftarrow c + d, \quad b \leftarrow (b \oplus c) \lll 7
\end{aligned}$$

Every operation is strictly constant-time on every CPU architecture, making timing leaks mathematically impossible.

---

## 6. Compilable C Implementation: Constant-Time ChaCha20 Quarter-Round

Compile with: `gcc -O2 -Wall -Wextra chacha20_qr.c -o chacha20_qr`

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

/* Cyclic left-rotation macro */
#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

/* RFC 7539 ChaCha20 Quarter-Round Primitive */
static inline void quarter_round(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b; *d = ROTL32(*d ^ *a, 16);
    *c += *d; *b = ROTL32(*b ^ *c, 12);
    *a += *b; *d = ROTL32(*d ^ *a, 8);
    *c += *d; *b = ROTL32(*b ^ *c, 7);
}

int main(void) {
    /* Test vector from RFC 7539 Section 2.1.1 */
    uint32_t a = 0x11111111;
    uint32_t b = 0x01020304;
    uint32_t c = 0x9b8d6f43;
    uint32_t d = 0x01234567;

    printf("[ChaCha20] Initial State:
");
    printf("  a = 0x%08x, b = 0x%08x, c = 0x%08x, d = 0x%08x
", a, b, c, d);

    quarter_round(&a, &b, &c, &d);

    printf("[ChaCha20] State After Quarter-Round Permutation:
");
    printf("  a = 0x%08x, b = 0x%08x, c = 0x%08x, d = 0x%08x
", a, b, c, d);

    /* Verify against RFC standard expected output */
    if (a == 0xea2a92f4 && b == 0xcb1cf8ce && c == 0x4581472e && d == 0x5881c4bb) {
        printf("[SUCCESS] Quarter-round matches RFC 7539 specification perfectly!
");
        return EXIT_SUCCESS;
    } else {
        fprintf(stderr, "[FAIL] Test vector output mismatch!
");
        return EXIT_FAILURE;
    }
}
```

---

## 7. Production Post-Mortem: The Nonce Reuse Catastrophe in AES-GCM

In 2016, security researchers evaluated over 180,000 HTTPS servers and discovered that over 70,000 servers had generated identical Nonce values for multiple TLS connections using the same private session key.

### The Attack Mathematics: Complete Plaintext & Key Forgery
Suppose an attacker observes two ciphertexts $C_1, C_2$ encrypted under the same Key $K$ and same Nonce $N$:

$$C_1 = P_1 \oplus 	ext{AES}_K(Y), \quad C_2 = P_2 \oplus 	ext{AES}_K(Y)$$

1. **XOR Plaintext Leakage**: The attacker computes:
   $$C_1 \oplus C_2 = (P_1 \oplus 	ext{AES}_K(Y)) \oplus (P_2 \oplus 	ext{AES}_K(Y)) = P_1 \oplus P_2$$
   The keystream cancels out entirely. If $P_1$ is known (e.g. standard HTTP GET headers), $P_2$ is immediately recovered!
2. **GHASH Subkey Recovery**: Furthermore, subtracting the two tag equations eliminates the masked counter term:
   $$T_1 \oplus T_2 = 	ext{GHASH}_H(AD_1, C_1) \oplus 	ext{GHASH}_H(AD_2, C_2)$$
   This produces a polynomial equation in $H$ over $\text{GF}(2^{128})$. Factoring the polynomial reveals the secret hash key $H$!
3. **Universal Forgery**: With $H$ in hand, the attacker can forge arbitrary authenticated packets without knowing the AES master key.

### The Remediation
1. TLS 1.3 mandates deriving deterministic nonces XORed with 64-bit monotonically increasing sequence numbers.
2. Adopt XChaCha20-Poly1305 with 192-bit nonces, where random nonces have a collision probability of $2^{-96}$ (cryptographically impossible to collide by chance).
---

## 8. Nonce-Misuse Resistance: AES-GCM-SIV & Poly1305 Mathematical Clamping

Because accidental nonce reuse in standard GCM completely destroys confidentiality and integrity, RFC 8452 standardized **AES-GCM-SIV (Synthetic Initialization Vector)**:

### SIV Operational Mechanics
Unlike standard GCM, which generates the tag from the ciphertext, SIV generates a Synthetic IV by hashing the plaintext and associated data *first*:
$$V = 	ext{POLYVAL}_K(AD \parallel P)$$
$$C = 	ext{AES-CTR}_K(V, P), \quad T = V \oplus 	ext{Mask}$$

If an application accidentally reuses a nonce with different plaintexts, an attacker learns only whether $P_1 = P_2$; the keystream does not cancel out, and the authentication key remains cryptographically secure.

### Poly1305 Mathematical Clamping
In ChaCha20-Poly1305, the one-time authenticator key $R$ (16 bytes) must be **clamped** before evaluating the polynomial modulo $2^{130} - 5$:
```c
r[3]  &= 0x0f; r[7]  &= 0x0f; r[11] &= 0x0f; r[15] &= 0x0f;
r[4]  &= 0xfc; r[8]  &= 0xfc; r[12] &= 0xfc;
```
Clamping clears specific top and bottom bits of each 32-bit limb, preventing modular reduction carries from leaking into higher bits and ensuring constant-time 64-bit unsigned arithmetic on all CPU architectures.
