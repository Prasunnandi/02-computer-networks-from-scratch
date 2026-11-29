# Day 63: Diffie-Hellman Key Exchange and ECDHE

Prior to the discovery of public-key cryptography, establishing a shared secret key between two parties required either physical courier handoff or pre-shared symmetric keys. In 1976, Whitfield Diffie and Martin Hellman revolutionized computing by inventing the Diffie-Hellman key exchange protocol. Today, modern transport security relies on **Elliptic Curve Diffie-Hellman Ephemeral (ECDHE)** over Curve25519 and NIST P-256 to establish encrypted TLS sessions with mathematical **Forward Secrecy**. This masterclass examines finite field Diffie-Hellman, elliptic curve group laws, ephemeral key generation, and the discrete logarithm problem.

---

## 1. Classical Finite Field Diffie-Hellman (FFDH)

The classical Diffie-Hellman protocol operates over the multiplicative group of integers modulo a large safe prime $p$, with primitive root generator $g$.

```text
Alice (Private: a)                              Bob (Private: b)
      |                                                |
      | 1. Compute Public A = g^a mod p                |
      |------------------ Public A ------------------->|
      |                                                | 2. Compute Public B = g^b mod p
      |<----------------- Public B --------------------|
      |                                                |
      | 3. Compute Secret S = B^a mod p                | 4. Compute Secret S = A^b mod p
      v                                                v
             Both Alice and Bob possess identical Secret S = g^(ab) mod p!
```

### The Mathematical Invariant
Because modular exponentiation is associative under multiplication:
$$S = (g^b)^a \equiv g^{ba} \equiv g^{ab} \equiv (g^a)^b \equiv S \pmod{p}$$

### The Computational Diffie-Hellman (CDH) Assumption
An eavesdropper (Eve) on the wire observes only $g, p, A = g^a \pmod{p},$ and $B = g^b \pmod{p}$.
To compute $S = g^{ab} \pmod{p}$, Eve must solve the **Discrete Logarithm Problem (DLP)**:
$$	ext{Find } a 	ext{ given } g^a \pmod{p}$$
For sufficiently large primes ($p \ge 2048	ext{ bits}$), solving the DLP using the General Number Field Sieve (GNFS) requires astronomical computational energy:
$$\mathcal{O}\left( \exp\left( \left(\sqrt[3]{rac{64}{9}} + o(1)
ight) (\ln p)^{1/3} (\ln \ln p)^{2/3} 
ight) 
ight)$$

---

## 2. Elliptic Curve Cryptography: Curve25519 & X25519

While finite field Diffie-Hellman requires 2048 to 4096-bit primes to remain secure, **Elliptic Curve Diffie-Hellman (ECDH)** achieves identical security with 256-bit keys, drastically reducing network packet size and TLS handshake latency.

### The Montgomery Curve: Curve25519
Introduced by Daniel J. Bernstein, Curve25519 operates over the prime field $\mathbb{F}_{2^{255} - 19}$ defined by the Montgomery curve equation:

$$y^2 = x^3 + 486662 x^2 + x$$

### The Elliptic Curve Discrete Logarithm Problem (ECDLP)
1. Alice selects private scalar $a \in [1, 2^{256} - 1]$ and computes public point $A = a \cdot G$.
2. Bob selects private scalar $b \in [1, 2^{256} - 1]$ and computes public point $B = b \cdot G$.
3. They exchange public points $A$ and $B$.
4. Shared point $K = a \cdot B = a \cdot (b \cdot G) = b \cdot (a \cdot G) = b \cdot A$.
5. The $x$-coordinate of point $K$ serves as the shared secret master key.

The best-known algorithm to solve the ECDLP (Pollard's rho) runs in exponential time:
$$\mathcal{O}\left( \sqrt{rac{\pi \cdot n}{2}} 
ight) pprox 2^{128} 	ext{ operations for Curve25519}$$

---

## 3. Kernel & Cryptographic C Struct: ECDHE Key Pair Context

Cryptographic frameworks encapsulate ECDHE state via structured scalar buffers:

```c
struct ecdhe_key_context {
    uint8_t  private_scalar[32];       /* 256-bit random private key 'a' */
    uint8_t  public_point[32];         /* 256-bit encoded public key 'A = a*G' */
    uint8_t  peer_public_point[32];    /* 256-bit received peer public key 'B' */
    uint8_t  shared_secret[32];        /* 256-bit computed ECDHE secret 'S = a*B' */
    uint16_t curve_id;                 /* 0x001D for X25519, 0x0017 for secp256r1 */
    uint8_t  is_ephemeral:1;           /* 1 if destroyed immediately after handshake */
    uint8_t  reserved:7;               /* Alignment padding */
} __attribute__((aligned(8)));
```

### Alignment Breakdown
- `private_scalar[32]` and `public_point[32]` hold exactly 256 bits, fitting into AVX-256 registers.
- `is_ephemeral` bitfield marks that the private key must be sanitized with `explicit_bzero()` immediately after the TLS session key is derived.

---

## 4. The Critical Necessity of Forward Secrecy

Why does modern transport security mandate **Ephemeral** Diffie-Hellman (ECDHE) over static RSA key exchange?

### The Static RSA Vulnerability
In legacy TLS 1.0 through 1.2 RSA handshakes:
1. The client generates a random Pre-Master Secret, encrypts it using the server's public RSA certificate key, and transmits it over the wire.
2. The server decrypts the payload with its private RSA key.
3. **The Catastrophic Failure**: If an intelligence agency or attacker records the encrypted internet traffic today, and 5 years later steals the server's private RSA key, **they can retroactively decrypt all recorded historical communications!**

### The Forward Secrecy Guarantee
In **ECDHE (Ephemeral Diffie-Hellman)**:
1. The server generates a unique, single-use key pair $(a_i, A_i)$ for each individual TLS connection.
2. The server signs $A_i$ with its long-term identity key to prevent Man-in-the-Middle (MitM) attacks.
3. Once the shared secret $S$ is established, Alice and Bob **delete $a_i$ and $b_i$ from memory**.
4. Even if an adversary compromises the server's long-term certificate in the future, the ephemeral private keys $a_i$ no longer exist anywhere on Earth. Historical traffic remains permanently uncrackable!

---

## 5. Compilable C Implementation: Simulated Finite Field Diffie-Hellman

Compile with: `gcc -O2 -Wall -Wextra diffie_hellman_sim.c -o diffie_hellman_sim`

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

/* Modular exponentiation: computes (base^exp) % mod */
uint64_t mod_exp(uint64_t base, uint64_t exp, uint64_t mod) {
    uint64_t result = 1;
    base = base % mod;
    while (exp > 0) {
        if (exp & 1) {
            result = (result * base) % mod;
        }
        base = (base * base) % mod;
        exp >>= 1;
    }
    return result;
}

int main(void) {
    /* Educational small prime and generator */
    const uint64_t prime_p = 4294967311ULL; /* 32-bit prime */
    const uint64_t generator_g = 5;

    /* Alice generates private key a */
    const uint64_t alice_private_a = 123456789ULL;
    uint64_t alice_public_A = mod_exp(generator_g, alice_private_a, prime_p);

    /* Bob generates private key b */
    const uint64_t bob_private_b = 987654321ULL;
    uint64_t bob_public_B = mod_exp(generator_g, bob_private_b, prime_p);

    printf("=== Diffie-Hellman Key Exchange Demonstration ===
");
    printf("Public Domain Parameters: Prime p = %llu, Generator g = %llu
", prime_p, generator_g);
    printf("Alice Public Key A = %llu
", alice_public_A);
    printf("Bob   Public Key B = %llu
", bob_public_B);

    /* Alice computes secret using Bob's public key */
    uint64_t alice_secret = mod_exp(bob_public_B, alice_private_a, prime_p);

    /* Bob computes secret using Alice's public key */
    uint64_t bob_secret = mod_exp(alice_public_A, bob_private_b, prime_p);

    printf("
Shared Secret Established:
");
    printf("  Alice Computed: %llu
", alice_secret);
    printf("  Bob   Computed: %llu
", bob_secret);

    if (alice_secret == bob_secret) {
        printf("[SUCCESS] Both parties arrived at identical shared secret!
");
        return EXIT_SUCCESS;
    } else {
        fprintf(stderr, "[FAIL] Key exchange desynchronized!
");
        return EXIT_FAILURE;
    }
}
```

---

## 6. Production Post-Mortem: The Logjam 512-bit DH Downgrade Attack

In May 2015, a consortium of computer scientists published the **Logjam Attack** (CVE-2015-4000).

### The Attack Mechanism
1. In the 1990s, US cryptography export regulations restricted servers from exporting ciphers stronger than 512 bits (known as `DHE-EXPORT`).
2. Although modern clients supported 2048-bit Diffie-Hellman, servers retained legacy support for 512-bit export groups.
3. A Man-in-the-Middle network attacker intercepted the TLS `ClientHello` and modified the cipher suite list to request `DHE-EXPORT`.
4. Over $82\%$ of vulnerable web servers utilized a single, shared, hardcoded 512-bit prime group ($p_{512}$) from Apache.
5. The attackers precomputed Discrete Logarithm lookup tables for that single prime using the Number Field Sieve (NFS), allowing them to crack the 512-bit ephemeral key in under $90$ seconds in real-time, decrypting the TLS session.

### The Engineering Response
1. The IETF and major browsers completely banned Diffie-Hellman primes under 2048 bits.
2. TLS 1.3 completely eradicated export ciphers and finite field DH renegotiation, standardizing exclusively on secure elliptic curve groups (X25519 and secp256r1).
---

## 7. Montgomery Ladder & Constant-Time Point Multiplication

On Curve25519, computing scalar multiplication $Q = k \cdot P$ is executed using the **Montgomery Ladder** (RFC 7748).

### The Montgomery Invariant
Instead of tracking both $(x, y)$ coordinates in affine space, the Montgomery ladder tracks only the **$x$-coordinate** represented in projective coordinates $(X : Z)$, where $x = X / Z$:

$$	ext{Differential Addition: } X_{m+n} = Z_{m-n} \cdot \left( (X_m - Z_m)(X_n + Z_n) + (X_m + Z_m)(X_n - Z_n) ight)^2$$
$$	ext{Point Doubling: } 4 X_n Z_n = (X_n + Z_n)^2 - (X_n - Z_n)^2$$

### Constant-Time Execution
For every bit of scalar $k$ from bit 254 down to bit 0:
1. The algorithm executes exactly one conditional swap (`cswap`), one differential addition, and one point doubling.
2. The sequence of CPU instructions executed is completely independent of whether bit $k_i$ is 0 or 1!
3. Cache-timing probes, power-analysis (DPA), and electromagnetic radiation analysis cannot extract private scalar bits from the CPU.

### Curve25519 Scalar Clamping
Before point multiplication, the private 32-byte key is clamped:
```c
key[0] &= 248;           /* Clear lower 3 bits (clears small subgroup cofactor 8) */
key[31] &= 127;          /* Clear highest bit (ensures scalar fits in field) */
key[31] |= 64;           /* Set second highest bit (prevents early termination) */
```
Clamping guarantees that the private key is a multiple of 8, neutralizing small-subgroup attacks and ensuring constant loop bounds.
