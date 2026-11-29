# Day 64: Public Key Infrastructure & X.509 Certificates

Establishing an encrypted channel via Diffie-Hellman guarantees privacy against passive eavesdroppers, but provides zero defense against active Man-in-the-Middle (MitM) adversaries. If an attacker intercepts the handshake and substitutes their own public key, both parties encrypt communications directly to the attacker. **Public Key Infrastructure (PKI)** and the **ITU-T X.509** standard solve this by binding a cryptographic public key to a verified domain name or organization through a hierarchical chain of digital signatures. This masterclass deconstructs ASN.1 DER encoding, X.509 certificate parsing, certificate authority hierarchies, and cryptographic chain validation.

---

## 1. Architectural Hierarchy of Public Key Infrastructure

PKI operates as a hierarchical chain of trust:

```text
[ Root Certificate Authority (CA) ]  <--- Embedded directly in OS / Browser Trust Store
                 | (Signs with Root Private Key)
                 v
   [ Intermediate CA (Issuing CA) ]   <--- Protects Root CA in cold offline storage
                 | (Signs with Intermediate Key)
                 v
      [ End-Entity / Leaf Cert ]      <--- Presented by web server (e.g. *.example.com)
```

### The Trust Anchor Paradigm
- **Root CA**: Self-signed certificate whose public key is hardcoded directly into the operating system trust store (e.g. `/etc/ssl/certs/ca-certificates.crt` on Linux, Apple Keychain, Windows Root Certificate Store).
- **Intermediate CA**: Root CAs never sign end-entity web certificates directly. Instead, Root CAs sign intermediate CAs, and the root private key is locked in an offline, air-gapped Hardware Security Module (HSM). If an intermediate CA is compromised, it can be revoked without updating billions of end-user operating systems.
- **Leaf Certificate**: The certificate deployed on the web server, valid for domain names specified in the Subject Alternative Name (SAN) extension.

---

## 2. ASN.1 & DER Binary Encoding Format

X.509 certificates are defined using **Abstract Syntax Notation One (ASN.1)** and serialized into binary using **Distinguished Encoding Rules (DER)**. When displayed as ASCII text, the DER bytes are encoded in Base64 and wrapped between PEM header boundaries (`-----BEGIN CERTIFICATE-----`).

### The TLV (Type-Length-Value) Triplet
Every object in DER is serialized as three contiguous fields:
1. **Tag / Type (1 byte)**: Indicates data type (`0x30` = SEQUENCE, `0x02` = INTEGER, `0x03` = BIT STRING, `0x06` = OBJECT IDENTIFIER, `0x13` = PrintableString, `0x17` = UTCTime).
2. **Length (Variable bytes)**: Byte length of the subsequent payload.
3. **Value (N bytes)**: Raw binary content.

```text
Hex Offset:   Tag   Length   Interpretation
--------------------------------------------------------------
0000:         30    82 04 2A SEQUENCE (Total Cert Size: 1066 bytes)
0004:         30    82 03 92   SEQUENCE (TBSCertificate)
0008:         A0    03           [0] Explicit Context (Version: v3)
000B:         02    01 02          INTEGER (Version = 2 -> v3)
000E:         02    10 ...         INTEGER (Serial Number: 16 bytes)
```

---

## 3. Kernel & Cryptographic C Struct: X.509 Certificate Descriptor

Cryptographic libraries parse X.509 DER certificates into in-memory structures:

```c
struct x509_certificate_descriptor {
    uint32_t version;                  /* X.509 version (typically 3) */
    uint8_t  serial_number[20];        /* Unique CA serial number */
    uint8_t  issuer_hash[32];          /* SHA-256 hash of Issuer Distinguished Name */
    uint8_t  subject_hash[32];         /* SHA-256 hash of Subject Distinguished Name */
    uint64_t not_before_epoch;         /* Validity start time (UNIX epoch) */
    uint64_t not_after_epoch;          /* Validity expiration time (UNIX epoch) */
    uint8_t  public_key_type;          /* 1 = RSA, 2 = ECDSA (secp256r1), 3 = Ed25519 */
    uint8_t  public_key[256];          /* Raw public key buffer */
    uint16_t san_count;                /* Number of Subject Alternative Names */
    uint8_t  is_ca:1;                  /* Basic Constraints: cA = TRUE */
    uint8_t  path_len_constraint:7;    /* Maximum subordinate CA depth */
    uint8_t  key_usage_flags;          /* DigitalSignature, KeyEncipherment, CertSign */
} __attribute__((aligned(8)));
```

---

## 4. Mathematical Path Validation & Signature Verification

To accept an incoming TLS connection as authentic, the client must validate the certificate path:
$$C_{	ext{leaf}} 	o C_{	ext{intermediate}} 	o C_{	ext{root}}$$

### The Verification Equations
For each link in the chain $C_i$ signed by issuer $C_{i+1}$:
1. **Temporal Validity Check**:
   $$T_{	ext{not\_before}} \le T_{	ext{current\_time}} \le T_{	ext{not\_after}}$$
2. **Name Chaining Check**:
   $$	ext{SubjectDN}(C_{i+1}) \equiv 	ext{IssuerDN}(C_i)$$
3. **Cryptographic Signature Verification**:
   Let $	ext{TBS}_i$ be the raw byte buffer of the "To-Be-Signed" portion of certificate $C_i$.
   Let $\sigma_i$ be the signature extracted from $C_i$.
   The client verifies that:
   $$	ext{Verify}_{	ext{PubKey}(C_{i+1})}(	ext{Hash}(	ext{TBS}_i), \; \sigma_i) = 	ext{VALID}$$
4. **Basic Constraints Validation**:
   If $C_{i+1}$ is an intermediate issuer, its `BasicConstraints` extension MUST have:
   $$	ext{is\_ca} = 	ext{True}$$
   And the current chain depth must not exceed $	ext{path\_len\_constraint}$.

---

## 5. Compilable C Implementation: ASN.1 DER Length Decoder

Compile with: `gcc -O2 -Wall -Wextra asn1_len_decoder.c -o asn1_len_decoder`

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

/* Decodes variable-length ASN.1 DER length field (RFC 5280) */
int decode_der_length(const uint8_t *buf, size_t max_len, size_t *out_len, size_t *bytes_consumed) {
    if (max_len == 0) return -1;

    uint8_t first_byte = buf[0];

    if ((first_byte & 0x80) == 0) {
        /* Short form: length is stored directly in 7 bits (0..127) */
        *out_len = (size_t)first_byte;
        *bytes_consumed = 1;
        return 0;
    }

    /* Long form: lower 7 bits indicate number of following length octets */
    size_t num_octets = first_byte & 0x7F;
    if (num_octets == 0 || num_octets > sizeof(size_t) || 1 + num_octets > max_len) {
        return -1; /* Malformed or unsupported length */
    }

    size_t length = 0;
    for (size_t i = 0; i < num_octets; i++) {
        length = (length << 8) | buf[1 + i];
    }

    *out_len = length;
    *bytes_consumed = 1 + num_octets;
    return 0;
}

int main(void) {
    /* Test Vector 1: Short-form length 64 bytes (0x40) */
    uint8_t der_short[] = {0x40};
    size_t len1, consumed1;
    decode_der_length(der_short, sizeof(der_short), &len1, &consumed1);
    printf("[DER Short] Length = %zu bytes (Consumed: %zu bytes)
", len1, consumed1);

    /* Test Vector 2: Long-form length 1024 bytes (0x82, 0x04, 0x00) */
    uint8_t der_long[] = {0x82, 0x04, 0x00};
    size_t len2, consumed2;
    decode_der_length(der_long, sizeof(der_long), &len2, &consumed2);
    printf("[DER Long]  Length = %zu bytes (Consumed: %zu bytes)
", len2, consumed2);

    if (len1 == 64 && len2 == 1024) {
        printf("[SUCCESS] ASN.1 DER length decoding verified!
");
        return EXIT_SUCCESS;
    }
    return EXIT_FAILURE;
}
```

---

## 6. Production Post-Mortem: The Symantec Root Distrust Incident

Between 2015 and 2017, auditing of Certificate Transparency logs revealed that Symantec (and its acquired subsidiary CAs, including Thawte, GeoTrust, and RapidSSL) had improperly issued over 30,000 unauthorized certificates without domain owner consent, including illegitimate test certificates for `google.com`.

### The Security Crisis
1. Because Symantec root certificates were embedded directly into Google Chrome, Apple iOS, and Microsoft Windows trust stores, a rogue certificate generated by Symantec could decrypt and intercept traffic for any website on the internet without throwing a browser warning!
2. Investigations revealed that Symantec had delegated issuance authority to unvetted third parties without adequate audit controls.

### The Nuclear Option
In 2018, Google Chrome, Mozilla Firefox, and Apple executed a coordinated, staged distrust of the entire Symantec PKI root hierarchy:
- Over 30% of the entire encrypted web had to scramble to replace their certificates with compliant CAs (such as DigiCert and Let's Encrypt).
- The industry mandated **Certificate Transparency (RFC 6962)**: CAs are now legally required to submit all issued certificates to public, append-only, cryptographic Merkle tree audit logs before browsers accept them.
---

## 7. Certificate Transparency (CT) & Merkle Tree Audit Proofs

Because Certificate Authorities hold total power to issue certificates for any domain, RFC 6962 introduced **Certificate Transparency (CT)**. Every publicly trusted TLS certificate must be logged in public, append-only Merkle cryptographic trees.

```text
                  Root Hash (STH)
                     /                        H_12         H_34
                /    \       /                  H_1    H_2   H_3    H_4
               |      |     |      |
             Cert1  Cert2 Cert3  Cert4
```

### Cryptographic Audit Proofs
1. **Signed Certificate Timestamp (SCT)**: When a CA submits a newly created certificate to a CT log, the log returns an SCT cryptographic promise signed with the log operator's private key.
2. **Inclusion Proof**: Proves that a specific certificate resides within a CT log of $N$ leaves in $\mathcal{O}(\log_2 N)$ hash hashes.
3. **Consistency Proof**: Mathematically proves that an append-only log at size $N_2$ has not modified or deleted any certificate from its earlier state at size $N_1$.

Web browsers refuse to establish secure TLS connections to certificates that lack embedded SCTs, ensuring all rogue certificates are immediately detected by automated domain monitoring bots.
---

## 8. X.509 Extensions: SAN, KeyUsage, and ExtendedKeyUsage

Modern browsers have deprecated matching domain names against the certificate's Common Name (CN). RFC 6125 and RFC 5280 mandate validating hostnames against the **Subject Alternative Name (SAN)** extension:

### 1. Subject Alternative Name (OID `2.5.29.17`)
Encodes a `GeneralNames` sequence supporting:
- `dNSName`: Explicit domain names (e.g. `api.bank.com`) or wildcards (`*.internal.net`).
- `iPAddress`: Raw IPv4 or IPv6 network octets (e.g. `192.168.1.1` or `2001:db8::1`).
- `uniformResourceIdentifier`: URL strings for specialized services.

### 2. KeyUsage (OID `2.5.29.15`) & ExtendedKeyUsage (OID `2.5.29.37`)
Restricts the cryptographic operations permissible with the public key:
- **`digitalSignature`**: Permitted for TLS ECDHE ephemeral key authentication.
- **`keyEncipherment`**: Permitted for legacy RSA key transport.
- **`serverAuth` (`1.3.6.1.5.5.7.3.1`)**: Explicitly authorizes use as a TLS web server.
- **`clientAuth` (`1.3.6.1.5.5.7.3.2`)**: Authorizes use as a Mutual TLS (mTLS) client identity.

If a certificate signed with only `clientAuth` is presented by a web server, modern browsers terminate the handshake with `ERR_CERT_INVALID`.
