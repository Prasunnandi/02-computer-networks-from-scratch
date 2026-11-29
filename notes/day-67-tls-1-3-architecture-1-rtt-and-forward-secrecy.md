# Day 67: TLS 1.3 Architecture: 1-RTT & Forward Secrecy

Finalized in August 2018 after 28 working drafts, **TLS 1.3 (RFC 8446)** represents the most radical redesign in the history of internet transport cryptography. Rather than incremental patching, the IETF completely eradicated legacy cryptographic algorithms that had caused decades of vulnerabilities. TLS 1.3 reduces standard handshake latency from 2-RTT down to a single round-trip (**1-RTT**), mandates forward secrecy for every connection, encrypts handshake metadata to thwart network surveillance, and adopts a formal extract-and-expand key schedule based on HKDF. This masterclass deconstructs the 1-RTT handshake flow, middlebox ossification workarounds, HKDF state machines, and cryptographic improvements.

---

## 1. What TLS 1.3 Removed vs What It Kept

To understand TLS 1.3, one must examine what the IETF deliberately removed:

| Removed Vulnerable Feature | Reason for Elimination |
| :--- | :--- |
| **RSA Key Transport** | Lacks Forward Secrecy; vulnerable to retroactive decryption (Bleichenbacher attacks). |
| **Static Diffie-Hellman** | Vulnerable to key compromise; lacks forward secrecy. |
| **CBC Block Ciphers** | Vulnerable to padding oracles (POODLE, Lucky13). |
| **RC4 Stream Cipher** | Biased keystream bytes (Bar Mitzvah attack). |
| **SHA-1 and MD5 Hashes** | Collision vulnerabilities. |
| **Arbitrary Diffie-Hellman Primes** | Vulnerable to precomputation and weak group attacks (Logjam). |
| **Compression (CRIME attack)** | Information-leak side-channel through ciphertext lengths. |
| **Renegotiation** | Exploitable for connection hijacking attacks. |

### The Five Standardized Cipher Suites
TLS 1.3 supports exclusively Authenticated Encryption with Associated Data (AEAD):
1. `TLS_AES_128_GCM_SHA256`
2. `TLS_AES_256_GCM_SHA384`
3. `TLS_CHACHA20_POLY1305_SHA256`
4. `TLS_AES_128_CCM_SHA256`
5. `TLS_AES_128_CCM_8_SHA256`

---

## 2. The 1-RTT Handshake Architecture

In TLS 1.2, the client waited for the server to declare its supported curve before sending its Diffie-Hellman public key.
TLS 1.3 assumes that modern clients and servers overwhelmingly prefer Curve25519 or secp256r1. The client optimistically sends its ephemeral public key **inside the very first message** (`ClientHello` with `key_share` extension):

```text
Client                                                    Server
  |                                                          |
  | 1. ClientHello                                           |
  |    + SupportedCipherSuites (AES-GCM, ChaCha20)           |
  |    + key_share (Alice's Ephemeral ECDH Public Point)     |
  |--------------------------------------------------------->|  (Round Trip 1)
  |                                                          |
  |                                                          | [ Server computes Shared Secret! ]
  |                                                          | [ All subsequent messages ENCRYPTED! ]
  | 2. ServerHello                                           |
  |    + SelectedCipherSuite                                 |
  |    + key_share (Bob's Ephemeral ECDH Public Point)       |
  | {3. EncryptedExtensions}                                 |
  | {4. Certificate} (Server X.509 Chain - ENCRYPTED!)       |
  | {5. CertificateVerify} (Signature over Transcript)       |
  | {6. Finished} (HMAC over Transcript)                     |
  |<---------------------------------------------------------|
  |                                                          |
  | [ Client computes Shared Secret! ]                       |
  | {7. Finished}                                            |
  | {8. Application Data (HTTP/2 or HTTP/3 Frames)}          |
  |--------------------------------------------------------->|
```

Notice that messages 3 through 6 are **completely encrypted on the wire** using ephemeral handshake keys! An eavesdropper on the wire cannot even see the server's X.509 certificate, protecting user privacy against passive surveillance.

---

## 3. Kernel & Cryptographic C Struct: TLS 1.3 Handshake Context

High-performance TLS 1.3 protocol engines track connection state using structured contexts:

```c
struct tls13_connection_ctx {
    uint8_t  client_random[32];        /* 32 bytes random entropy */
    uint8_t  server_random[32];        /* 32 bytes random entropy */
    uint8_t  shared_secret[32];        /* Computed X25519 shared secret */
    uint8_t  early_secret[32];         /* HKDF Early Secret */
    uint8_t  handshake_secret[32];     /* HKDF Handshake Secret */
    uint8_t  master_secret[32];        /* HKDF Master Secret */
    uint8_t  client_handshake_key[32]; /* Traffic key for Client -> Server handshake */
    uint8_t  server_handshake_key[32]; /* Traffic key for Server -> Client handshake */
    uint8_t  client_app_key[32];       /* Traffic key for Client -> Server app data */
    uint8_t  server_app_key[32];       /* Traffic key for Server -> Client app data */
    uint64_t client_seq_num;           /* 64-bit sequence counter (Nonce XOR) */
    uint64_t server_seq_num;
    uint8_t  transcript_hash[32];      /* Running SHA-256 hash of all handshake messages */
} __attribute__((aligned(8)));
```

---

## 4. The HKDF Key Schedule (RFC 5869)

TLS 1.3 replaces the ad-hoc TLS 1.2 PRF with **HKDF (HMAC-based Extract-and-Expand Key Derivation Function)**, operating in two clean mathematical stages:

1. **`HKDF-Extract(salt, IKM) -> PRK`**:
   Extracts a pseudorandom key `PRK` of fixed length from input keying material `IKM`:
   $$	ext{PRK} = 	ext{HMAC-Hash}(	ext{salt}, 	ext{IKM})$$
2. **`HKDF-Expand-Label(Secret, Label, Context, Length) -> Output`**:
   Expands the `PRK` into cryptographically independent sub-keys:
   $$	ext{LabelString} = 	ext{uint16}(	ext{Length}) \parallel 	ext{"tls13 "} \parallel 	ext{Label} \parallel 	ext{Context}$$
   $$	ext{Output} = 	ext{HMAC-Hash}(	ext{Secret}, 	ext{LabelString} \parallel 0x01)_{[0..	ext{Length}-1]}$$

### The Three-Phase Evolution
- **Early Secret**: Derived from pre-shared key (PSK) or zeros.
- **Handshake Secret**: Derived by extracting the ephemeral Diffie-Hellman shared secret $S_{	ext{ECDHE}}$. Encrypts the certificate and handshake verification tags.
- **Master Secret**: Derived by extracting zeros from the handshake secret. Encrypts all post-handshake application data.

---

## 5. Compilable C Implementation: TLS 1.3 Record Plaintext & Tag Splitter

In TLS 1.3, the record header always sets `legacy_version = 0x0303` (TLS 1.2) to prevent broken middleboxes from dropping packets, and all encrypted records use `content_type = 23` (Application Data). The real content type is placed at the end of the plaintext before encryption!

Compile with: `gcc -O2 -Wall -Wextra tls13_record_unpad.c -o tls13_record_unpad`

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* Parses decrypted TLS 1.3 inner plaintext and strips padding */
int parse_tls13_inner_plaintext(const uint8_t *decrypted_buf, size_t len, uint8_t *real_type, size_t *real_len) {
    if (len == 0) return -1;

    /* Scan backward from end of decrypted payload past all zero padding bytes */
    size_t i = len;
    while (i > 0 && decrypted_buf[i - 1] == 0x00) {
        i--;
    }

    if (i == 0) {
        fprintf(stderr, "Malformed TLS 1.3 inner plaintext: all zero padding bytes.
");
        return -1;
    }

    /* The first non-zero byte encountered from the rear is the REAL ContentType! */
    *real_type = decrypted_buf[i - 1];
    *real_len = i - 1; /* Payload bytes preceding the ContentType */

    return 0;
}

int main(void) {
    /* Simulated decrypted TLS 1.3 payload: "GET / HTTP/1.1

" + Type 23 (AppData) + 3 zero padding bytes */
    uint8_t sample_decrypted[] = {
        'G', 'E', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P', '/', '1', '.', '1', '
', '
',
        0x17,       /* Real ContentType: 23 (ApplicationData) */
        0x00, 0x00, 0x00 /* Optional arbitrary padding bytes to hide payload length */
    };

    uint8_t type;
    size_t payload_len;

    if (parse_tls13_inner_plaintext(sample_decrypted, sizeof(sample_decrypted), &type, &payload_len) == 0) {
        printf("=== TLS 1.3 Inner Plaintext Deconstructed ===
");
        printf("  Real ContentType: %u (%s)
", type, type == 23 ? "ApplicationData" : "Other");
        printf("  Real Payload Len: %zu bytes
", payload_len);
        printf("  Message Text:     "%.*s"
", (int)payload_len, sample_decrypted);
        return EXIT_SUCCESS;
    }

    return EXIT_FAILURE;
}
```

---

## 6. Production Post-Mortem: The Middlebox Ossification Disaster

During initial experimental deployments of TLS 1.3 in 2017, Google and Mozilla discovered that approximately $4\%$ of worldwide HTTPS connections failed with connection reset errors (`ECONNRESET`).

### The Root Cause: "Ossified" Enterprise Firewalls
Network middleboxes (enterprise deep-packet-inspection firewalls and proxy caches) had hardcoded assumptions about TLS 1.2:
- If a firewall inspected a packet with a version number higher than `0x0303` (TLS 1.2), it crashed or terminated the socket.
- If a firewall saw an encrypted `Certificate` message (which it expected to be in plain text to snoop domain names), it dropped the connection.

### The Brilliant Hack: Wire-Image Greasing
To bypass broken enterprise middleboxes without sacrificing security, the IETF designed TLS 1.3 to masquerade as TLS 1.2 on the wire:
1. The record layer version is permanently hardcoded to `0x0303` (TLS 1.2).
2. The real protocol version (`0x0304` / TLS 1.3) is negotiated inside a `supported_versions` extension.
3. The server transmits a dummy `ChangeCipherSpec` record (ignored by TLS 1.3 endpoints) solely to satisfy broken firewalls that expected to see one before ciphertext flowed!
---

## 7. Post-Handshake Key Updates (`KeyUpdate`)

In long-running persistent TLS connections (such as HTTP/2 multiplexed streams, WebSocket full-duplex sockets, or gRPC streaming RPCs), a single symmetric key might encrypt hundreds of gigabytes of continuous traffic. If an adversary discovers the key after months of cryptanalysis, past traffic would remain exposed.

### The `KeyUpdate` Protocol (RFC 8446 Section 4.6.3)
Either party can transmit an encrypted `KeyUpdate` handshake message at any time during an active session:
```text
Client/Server ---> { KeyUpdate (request_update = update_requested) } ---> Peer
```
The kernel ratchets the current application traffic secret to a new generation using HKDF:
$$	ext{TrafficSecret}_{N+1} = 	ext{HKDF-Expand-Label}(	ext{TrafficSecret}_N, \; 	ext{"traffic upd"}, \; 	ext{""}, \; 	ext{HashLen})$$
$$	ext{Key}_{N+1} = 	ext{HKDF-Expand-Label}(	ext{TrafficSecret}_{N+1}, \; 	ext{"key"}, \; 	ext{""}, \; 32)$$

The old key material is immediately overwritten in memory with zeros (`explicit_bzero`), guaranteeing forward secrecy even across multi-gigabyte continuous streaming sessions.
