# Day 66: TLS 1.2 Handshake Step-by-Step Flow

Transport Layer Security (TLS) 1.2 (RFC 5246) served as the standard security protocol for the internet for over a decade. While robust, its handshake architecture is complex, requiring two full round-trips (2-RTT) of cryptographic negotiation before encrypted application data can flow. Furthermore, its support for legacy cipher modes (such as CBC mode with MAC-then-Encrypt) introduced subtle side-channel vulnerabilities. This masterclass deconstructs the full 2-RTT TLS 1.2 handshake state machine, record layer framing, pseudorandom function (PRF) key derivation, and historical cryptographic attacks.

---

## 1. The 2-RTT TLS 1.2 Handshake State Machine

A complete, unresumed TLS 1.2 handshake involves nine distinct message types exchanged across two round trips:

```text
Client                                                    Server
  |                                                          |
  | 1. ClientHello (TLS 1.2, CipherSuites, ClientRandom)     |
  |--------------------------------------------------------->|  (Round Trip 1)
  |                                                          |
  | 2. ServerHello (SelectedSuite, ServerRandom)             |
  | 3. Certificate (Server X.509 Chain)                      |
  | 4. ServerKeyExchange (ECDH Parameters + Signature)       |
  | 5. ServerHelloDone                                       |
  |<---------------------------------------------------------|
  |                                                          |
  | 6. ClientKeyExchange (Client ECDH Public Point)          |
  | 7. ChangeCipherSpec                                      |
  | 8. Finished (HMAC over entire Handshake Transcript)      |
  |--------------------------------------------------------->|  (Round Trip 2)
  |                                                          |
  | 9. ChangeCipherSpec                                      |
  | 10. Finished (HMAC over entire Handshake Transcript)     |
  |<---------------------------------------------------------|
  |                                                          |
  | [ Secure Application Data Streams Flow (e.g. HTTP/1.1) ] |
  |<========================================================>|
```

---

## 2. TLS 1.2 Record Layer Framing & Kernel C Structs

All TLS traffic is encapsulated into structured **TLS Records**. In RFC 5246, every record begins with a fixed 5-byte header:

```c
struct tls_record_header {
    uint8_t  content_type;             /* 20=ChangeCipherSpec, 21=Alert, 22=Handshake, 23=AppData */
    uint16_t legacy_version;           /* 0x0303 for TLS 1.2 */
    uint16_t length;                   /* Byte length of payload (max 16384 bytes) */
} __attribute__((packed));

struct tls_handshake_header {
    uint8_t  handshake_type;           /* 1=ClientHello, 2=ServerHello, 11=Cert, 16=ClientKeyEx */
    uint8_t  length[3];                /* 24-bit length of handshake message payload */
} __attribute__((packed));
```

### Full Handshake Cryptographic Context
```c
struct tls12_session_keys {
    uint8_t  client_random[32];        /* Random bytes from ClientHello */
    uint8_t  server_random[32];        /* Random bytes from ServerHello */
    uint8_t  pre_master_secret[48];    /* Computed ECDH or decrypted RSA secret */
    uint8_t  master_secret[48];        /* Derived via PRF from pre-master secret */
    uint8_t  client_write_mac_key[32]; /* For legacy MAC-then-Encrypt ciphers */
    uint8_t  server_write_mac_key[32];
    uint8_t  client_write_key[32];     /* Symmetric encryption key */
    uint8_t  server_write_key[32];
    uint8_t  client_write_iv[16];      /* Initialization vectors */
    uint8_t  server_write_iv[16];
    uint64_t client_sequence_num;      /* Anti-replay sequence counter */
    uint64_t server_sequence_num;
} __attribute__((aligned(8)));
```

---

## 3. Mathematical Master Secret Derivation via the TLS 1.2 PRF

In TLS 1.2, key material is expanded using the **Pseudorandom Function (PRF)** based on HMAC-SHA256:

$$	ext{PRF}(	ext{secret}, 	ext{label}, 	ext{seed}) = P_{	ext{SHA256}}(	ext{secret}, 	ext{label} \parallel 	ext{seed})$$

Where $P_{	ext{hash}}$ is an iterative data expansion function:
$$P_{	ext{hash}}(S, 	ext{seed}) = 	ext{HMAC}(S, A(1) \parallel 	ext{seed}) \parallel 	ext{HMAC}(S, A(2) \parallel 	ext{seed}) \parallel \dots$$
$$A(0) = 	ext{seed}, \quad A(i) = 	ext{HMAC}(S, A(i-1))$$

### 1. Deriving the 48-byte Master Secret
$$	ext{MasterSecret} = 	ext{PRF}(	ext{PreMasterSecret}, \; 	ext{"master secret"}, \; 	ext{ClientRandom} \parallel 	ext{ServerRandom})_{[0..47]}$$

### 2. Expanding Key Material (Key Block)
$$	ext{KeyBlock} = 	ext{PRF}(	ext{MasterSecret}, \; 	ext{"key expansion"}, \; 	ext{ServerRandom} \parallel 	ext{ClientRandom})$$
The resulting byte stream is partitioned into client/server MAC keys, encryption keys, and IVs.

### 3. The Finished Message Verification Hash
The `Finished` message authenticates the entire prior handshake transcript, proving neither party was subject to a cipher downgrade attack:
$$	ext{VerifyData} = 	ext{PRF}(	ext{MasterSecret}, \; 	ext{"client finished"}, \; 	ext{SHA256}(	ext{HandshakeMessages}))_{[0..11]}$$

---

## 4. Connection Latency Mathematics: 2-RTT vs 1-RTT

Establishing a secure HTTPS connection over TLS 1.2 requires both a TCP 3-way handshake and a TLS 2-RTT handshake before the client can transmit its HTTP request:

$$	ext{Total Latency}_{	ext{TLS 1.2}} = 	ext{RTT}_{	ext{TCP}} + 2 \cdot 	ext{RTT}_{	ext{TLS}} = 3 \cdot 	ext{RTT}$$

For a mobile client communicating across a transatlantic fiber route ($	ext{RTT} = 80	ext{ms}$):
$$	ext{Connection Setup Time} = 3 	imes 80	ext{ms} = 240	ext{ms}$$
The user waits almost a quarter of a second before the first byte of application data is even transmitted!

---

## 5. Compilable C Implementation: TLS Record Header Parser

Compile with: `gcc -O2 -Wall -Wextra tls12_record_parser.c -o tls12_record_parser`

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* Parses raw binary bytes into TLS Record Header */
int parse_tls_record(const uint8_t *buf, size_t len) {
    if (len < 5) {
        fprintf(stderr, "Buffer too short for TLS record header (min 5 bytes)
");
        return -1;
    }

    uint8_t type = buf[0];
    uint16_t version = (uint16_t)((buf[1] << 8) | buf[2]);
    uint16_t payload_len = (uint16_t)((buf[3] << 8) | buf[4]);

    const char *type_name = "Unknown";
    switch (type) {
        case 20: type_name = "ChangeCipherSpec"; break;
        case 21: type_name = "Alert"; break;
        case 22: type_name = "Handshake"; break;
        case 23: type_name = "ApplicationData"; break;
    }

    printf("=== Decoded TLS Record Header ===
");
    printf("  Content Type: %d (%s)
", type, type_name);
    printf("  Version:      0x%04x (%s)
", version, version == 0x0303 ? "TLS 1.2" : "Other");
    printf("  Payload Len:  %u bytes
", payload_len);

    if (len < (size_t)(5 + payload_len)) {
        printf("  [Warning] Incomplete record payload in buffer!
");
        return 1;
    }

    printf("  [Success] Complete record validated in frame.
");
    return 0;
}

int main(void) {
    /* Simulated TLS 1.2 Handshake (ClientHello) record header: Type 22, Ver 0x0303, Len 48 */
    uint8_t raw_tls_record[] = {
        0x16,       /* ContentType: 22 (Handshake) */
        0x03, 0x03, /* Legacy Version: TLS 1.2 */
        0x00, 0x30, /* Length: 48 bytes */
        /* Followed by 48 bytes of payload ... */
    };

    parse_tls_record(raw_tls_record, sizeof(raw_tls_record));
    return EXIT_SUCCESS;
}
```

---

## 6. Production Post-Mortem: The Lucky Thirteen Timing Attack

In 2013, researchers published **Lucky Thirteen** (CVE-2013-0169), exposing a critical vulnerability in TLS 1.2 cipher suites using Cipher Block Chaining (CBC) with MAC-then-Encrypt (`TLS_RSA_WITH_AES_128_CBC_SHA`).

### The Timing Oracle
1. Under MAC-then-Encrypt, the server decrypts the ciphertext, checks the CBC padding bytes, and then evaluates the HMAC tag.
2. If padding was incorrect, the server checked the HMAC over fewer bytes than if padding was valid.
3. This discrepancy created a **microsecond-level timing difference** (approx. $1\mu	ext{s}$ per block).
4. By sending thousands of carefully crafted ciphertexts over a local network and measuring round-trip response times, an attacker reconstructed sensitive session cookies without knowing the AES key!

### The Strategic Lesson
The software industry realized that attempting to patch timing leaks in MAC-then-Encrypt was fundamentally fragile. The vulnerability forced the IETF to deprecate CBC ciphers entirely in favor of modern atomic AEAD constructions (AES-GCM and ChaCha20-Poly1305).
---

## 7. The Extended Master Secret Extension (RFC 7627)

In 2014, security researchers revealed the **Triple Handshake Attack** against TLS 1.2. If an attacker acted as a Man-in-the-Middle between two TLS connections using identical session tickets, they could synchronize the master secrets of two different connections.

### The RFC 7627 Solution
Standard TLS 1.2 derived the Master Secret using only random nonces:
$$	ext{MasterSecret} = 	ext{PRF}(	ext{PMS}, 	ext{"master secret"}, 	ext{ClientRandom} \parallel 	ext{ServerRandom})$$

The **Extended Master Secret (EMS)** extension binds the master secret directly to the **cryptographic hash of the full handshake transcript**:
$$	ext{ExtendedMasterSecret} = 	ext{PRF}(	ext{PMS}, 	ext{"extended master secret"}, 	ext{SHA256}(	ext{HandshakeMessages}))$$

Because the transcript includes certificates, public keys, and signatures unique to the specific endpoint, it is mathematically impossible for an attacker to synchronize session secrets across two distinct TLS sessions.
