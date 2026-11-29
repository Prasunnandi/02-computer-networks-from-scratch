# Day 68: Session Resumption: Session IDs, Tickets & 0-RTT

A full TLS handshake incurs cryptographic CPU overhead and at least one full network round trip. On mobile devices that establish dozens of brief connections to API endpoints, executing full handshakes repeatedly degrades user experience and drains battery. Transport protocols solve this through **Session Resumption**—allowing clients and servers to re-establish an encrypted connection using cached cryptographic keys. This masterclass examines the evolution from stateful Session IDs to stateless Session Tickets (RFC 5077), TLS 1.3 Pre-Shared Key (PSK) resumption, and the security boundaries of 0-RTT Early Data.

---

## 1. Architectural Evolution of Session Resumption

```text
Generation 1: Stateful Session IDs (RFC 5246)
Client sends SessionID (32B) ---> Server searches in-memory Redis cluster ---> Resumes session (1-RTT)
* Problem: Server cluster must synchronize gigabytes of cache memory across thousands of nodes.

Generation 2: Stateless Session Tickets (RFC 5077)
Server encrypts session state into a "Ticket" (STEK) ---> Hands Ticket to Client
Next connection: Client sends Ticket ---> Server decrypts Ticket with STEK ---> Resumes session (1-RTT)
* Problem: If the server's STEK key is compromised, ALL resumed sessions are decrypted.

Generation 3: TLS 1.3 Pre-Shared Key (PSK) & 0-RTT (RFC 8446)
Combines Tickets and PSKs into a single unified key schedule, allowing 0-RTT Early Data!
```

---

## 2. Stateless Session Tickets (RFC 5077) Internal Framing

To eliminate server-side session cache scaling bottlenecks, RFC 5077 shifts state storage to the client. The server serializes the session state, encrypts it using a private **Session Ticket Encryption Key (STEK)**, and sends it to the client inside a `NewSessionTicket` handshake message.

### Ticket Wire Format
```c
struct session_ticket_payload {
    uint8_t  key_name[16];             /* STEK identifier (allows key rotation) */
    uint8_t  iv[16];                   /* Initialization Vector for AES-CBC or AES-GCM */
    /* Encrypted State: */
    uint16_t protocol_version;         /* 0x0303 */
    uint16_t cipher_suite;             /* Selected cipher suite */
    uint8_t  master_secret[48];        /* Cached Master Secret */
    uint64_t client_id_hash;           /* Identity verification token */
    uint32_t creation_time_epoch;      /* Timestamp to enforce max ticket lifetime */
    /* Authenticator: */
    uint8_t  mac_tag[32];              /* HMAC-SHA256 authentication tag */
} __attribute__((packed));
```

---

## 3. TLS 1.3 0-RTT Early Data: Mechanics & Replay Vulnerabilities

TLS 1.3 enables **Zero Round-Trip Time (0-RTT)** resumption. If a client has previously connected to a server and possesses a valid resumption ticket, it can transmit encrypted application data (such as an HTTP GET request) **in the very first packet** alongside its `ClientHello`:

```text
Client (With Resumption Ticket)                           Server
  |                                                          |
  | 1. ClientHello + key_share + psk_key_exchange_modes      |
  |    + [ 0-RTT Early Data: "GET /index.html HTTP/1.1" ]    |  (0-RTT! Data sent immediately!)
  |--------------------------------------------------------->|
  |                                                          |
  | 2. ServerHello + {EncryptedExtensions} + {Finished}      |
  |    + [ HTTP/1.1 200 OK Response ]                        |
  |<---------------------------------------------------------|
```

### The Replay Attack Vulnerability
While 0-RTT is extraordinarily fast, it carries a severe cryptographic drawback: **0-RTT data provides zero forward secrecy and has NO cryptographic replay protection!**

If an attacker intercepts the client's initial packet:
1. The attacker can duplicate and transmit that exact packet 10,000 times to the server.
2. The server's 0-RTT decryption key will decrypt all 10,000 requests.
3. If the request was a state-modifying action (e.g. `POST /api/transfer_money?amount=100`), the bank transfers money 10,000 times!

### The Safe 0-RTT Rule
- **Idempotent Only**: Web clients and servers must ONLY permit safe, idempotent HTTP methods (`GET`, `HEAD`) inside 0-RTT Early Data.
- **Single-Use Anti-Replay Cache**: Servers maintain a short-lived Bloom filter or sliding-window timestamp cache recording ticket nonces to reject replayed packets.

---

## 4. Compilable C Implementation: Session Ticket Lifespan Validator

Compile with: `gcc -O2 -Wall -Wextra ticket_validator.c -o ticket_validator`

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>

#define MAX_TICKET_LIFETIME_SEC 86400 /* 24 Hours */

struct parsed_ticket {
    uint32_t creation_epoch;
    uint32_t lifetime_hint;
    int      is_revoked;
};

int validate_resumption_ticket(const struct parsed_ticket *t, time_t current_time) {
    if (t->is_revoked) {
        printf("[Reject] Ticket has been explicitly revoked.
");
        return -1;
    }

    if (current_time < t->creation_epoch) {
        printf("[Reject] Ticket creation timestamp is in the future (Clock skew).
");
        return -2;
    }

    uint32_t age = (uint32_t)(current_time - t->creation_epoch);
    if (age > t->lifetime_hint || age > MAX_TICKET_LIFETIME_SEC) {
        printf("[Reject] Ticket expired! Age = %u sec (Max Allowed: %u sec)
", age, MAX_TICKET_LIFETIME_SEC);
        return -3;
    }

    printf("[Accept] Session ticket valid! Resuming connection in 1-RTT.
");
    return 0;
}

int main(void) {
    time_t now = time(NULL);

    struct parsed_ticket fresh_ticket = {
        .creation_epoch = (uint32_t)(now - 1200), /* Created 20 minutes ago */
        .lifetime_hint = 7200,                    /* Valid for 2 hours */
        .is_revoked = 0
    };

    printf("Test 1: Fresh Resumption Ticket:
");
    if (validate_resumption_ticket(&fresh_ticket, now) != 0) {
        return EXIT_FAILURE;
    }

    struct parsed_ticket stale_ticket = {
        .creation_epoch = (uint32_t)(now - 90000), /* Created 25 hours ago */
        .lifetime_hint = 86400,
        .is_revoked = 0
    };

    printf("
Test 2: Expired Resumption Ticket:
");
    if (validate_resumption_ticket(&stale_ticket, now) == 0) {
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
```

---

## 5. Production Post-Mortem: The Stale Session Ticket Key Leak

In 2017, a major global Content Delivery Network (CDN) was audited for TLS forward secrecy compliance.

### The Architecture Failure
- The CDN operated thousands of edge proxy nodes across 120 data centers.
- To enable session resumption when clients connected to different edge servers, all edge servers shared a global **STEK (Session Ticket Encryption Key)**.
- Due to a configuration failure in their centralized key management daemon, the automated STEK rotation cron failed silently.
- The CDN continued using the **same static STEK key for over 18 months**.

### The Impact
An intelligence agency or attacker who compromised that single static STEK key could retroactively decrypt the master secrets—and therefore the plaintexts—of **billions of historical HTTPS connections** that had utilized session tickets over that 18-month period, completely obliterating the forward secrecy of the entire CDN infrastructure!

### Remediation
1. Modern CDNs mandate rotating STEK keys every **1 to 4 hours**.
2. Old STEKs are stored for a maximum of 12 hours to decrypt in-flight tickets before being permanently purged with `explicit_bzero()`.
---

## 6. Distributed STEK Management & Anti-Replay Architecture

In large-scale cloud architectures running across hundreds of distributed edge nodes, managing Session Ticket Encryption Keys (STEK) requires dedicated infrastructure:

### STEK Key Ring Architecture
Edge servers maintain a rotating ring of three STEK keys:
1. **Primary Key ($K_{	ext{primary}}$)**: Encrypts newly issued session tickets; decrypts existing tickets.
2. **Previous Key ($K_{	ext{prev}}$)**: Decrypts tickets issued during the previous 1–4 hour window; never used to encrypt new tickets.
3. **Transition Key ($K_{	ext{trans}}$)**: Pre-shared key staged for the upcoming rotation.

### Anti-Replay Sliding Window for 0-RTT
To defend against replay attacks in TLS 1.3 0-RTT resumption, edge servers maintain a decentralized anti-replay cache:
$$	ext{Acceptance Condition: } |T_{	ext{server}} - T_{	ext{ticket}}| \le \Delta t_{	ext{max}} \quad (	ext{typically 10 seconds})$$
Each incoming 0-RTT ticket nonce is inserted into a local Bloom filter:
$$	ext{If } 	ext{BloomFilter.Contains}(	ext{TicketNonce}) \implies 	ext{REJECT (Replay Detected)}$$
$$	ext{Else } 	ext{BloomFilter.Insert}(	ext{TicketNonce}) \implies 	ext{PROCESS}$$
This hybrid architecture bounds memory consumption while guaranteeing atomic single-use execution.
### Automated Key Rotation Schedule & Cryptographic Erasure
In modern zero-trust environments, STEK rotation is governed by strict forward secrecy policies:
1. Every 60 minutes, the key manager generates 256 bits of cryptographic entropy via `/dev/urandom`.
2. The newly minted key becomes $K_{	ext{primary}}$ for all incoming connections.
3. The retiring key shifts to $K_{	ext{prev}}$ for a grace period of 120 minutes.
4. After 120 minutes, $K_{	ext{prev}}$ is zeroed from RAM using `explicit_bzero()`:
   $$	ext{Memory Cleanse: } orall i \in [0, 31], \quad K_{	ext{retired}}[i] \leftarrow 0x00$$
5. Any client presenting a ticket encrypted with the purged key is transparently forced to execute a full 1-RTT handshake, ensuring that historical compromised tickets cannot remain decryptable indefinitely.
---

## 7. Mathematical Model of Session Resumption Latency Savings

Let $N_{	ext{conn}}$ be the total volume of daily connections handled by an API gateway.
Let $R \in [0, 1]$ be the session resumption rate (typically $R pprox 0.70$ for mobile APIs).
Let $T_{	ext{full}}$ be the latency of a full 2-RTT handshake, and $T_{	ext{resumed}}$ be the latency of a 1-RTT resumption:

$$T_{	ext{full}} = 2 \cdot 	ext{RTT} + T_{	ext{asym\_crypto}}$$
$$T_{	ext{resumed}} = 1 \cdot 	ext{RTT} + T_{	ext{sym\_crypto}}$$

Because symmetric cryptography is approximately $1000	imes$ faster than asymmetric digital signatures:
$$T_{	ext{sym\_crypto}} \ll T_{	ext{asym\_crypto}}$$

The cumulative daily latency savings $\Delta T_{	ext{saved}}$ across the enterprise fleet is:

$$\Delta T_{	ext{saved}} = N_{	ext{conn}} \cdot R \cdot \Big( 	ext{RTT} + T_{	ext{asym\_crypto}} \Big)$$

For an API serving $10^8$ daily requests with $	ext{RTT} = 50	ext{ms}$:
$$\Delta T_{	ext{saved}} pprox 10^8 	imes 0.70 	imes 0.055	ext{s} pprox 3,850,000 	ext{ seconds of CPU and network wait eliminated daily!}$$
