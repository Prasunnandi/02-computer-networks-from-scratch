# Day 68: TLS Session Ticket Resumption & 0-RTT Early Data Replay Guard

Welcome to Day 68 of the Computer Networks From Scratch track! In today's lab, we implement stateless Session Ticket Encryption Key (STEK) architecture, simulate TLS 1.3 0-RTT (Zero Round-Trip Time) early data transmission, and construct a robust strike-register anti-replay defense engine.

---

## 1. What Are We Building & Why Does It Matter?

Establishing a full TLS handshake on every new TCP connection adds substantial latency and computational overhead. To accelerate repeat connections:
1. **Session ID Resumption (Legacy)**: The server stores session parameters in an in-memory cache keyed by a 32-byte Session ID. However, in modern horizontally scaled cloud architectures spanning thousands of server instances, synchronizing gigabytes of session cache in real time is impractical.
2. **Stateless Session Tickets (RFC 5077 & TLS 1.3 RFC 8446)**: The server offloads session state to the client by encrypting the Pre-Shared Key (PSK), cipher parameters, and timestamps using a cluster-wide **Session Ticket Encryption Key (STEK)**. Any server in the cluster possessing the STEK can decrypt and resume the session without holding state in memory.
3. **0-RTT Early Data**: When resuming with a ticket, TLS 1.3 allows the client to transmit application data (e.g. HTTP GET requests) in the very first flight alongside `ClientHello`—achieving zero round trips!

However, 0-RTT introduces a severe security risk: **Replay Attacks**. Because 0-RTT data is encrypted under a static pre-shared key before interactive key exchange, an attacker who records the packet can replay it across the network. If the replayed request was an action like transferring funds, the transaction could be executed twice. In this lab, we build an anti-replay defense engine that enforces method idempotency, ticket age expiration, and strike registers.

---

## 2. Python Concepts for Beginners

Let's review the core Python concepts implemented in today's lab:

### 1. In-Memory Strike Registers with Python Sets
Sets provide average $O(1)$ lookup and insertion time complexity. We use a set of unique request hashes to track whether a 0-RTT early data flight has already been seen:
```python
request_unique_id = hashlib.sha256(ticket + client_random).digest()
if request_unique_id in self.strike_register:
    return False, "REPLAY ATTACK DETECTED"
self.strike_register.add(request_unique_id)
```

### 2. Delimited String Serialization and Parsing
To serialize structured data into raw bytes, we join key-value pairs with delimiters (`|` and `=`), then deserialize using list comprehensions and `dict()`:
```python
# Serialization
payload = f"PSK={psk.hex()}|CIPHER={cipher}|TS={ts}".encode("utf-8")

# Deserialization
fields = dict(item.split("=") for item in payload.decode("utf-8").split("|"))
psk = bytes.fromhex(fields["PSK"])
```

### 3. Constant-Time Authentication Verification
Validating the HMAC signature on the ticket payload using `hmac.compare_digest` ensures that ticket tampering cannot be probed via timing side channels:
```python
import hmac

if not hmac.compare_digest(tag, expected_tag):
    raise ValueError("TAMPERED TICKET")
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `session_ticket_resumption_and_0rtt_sim.py` consists of several coordinated components:

1. **`SessionTicketState`**: A dataclass encapsulating the session pre-shared key (PSK), negotiated cipher suite, creation timestamp, and maximum allowed early data bytes.
2. **`StekManager`**:
   - Manages the 16-byte key identifier (`key_name`) and 32-byte secret key (`stek_key`).
   - `encrypt_ticket(state)`: Serializes state, generates a random 16-byte IV, encrypts the payload, and appends an HMAC-SHA256 authentication tag.
   - `decrypt_ticket(ticket)`: Verifies key name, validates HMAC authentication tag, decrypts the payload, and reconstructs the `SessionTicketState`.
3. **`ZeroRttServer`**:
   - Implements the complete 0-RTT evaluation pipeline.
   - Restricts early data to idempotent HTTP methods (`GET`, `HEAD`), rejecting `POST`/`PUT` requests to prevent state mutation.
   - Enforces temporal bounds, rejecting tickets older than `max_ticket_age`.
   - Checks the `strike_register` to reject replayed flights.
4. **`main()`**: Executes positive tests for ticket encryption/decryption, simulates 0-RTT resumption, demonstrates replay attack detection, and verifies method safety checks.

---

## 4. How to Run & Expected Output

Run the script from your terminal using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-68/session_ticket_resumption_and_0rtt_sim.py
```

Expected terminal output:
```text
[+] Initializing Stateless Session Ticket & 0-RTT Engine...
[*] Generated Stateless Ticket (163 bytes): 434c55535445525f5354454b5f303031...
[+] Stateless ticket successfully decrypted and verified across cluster nodes.
[+] 0-RTT Request 1: ACCEPTED: 0-RTT early data accepted and processed
[*] Attacker intercepts network packet and attempts replay attack...
[+] Strike Register Defense: REJECTED: REPLAY ATTACK DETECTED! Request already processed.
[+] Method Safety Guard: REJECTED: Non-idempotent method 'POST' forbidden in 0-RTT Early Data
[+] Ticket tamper caught: TAMPERED TICKET: HMAC authentication tag failed verification
[*] All Session Ticket, 0-RTT, and Anti-Replay test assertions passed successfully!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: UNKNOWN STEK`**:
   - *Cause*: A client presented a ticket encrypted with an outdated or rotated key name that the server cluster no longer recognizes.
   - *Fix*: Maintain an active key ring containing the current STEK and previous generation STEKs to allow graceful rollover.
2. **`ValueError: TAMPERED TICKET`**:
   - *Cause*: Bit flipping or corruption in transit causing the HMAC tag to mismatch.
   - *Fix*: The server must abort 0-RTT resumption and fall back to a full 1-RTT handshake.
3. **`MemoryError: Strike register growth`**:
   - *Cause*: In a production system, recording every request ID indefinitely exhausts memory.
   - *Fix*: Periodically purge entries older than `max_ticket_age` or implement a Bloom filter / sliding window time wheel.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: Sliding Window Strike Register Purge**: Add a cleanup method to `ZeroRttServer` that removes expired entries from `strike_register` once their timestamp falls outside the valid time window.
2. **Challenge 2: STEK Rotation Lifecycle**: Implement a key ring holding primary and decryption-only secondary STEK keys, allowing smooth rotation without disconnecting active clients.
3. **Challenge 3: Ticket Age Add Obfuscation**: Implement the RFC 8446 `ticket_age_add` extension, which obfuscates the true age of a ticket against passive observers by adding a random 32-bit offset modulo $2^{32}$.
