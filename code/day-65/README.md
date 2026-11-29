# Day 65: Certificate Revocation, CRL & OCSP Stapling Engine

Welcome to Day 65 of the Computer Networks From Scratch track! In today's lab, we design and build a complete certificate revocation lifecycle engine covering Certificate Revocation Lists (CRLs), Online Certificate Status Protocol (OCSP), OCSP Stapling cache management, and client verification policies in pure Python.

---

## 1. What Are We Building & Why Does It Matter?

Public Key Infrastructure provides cryptographic identity, but what happens when a private key is leaked, a company ceases operations, or an employee with certificate access is compromised?

Historically, CAs published **Certificate Revocation Lists (CRLs)**: large signed lists of revoked serial numbers. As the internet expanded, CRLs grew to tens of megabytes, imposing enormous bandwidth overhead and latency on every TLS connection.

To modernize revocation, the IETF developed **OCSP (Online Certificate Status Protocol, RFC 6960)**, allowing clients to query the CA responder for a single certificate's status. However, direct client OCSP queries created severe privacy problems (the CA learned every domain the user visited) and latency penalties (an extra round-trip to the CA before completing TLS).

**OCSP Stapling (RFC 6066)** resolves these challenges:
1. The web server periodically queries the CA's OCSP responder itself.
2. The server caches the signed, time-stamped OCSP response.
3. During the TLS handshake, the server "staples" this response into the handshake (`CertificateStatus` message).
4. The client verifies the staple locally without leaking browsing history or suffering network latency.

In this lab, we implement the complete server-side caching and client-side revocation verification pipeline.

---

## 2. Python Concepts for Beginners

Let's review the core Python concepts implemented in today's code:

### 1. Python Enumerations (`enum.Enum`)
To model discrete cryptographic status states and reason codes cleanly without raw magic numbers, we use `enum.Enum`:
```python
import enum

class CertStatus(enum.Enum):
    GOOD = 0
    REVOKED = 1
    UNKNOWN = 2

class RevocationReason(enum.Enum):
    UNSPECIFIED = 0
    KEY_COMPROMISE = 1
    CA_COMPROMISE = 2
```

### 2. Dict-Based Fast O(1) Serial Lookups
CRLs and OCSP registries check whether a certificate serial number has been revoked. In Python, dictionary and set hash lookups execute in $O(1)$ time complexity:
```python
# Check if serial number is present in revoked dictionary
if serial in self.revoked_certs:
    entry = self.revoked_certs[serial]
    return True, entry
```

### 3. Constant-Time Signature Comparison
Using `hmac.compare_digest(a, b)` prevents timing side channels when validating the OCSP responder's digital signature:
```python
import hmac

# Constant-time comparison between signature and expected hash
is_valid = hmac.compare_digest(self.signature, expected)
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `ocsp_stapling_and_crl_verifier.py` comprises several core classes and workflows:

1. **`CertificateRevocationList`**:
   - Stores issuer CN, `this_update`, and `next_update` boundaries.
   - Maintains a dictionary of `RevokedEntry` objects mapping serial numbers to revocation timestamps and reasons.
   - Throws an exception if a lookup is attempted against a stale CRL.
2. **`OCSPResponder`**:
   - Models the CA's authoritative OCSP service.
   - Answers queries by returning signed `OCSPResponse` objects containing validity windows (`this_update` to `next_update`).
3. **`TLSServerWithStapling`**:
   - Simulates an enterprise TLS server.
   - Maintains an in-memory cache of its OCSP staple and automatically contacts the responder to refresh the cache when the staple approaches expiration.
4. **`TLSClientRevocationVerifier`**:
   - Validates incoming stapled responses during the TLS handshake.
   - Enforces time freshness, responder signature integrity, serial number matching, and revocation status.
   - Implements both `SOFT_FAIL` (fallback on network error) and `HARD_FAIL` (strict rejection on missing status) policies.

---

## 4. How to Run & Expected Output

Run the lab script directly in Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-65/ocsp_stapling_and_crl_verifier.py
```

Expected terminal output:
```text
[+] Initializing PKI Revocation Testbed (CRL & OCSP Stapling)...
[+] CRL lookup verified successfully for revoked and good serial numbers.
[*] Server obtained valid OCSP staple for SN 88801: Status=GOOD
[+] Client successfully verified valid OCSP staple under HARD_FAIL policy.
[*] Simulating emergency key compromise on server certificate...
[+] Client correctly blocked connection to compromised server: CERTIFICATE REVOKED: Reason=RevocationReason.KEY_COMPROMISE
[+] Soft-fail client permits connection when staple is absent.
[+] Hard-fail client rejected missing staple: HARD-FAIL REVOCATION ERROR: No OCSP staple delivered by server!
[*] All CRL, OCSP responder, and stapling verifier assertions passed successfully!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: STALE CRL`**:
   - *Cause*: Checking certificate status against a CRL whose `next_update` timestamp is in the past.
   - *Fix*: CRL distribution points must publish updated lists before `next_update` arrives; clients must fetch the latest CRL.
2. **`ValueError: HARD-FAIL REVOCATION ERROR`**:
   - *Cause*: A client configured with `RevocationPolicy.HARD_FAIL` received a TLS handshake without an OCSP staple.
   - *Fix*: Enable OCSP stapling on the server (e.g. `ssl_stapling on;` in NGINX) or configure a fallback OCSP responder URL.
3. **`ValueError: STAPLE MISMATCH`**:
   - *Cause*: The server stapled an OCSP response belonging to a different certificate serial number.
   - *Fix*: Verify server configuration to ensure the cached OCSP response matches the leaf certificate presented.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: OCSP Must-Staple Enforcement**: Add an X.509 extension flag `must_staple = True` to certificate definitions, and verify that clients reject connections without a staple even when configured in `SOFT_FAIL` mode.
2. **Challenge 2: Asynchronous Staple Prefetching**: Modify `TLSServerWithStapling` to trigger background refresh when $75\%$ of the staple's validity duration has elapsed, eliminating latency spikes for end users.
3. **Challenge 3: OCSP Nonce Extension**: Implement an optional cryptographic nonce field in both the client request and server response to guarantee that the CA response is fresh and not replayed by an attacker.
