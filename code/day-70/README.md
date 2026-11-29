# Day 70: OpenSSL CSR Generator & TLS Handshake Diagnostics Engine

Welcome to Day 70 of the Computer Networks From Scratch track! In today's Milestone 2 lab, we synthesize all concepts from the cryptographic transport module by building a PKCS#10 Certificate Signing Request (CSR) generator and an automated TLS endpoint scanner that emulates `openssl s_client`.

---

## 1. What Are We Building & Why Does It Matter?

In production engineering, establishing and maintaining TLS security requires continuous automated auditing:
1. **Certificate Signing Requests (PKCS#10, RFC 2986)**: Before obtaining a signed public certificate from a CA (such as Let's Encrypt or an enterprise PKI), a systems administrator must generate a private key and a CSR. The CSR binds the public key to identity attributes (Common Name, Organization, Subject Alternative Names) and includes a self-signature proving possession of the private key.
2. **Automated TLS Probing (`s_client`)**: Once a service is deployed, security teams must regularly audit endpoints for vulnerabilities:
   - Detecting obsolete protocols like SSLv3, TLS 1.0, and TLS 1.1 that are vulnerable to POODLE, BEAST, or SWEET32 attacks.
   - Flagging weak ciphers such as RC4, 3DES, or unauthenticated CBC modes.
   - Alerting on impending certificate expiration before an outage occurs.
   - Detecting "incomplete certificate chains" where a server omits intermediate CA certificates, causing failures on mobile and CLI clients.
   - Verifying Application-Layer Protocol Negotiation (ALPN) for modern HTTP/2 support.

In this lab, we build a pure Python CSR engine and automated TLS security diagnostic scanner.

---

## 2. Python Concepts for Beginners

Let's review the fundamental Python patterns used to construct this diagnostic scanner:

### 1. Set Membership and Substring Matching
To detect insecure cipher tokens (e.g. `RC4`, `3DES`, `CBC`) inside complex OpenSSL cipher strings, we iterate over a blacklist set:
```python
INSECURE_CIPHERS = {"RC4", "DES", "3DES", "EXPORT", "NULL", "MD5", "CBC"}

for cipher in supported_ciphers:
    if any(bad_token in cipher for bad_token in INSECURE_CIPHERS):
        # Flag security violation
        report_insecure_cipher(cipher)
```

### 2. Time Difference and Floating-Point Formatting
To convert raw Unix epoch timestamp deltas into human-readable day counts, we divide by seconds in a day (86,400) and format with Python f-strings:
```python
seconds_remaining = cert_not_after - current_time
days_remaining = seconds_remaining / 86400.0

print(f"Days until expiration: {days_remaining:.1f}")
```

### 3. List Comprehensions with `any()`
Python's built-in `any()` function combined with generator expressions provides an expressive way to verify compliance assertions:
```python
# Check if any finding contains the keyword 'Deprecated'
has_deprecated_finding = any("Deprecated" in f for f in report.findings)
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `openssl_csr_and_chain_diagnostics.py` contains the following architecture:

1. **`CertificateSigningRequest`**:
   - Represents the PKCS#10 structure holding Subject CN, Organization, SANs, and Public Key.
   - `sign(priv_key)`: Signs the serialized CSR bytes with the applicant's private key.
   - `verify()`: Verifies that the signature matches the public key, proving possession without exposing the private key.
2. **`ServerEndpointConfig`**: Dataclass defining a target endpoint's supported TLS protocol versions, cipher suite list, leaf certificate validity, chain completeness flag, and ALPN protocols.
3. **`SecurityAuditReport`**: Encapsulates audit outcome (`is_secure`), list of warning/error findings, and days until certificate expiration.
4. **`TLSProbeEngine`**:
   - `probe_server(endpoint, current_time)`: Performs automated checks across protocols, ciphers, certificate expiration thresholds, intermediate chain delivery, and ALPN negotiation.
5. **`main()`**: Executes positive tests on CSR creation and verification, demonstrates tamper rejection when unauthorized SANs are injected, and runs comparative audits across hardened and degraded endpoints.

---

## 4. How to Run & Expected Output

Run the script from your terminal using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-70/openssl_csr_and_chain_diagnostics.py
```

Expected terminal output:
```text
[+] Testing PKCS#10 Certificate Signing Request (CSR) Engine...
[*] CSR generated and verified: Subject=vault.corp.internal, SANs=['vault.corp.internal', 'vault-ha.corp.internal']
[+] Injected CSR SAN modification successfully detected and rejected!
[+] Hardened Endpoint Audit: PASSED (Days until expiry: 75.0)
[+] Degraded Endpoint Audit: CORRECTLY FLAGGED 5 critical findings:
    - CRITICAL: Deprecated and vulnerable protocol supported: TLSv1.0
    - CRITICAL: Deprecated and vulnerable protocol supported: TLSv1.1
    - CRITICAL: Insecure legacy cipher suite accepted: RC4-MD5
    - CRITICAL: Insecure legacy cipher suite accepted: 3DES-EDE-CBC-SHA
    - WARNING: Certificate expiring soon (5.0 days remaining)
    - ERROR: Incomplete certificate chain! Missing Intermediate CA (AIA fetching required)
[*] All OpenSSL CSR & TLS Handshake Diagnostics assertions passed successfully!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: not enough values to unpack`**:
   - *Cause*: Attempting to parse key-value string pairs where an attribute lacks an `=` sign.
   - *Fix*: Validate serialized strings before splitting on delimiters.
2. **`AssertionError: CSR self-signature must verify possession`**:
   - *Cause*: The private key used to sign the CSR does not match the public key included in the CSR body.
   - *Fix*: Always use the corresponding keypair when signing a PKCS#10 request.
3. **`TypeError: unsupported operand type(s) for -: 'float' and 'str'`**:
   - *Cause*: Subtracting a string date from a Unix float timestamp.
   - *Fix*: Parse all date strings to Unix timestamps (`float`) using `time.time()` or `datetime.timestamp()` before arithmetic operations.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: Automated Renewal Trigger**: Extend `TLSProbeEngine` to automatically invoke a CSR generation and renewal workflow whenever a certificate has fewer than 15 days of validity remaining.
2. **Challenge 2: TLS 1.3 0-RTT Downgrade Probe**: Add a check to detect whether a server that accepts 0-RTT early data supports anti-replay strike registers.
3. **Challenge 3: Multi-Domain SAN Validator**: Write a diagnostic rule that verifies that all domains in the SAN list resolve to IP addresses belonging to the same autonomous system (AS).
