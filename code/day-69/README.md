# Day 69: Mutual TLS (mTLS) CertificateVerify & Zero-Trust RBAC Engine

Welcome to Day 69 of the Computer Networks From Scratch track! In today's lab, we build a bidirectional Mutual TLS (mTLS) authentication engine, implement the cryptographic `CertificateVerify` signature pipeline, extract SPIFFE workload identities, and enforce Zero-Trust Role-Based Access Control (RBAC).

---

## 1. What Are We Building & Why Does It Matter?

In standard one-way TLS, only the server proves its identity to the client via an X.509 certificate. The client remains anonymous at the transport layer, authenticating later via passwords, API keys, or bearer tokens. In microservices, service meshes (e.g. Istio, Linkerd), and cloud-native systems, this perimeter-based security model is insufficient because internal lateral movement enables severe breaches.

**Zero-Trust Architecture mandates Mutual TLS (mTLS)**:
1. The server issues a `CertificateRequest` during the TLS handshake.
2. The client presents its own client certificate containing a cryptographically verifiable **SPIFFE ID** (`spiffe://domain/ns/name/sa/account`) encoded in the Subject Alternative Name (SAN).
3. Crucially, presenting a certificate is not enough—the client must prove possession of the corresponding private key by computing a digital signature across the entire handshake transcript inside the **`CertificateVerify`** message.
4. The receiving server validates the client certificate against its internal CA trust store, verifies the transcript signature, and maps the extracted SPIFFE ID directly into application-level RBAC authorization policies.

In this lab, we build an end-to-end Python simulator implementing both the cryptographic mTLS verification and the Zero-Trust RBAC policy decision point.

---

## 2. Python Concepts for Beginners

Let's review the fundamental Python programming patterns used in today's implementation:

### 1. Dictionary-Backed RBAC Access Policies
We represent Zero-Trust access control lists using dictionaries mapping string SPIFFE identity URIs to Python `set` collections of allowed HTTP endpoint paths:
```python
from typing import Dict, Set

# Map workload SPIFFE ID to authorized endpoints
rbac_policies: Dict[str, Set[str]] = {
    "spiffe://prod.internal/ns/finance/sa/payment-worker": {"/api/v1/charge", "/api/v1/refund"}
}
```

### 2. Context Separation in Cryptographic Signatures
To prevent cross-protocol signature substitution attacks, TLS 1.3 prepends an explicit disambiguating ASCII context string prior to hashing and signing:
```python
# Context separation string ensures signature cannot be replayed in other protocols
context_string = b"TLS 1.3, client CertificateVerify" + b"\x00" + transcript_hash
```

### 3. Proof of Possession Verification
A client cannot simply steal a public certificate; they must produce a signature that can only be generated using their private key. We verify this using constant-time comparison:
```python
import hmac

expected_sig = hmac.new(client_cert.public_key + b"_priv", context_string, hashlib.sha256).digest()
is_valid = hmac.compare_digest(client_verify_signature, expected_sig)
```

---

## 3. Step-by-Step Code Walkthrough

Our lab script `mutual_tls_certificate_verify_engine.py` consists of several modular components:

1. **`ClientCertificate`**: Dataclass modeling an X.509 client certificate containing serial number, issuer, validity window, SPIFFE identity URI, public key, and CA signature.
2. **`ClientIdentityAgent`**:
   - Represents the client workload.
   - `sign_handshake_transcript(transcript_hash)`: Computes the `CertificateVerify` signature binding the client's private key to the handshake transcript.
3. **`ZeroTrustServer`**:
   - `verify_mtls_handshake(cert, signature, transcript_hash, current_time)`: Enforces 4 levels of validation: temporal validity, issuer root CA trust, certificate signature integrity, and proof-of-possession transcript signature check. Returns the authenticated SPIFFE ID.
   - `authorize_request(spiffe_id, endpoint)`: Evaluates fine-grained RBAC rules to decide whether the caller may access the endpoint.
4. **`main()`**: Sets up root CAs, provisions payment and analytics service identities, executes successful mTLS negotiations, verifies RBAC enforcement, and asserts rejection of untrusted certificates and tampered signatures.

---

## 4. How to Run & Expected Output

Run the script from your terminal using Python 3:

```bash
python 02-computer-networks-from-scratch/code/day-69/mutual_tls_certificate_verify_engine.py
```

Expected terminal output:
```text
[+] Initializing Zero-Trust Mutual TLS (mTLS) Testbed...
[+] mTLS handshake verified successfully! Authenticated Identity: spiffe://prod.internal/ns/finance/sa/payment-worker
[+] Authorized request: Payment worker permitted to call /api/v1/charge
[+] Zero-Trust policy correctly denied access to unauthorized endpoint.
[+] Untrusted client rejected: UNTRUSTED CLIENT CA: Issuer 'Rogue Hacker CA' != trusted 'Zero-Gap Mesh Root CA'
[+] Forged client signature rejected: CERTIFICATE_VERIFY FAILED: Client failed to prove possession of private key!
[*] All mTLS and Zero-Trust RBAC test assertions passed successfully!
```

---

## 5. Common Python Errors & Troubleshooting

1. **`ValueError: UNTRUSTED CLIENT CA`**:
   - *Cause*: The client presented a certificate signed by an authority not present in the server's trusted CA bundle.
   - *Fix*: Distribute the internal mesh CA root certificate to all participating workloads.
2. **`ValueError: CERTIFICATE_VERIFY FAILED`**:
   - *Cause*: The client's private key does not match the public key in the client certificate, or the transcript hash was corrupted.
   - *Fix*: Ensure the private key corresponds to the leaf certificate and that all handshake records are hashed in identical order.
3. **`KeyError: spiffe_id not found`**:
   - *Cause*: Attempting to access an RBAC policy dictionary without checking if the identity exists.
   - *Fix*: Use `spiffe_id in self.rbac_policies` or `self.rbac_policies.get(spiffe_id, set())`.

---

## 6. Beginner Exercises & Challenges

1. **Challenge 1: Namespace-Level Wildcard RBAC**: Extend `authorize_request` to support wildcard namespace matching (e.g. `spiffe://prod.internal/ns/finance/*` can access finance endpoints).
2. **Challenge 2: Short-Lived Ephemeral SVIDs**: Implement an automated certificate renewal loop that refreshes client certificates every 60 minutes, simulating HashiCorp Vault or SPIRE SVID rotation.
3. **Challenge 3: Certificate Posture Validation**: Add client certificate extension checks verifying attributes like hardware-backed HSM storage or device compliance tags before granting access.
