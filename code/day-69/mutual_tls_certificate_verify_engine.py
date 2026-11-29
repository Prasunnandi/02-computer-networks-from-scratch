"""
Mutual TLS (mTLS) CertificateVerify & Zero-Trust RBAC Engine
Pure Python standard library implementation of mTLS client authentication,
handshake transcript CertificateVerify signing, SPIFFE ID extraction, and zero-trust authorization.
"""

import hashlib
import hmac
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class ClientCertificate:
    serial_number: int
    subject_cn: str
    issuer_cn: str
    not_before: float
    not_after: float
    spiffe_id: str
    public_key: bytes
    signature: bytes = b""

    def get_tbs_bytes(self) -> bytes:
        payload = f"SN={self.serial_number}|SUBJ={self.subject_cn}|ISSUER={self.issuer_cn}|SPIFFE={self.spiffe_id}|PUB={self.public_key.hex()}".encode("utf-8")
        return payload

    def sign(self, ca_priv_key: bytes):
        self.signature = hmac.new(ca_priv_key, self.get_tbs_bytes(), hashlib.sha256).digest()

    def verify_cert(self, ca_pub_key: bytes) -> bool:
        expected = hmac.new(ca_pub_key + b"_priv", self.get_tbs_bytes(), hashlib.sha256).digest()
        return hmac.compare_digest(self.signature, expected)


class ClientIdentityAgent:
    """Simulates a service workload client capable of responding to TLS CertificateRequest."""

    def __init__(self, cert: ClientCertificate, client_priv_key: bytes):
        self.cert = cert
        self.client_priv_key = client_priv_key

    def sign_handshake_transcript(self, transcript_hash: bytes) -> bytes:
        """
        Creates TLS 1.3 CertificateVerify message:
        Signs transcript hash using client's private key.
        """
        context_string = b"TLS 1.3, client CertificateVerify" + b"\x00" + transcript_hash
        return hmac.new(self.client_priv_key, context_string, hashlib.sha256).digest()


class ZeroTrustServer:
    """Enforces mutual TLS authentication and SPIFFE-based Zero-Trust RBAC."""

    def __init__(self, trusted_ca_cn: str, trusted_ca_pub_key: bytes):
        self.ca_cn = trusted_ca_cn
        self.ca_pub_key = trusted_ca_pub_key
        # RBAC Policy: SpiffeID -> Set of permitted endpoint actions
        self.rbac_policies: Dict[str, Set[str]] = {}

    def add_rbac_rule(self, spiffe_id: str, allowed_endpoints: Set[str]):
        self.rbac_policies[spiffe_id] = allowed_endpoints

    def verify_mtls_handshake(
        self,
        client_cert: ClientCertificate,
        client_verify_signature: bytes,
        transcript_hash: bytes,
        current_time: float
    ) -> str:
        """
        Validates client certificate and CertificateVerify signature.
        Returns authenticated SPIFFE ID.
        """
        # 1. Temporal check
        if current_time < client_cert.not_before or current_time > client_cert.not_after:
            raise ValueError(f"CLIENT CERT EXPIRED: Certificate validity window violated.")

        # 2. Issuer check
        if client_cert.issuer_cn != self.ca_cn:
            raise ValueError(f"UNTRUSTED CLIENT CA: Issuer '{client_cert.issuer_cn}' != trusted '{self.ca_cn}'")

        # 3. Certificate signature check
        if not client_cert.verify_cert(self.ca_pub_key):
            raise ValueError("INVALID CLIENT CERT SIGNATURE: Certificate not signed by trusted CA!")

        # 4. Verify CertificateVerify signature over handshake transcript
        context_string = b"TLS 1.3, client CertificateVerify" + b"\x00" + transcript_hash
        expected_sig = hmac.new(client_cert.public_key + b"_priv", context_string, hashlib.sha256).digest()
        if not hmac.compare_digest(client_verify_signature, expected_sig):
            raise ValueError("CERTIFICATE_VERIFY FAILED: Client failed to prove possession of private key!")

        return client_cert.spiffe_id

    def authorize_request(self, spiffe_id: str, requested_endpoint: str) -> bool:
        """Evaluates whether authenticated workload identity is authorized for resource."""
        if spiffe_id not in self.rbac_policies:
            return False
        return requested_endpoint in self.rbac_policies[spiffe_id]


def main():
    print("[+] Initializing Zero-Trust Mutual TLS (mTLS) Testbed...")
    now = time.time()
    ca_cn = "Zero-Gap Mesh Root CA"
    ca_pub = b"mesh_root_ca_pub"
    ca_priv = ca_pub + b"_priv"

    # Setup Server with RBAC policies
    server = ZeroTrustServer(ca_cn, ca_pub)
    payment_spiffe = "spiffe://prod.internal/ns/finance/sa/payment-worker"
    analytics_spiffe = "spiffe://prod.internal/ns/analytics/sa/report-generator"

    server.add_rbac_rule(payment_spiffe, {"/api/v1/charge", "/api/v1/refund"})
    server.add_rbac_rule(analytics_spiffe, {"/api/v1/read-metrics"})

    # Setup Valid Client (Payment Service)
    client_pub = b"payment_worker_pub"
    client_priv = client_pub + b"_priv"
    payment_cert = ClientCertificate(
        serial_number=9001,
        subject_cn="payment-worker.finance.internal",
        issuer_cn=ca_cn,
        not_before=now - 1000,
        not_after=now + 86400,
        spiffe_id=payment_spiffe,
        public_key=client_pub
    )
    payment_cert.sign(ca_priv)

    client_agent = ClientIdentityAgent(payment_cert, client_priv)

    # 1. Simulate Handshake Transcript
    transcript_hash = hashlib.sha256(b"CLIENT_HELLO || SERVER_HELLO || CERT_REQUEST").digest()
    client_sig = client_agent.sign_handshake_transcript(transcript_hash)

    # 2. Server verifies mTLS handshake
    spiffe_id = server.verify_mtls_handshake(payment_cert, client_sig, transcript_hash, now)
    assert spiffe_id == payment_spiffe, "Authenticated SPIFFE ID must match certificate"
    print(f"[+] mTLS handshake verified successfully! Authenticated Identity: {spiffe_id}")

    # 3. RBAC Authorization: Payment Service accessing /api/v1/charge (Permitted)
    assert server.authorize_request(spiffe_id, "/api/v1/charge") is True
    print("[+] Authorized request: Payment worker permitted to call /api/v1/charge")

    # 4. RBAC Authorization: Payment Service accessing unauthorized endpoint (Denied)
    assert server.authorize_request(spiffe_id, "/api/v1/admin-wipe") is False
    print("[+] Zero-Trust policy correctly denied access to unauthorized endpoint.")

    # 5. Untrusted Client Test (Untrusted CA)
    bogus_cert = ClientCertificate(
        serial_number=9999,
        subject_cn="rogue-service",
        issuer_cn="Rogue Hacker CA",
        not_before=now - 1000,
        not_after=now + 86400,
        spiffe_id="spiffe://rogue.internal/sa/hacker",
        public_key=b"rogue_pub"
    )
    bogus_cert.sign(b"rogue_priv")
    bogus_sig = hmac.new(b"rogue_pub_priv", b"TLS 1.3, client CertificateVerify\x00" + transcript_hash, hashlib.sha256).digest()

    untrusted_caught = False
    try:
        server.verify_mtls_handshake(bogus_cert, bogus_sig, transcript_hash, now)
    except ValueError as e:
        untrusted_caught = True
        print(f"[+] Untrusted client rejected: {e}")
    assert untrusted_caught, "Client from unknown CA must be rejected"

    # 6. Tampered CertificateVerify Signature Test
    corrupt_sig = bytearray(client_sig)
    corrupt_sig[0] ^= 0x01
    sig_fail_caught = False
    try:
        server.verify_mtls_handshake(payment_cert, bytes(corrupt_sig), transcript_hash, now)
    except ValueError as e:
        sig_fail_caught = True
        print(f"[+] Forged client signature rejected: {e}")
    assert sig_fail_caught, "Forged CertificateVerify signature must be rejected"

    print("[*] All mTLS and Zero-Trust RBAC test assertions passed successfully!")


if __name__ == "__main__":
    main()
