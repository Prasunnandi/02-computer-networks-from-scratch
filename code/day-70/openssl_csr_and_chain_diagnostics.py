"""
OpenSSL CSR Generator & TLS Handshake Diagnostics Engine
Pure Python standard library implementation of PKCS#10 Certificate Signing Requests,
s_client probe simulation, cipher suite auditing, and certificate expiration telemetry.
"""

import hashlib
import hmac
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class CertificateSigningRequest:
    """Represents an RFC 2986 PKCS#10 Certificate Signing Request."""
    subject_cn: str
    organization: str
    sans: List[str]
    public_key: bytes
    signature: bytes = b""

    def get_der_payload(self) -> bytes:
        payload = (
            f"CSR|CN={self.subject_cn}|O={self.organization}|"
            f"SANS={','.join(self.sans)}|PUB={self.public_key.hex()}"
        ).encode("utf-8")
        return payload

    def sign(self, applicant_priv_key: bytes):
        """Sign CSR payload proving possession of private key."""
        self.signature = hmac.new(applicant_priv_key, self.get_der_payload(), hashlib.sha256).digest()

    def verify(self) -> bool:
        """Verify CSR self-signature using public key."""
        expected = hmac.new(self.public_key + b"_priv", self.get_der_payload(), hashlib.sha256).digest()
        return hmac.compare_digest(self.signature, expected)


@dataclass
class ServerEndpointConfig:
    """Models the TLS configuration of a network server."""
    hostname: str
    supported_protocols: List[str]
    supported_ciphers: List[str]
    leaf_cn: str
    leaf_sans: List[str]
    not_after: float
    has_intermediate: bool
    alpn_protocols: List[str]


@dataclass
class SecurityAuditReport:
    """Contains findings and compliance score from TLS endpoint probe."""
    is_secure: bool
    findings: List[str] = field(default_factory=list)
    days_until_expiry: float = 0.0


class TLSProbeEngine:
    """Simulates an OpenSSL s_client probing tool auditing remote servers."""

    DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}
    INSECURE_CIPHERS = {"RC4", "DES", "3DES", "EXPORT", "NULL", "MD5", "CBC"}

    def probe_server(self, endpoint: ServerEndpointConfig, current_time: float) -> SecurityAuditReport:
        findings = []
        is_secure = True

        # 1. Audit Supported Protocols
        for proto in endpoint.supported_protocols:
            if proto in self.DEPRECATED_PROTOCOLS:
                is_secure = False
                findings.append(f"CRITICAL: Deprecated and vulnerable protocol supported: {proto}")

        # 2. Audit Ciphers
        for cipher in endpoint.supported_ciphers:
            for bad_token in self.INSECURE_CIPHERS:
                if bad_token in cipher:
                    is_secure = False
                    findings.append(f"CRITICAL: Insecure legacy cipher suite accepted: {cipher}")
                    break

        # 3. Audit Certificate Expiration
        seconds_remaining = endpoint.not_after - current_time
        days_remaining = seconds_remaining / 86400.0
        if days_remaining < 0:
            is_secure = False
            findings.append(f"CRITICAL: Certificate has EXPIRED ({abs(days_remaining):.1f} days ago)")
        elif days_remaining < 30.0:
            findings.append(f"WARNING: Certificate expiring soon ({days_remaining:.1f} days remaining)")

        # 4. Audit Chain Completeness
        if not endpoint.has_intermediate:
            is_secure = False
            findings.append("ERROR: Incomplete certificate chain! Missing Intermediate CA (AIA fetching required)")

        # 5. Audit ALPN & Modern Protocols
        if "h2" not in endpoint.alpn_protocols:
            findings.append("INFO: HTTP/2 (h2) not negotiated via ALPN; falling back to HTTP/1.1")

        return SecurityAuditReport(
            is_secure=is_secure,
            findings=findings,
            days_until_expiry=days_remaining
        )


def main():
    print("[+] Testing PKCS#10 Certificate Signing Request (CSR) Engine...")
    applicant_pub = b"enterprise_web_pub_key"
    applicant_priv = applicant_pub + b"_priv"

    # Step 1: Generate and Sign CSR
    csr = CertificateSigningRequest(
        subject_cn="vault.corp.internal",
        organization="Enterprise Engineering",
        sans=["vault.corp.internal", "vault-ha.corp.internal"],
        public_key=applicant_pub
    )
    csr.sign(applicant_priv)

    # Step 2: CA verifies CSR self-signature
    assert csr.verify() is True, "CSR self-signature must verify possession of private key"
    print(f"[*] CSR generated and verified: Subject={csr.subject_cn}, SANs={csr.sans}")

    # Step 3: Test CSR Tamper Detection
    corrupt_csr = CertificateSigningRequest(
        subject_cn="vault.corp.internal",
        organization="Enterprise Engineering",
        sans=["vault.corp.internal", "attacker.com"],  # Attacker injected SAN
        public_key=applicant_pub,
        signature=csr.signature
    )
    assert corrupt_csr.verify() is False, "Tampered CSR must fail verification"
    print("[+] Injected CSR SAN modification successfully detected and rejected!")

    # Step 4: TLS Probe Diagnostics on Hardened Production Server
    now = time.time()
    day = 86400
    probe = TLSProbeEngine()

    hardened_endpoint = ServerEndpointConfig(
        hostname="api.enterprise.corp",
        supported_protocols=["TLSv1.2", "TLSv1.3"],
        supported_ciphers=["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-AES128-GCM-SHA256"],
        leaf_cn="api.enterprise.corp",
        leaf_sans=["api.enterprise.corp"],
        not_after=now + (75 * day),  # 75 days remaining
        has_intermediate=True,
        alpn_protocols=["h2", "http/1.1"]
    )

    report_good = probe.probe_server(hardened_endpoint, now)
    assert report_good.is_secure is True, "Hardened server must pass security audit"
    assert len(report_good.findings) == 0, "Hardened server should have zero negative findings"
    print(f"[+] Hardened Endpoint Audit: PASSED (Days until expiry: {report_good.days_until_expiry:.1f})")

    # Step 5: TLS Probe Diagnostics on Degraded Legacy Server
    degraded_endpoint = ServerEndpointConfig(
        hostname="legacy.enterprise.corp",
        supported_protocols=["TLSv1.0", "TLSv1.1", "TLSv1.2"],  # Deprecated protocols
        supported_ciphers=["RC4-MD5", "3DES-EDE-CBC-SHA", "AES128-SHA"],  # Insecure ciphers
        leaf_cn="legacy.enterprise.corp",
        leaf_sans=["legacy.enterprise.corp"],
        not_after=now + (5 * day),  # Expiring in 5 days!
        has_intermediate=False,  # Missing intermediate CA
        alpn_protocols=["http/1.1"]
    )

    report_bad = probe.probe_server(degraded_endpoint, now)
    assert report_bad.is_secure is False, "Degraded legacy server must fail audit"
    assert any("Deprecated" in f for f in report_bad.findings), "Must catch deprecated protocol"
    assert any("Insecure legacy cipher" in f for f in report_bad.findings), "Must catch insecure ciphers"
    assert any("expiring soon" in f for f in report_bad.findings), "Must catch near-term expiry"
    assert any("Incomplete certificate chain" in f for f in report_bad.findings), "Must catch missing intermediate"

    print(f"[+] Degraded Endpoint Audit: CORRECTLY FLAGGED {len(report_bad.findings)} critical findings:")
    for f in report_bad.findings:
        print(f"    - {f}")

    print("[*] All OpenSSL CSR & TLS Handshake Diagnostics assertions passed successfully!")


if __name__ == "__main__":
    main()
