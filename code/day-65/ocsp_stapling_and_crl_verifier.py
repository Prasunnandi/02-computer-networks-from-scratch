"""
Certificate Revocation, CRL & OCSP Stapling Engine
Pure Python standard library implementation of Certificate Revocation Lists (CRL),
Online Certificate Status Protocol (OCSP), OCSP Stapling caching, and revocation policies.
"""

import enum
import hashlib
import hmac
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


class RevocationReason(enum.Enum):
    UNSPECIFIED = 0
    KEY_COMPROMISE = 1
    CA_COMPROMISE = 2
    AFFILIATION_CHANGED = 3
    SUPERSEDED = 4
    CESSATION_OF_OPERATION = 5
    CERTIFICATE_HOLD = 6


class CertStatus(enum.Enum):
    GOOD = 0
    REVOKED = 1
    UNKNOWN = 2


@dataclass
class RevokedEntry:
    serial_number: int
    revocation_time: float
    reason: RevocationReason


@dataclass
class CertificateRevocationList:
    issuer_cn: str
    this_update: float
    next_update: float
    revoked_certs: Dict[int, RevokedEntry] = field(default_factory=dict)
    signature: bytes = b""

    def sign(self, ca_priv_key: bytes):
        payload = f"CRL|ISSUER={self.issuer_cn}|THIS={int(self.this_update)}|NEXT={int(self.next_update)}|COUNT={len(self.revoked_certs)}".encode("utf-8")
        self.signature = hmac.new(ca_priv_key, payload, hashlib.sha256).digest()

    def is_revoked(self, serial: int, check_time: float) -> Tuple[bool, Optional[RevokedEntry]]:
        if check_time > self.next_update:
            raise ValueError("STALE CRL: Current time exceeds next_update threshold.")
        if serial in self.revoked_certs:
            return True, self.revoked_certs[serial]
        return False, None


@dataclass
class OCSPResponse:
    serial_number: int
    status: CertStatus
    this_update: float
    next_update: float
    revocation_reason: Optional[RevocationReason] = None
    signature: bytes = b""

    def sign(self, responder_priv_key: bytes):
        payload = f"OCSP|SN={self.serial_number}|STAT={self.status.name}|THIS={int(self.this_update)}|NEXT={int(self.next_update)}".encode("utf-8")
        self.signature = hmac.new(responder_priv_key, payload, hashlib.sha256).digest()

    def verify_signature(self, responder_pub_key: bytes) -> bool:
        payload = f"OCSP|SN={self.serial_number}|STAT={self.status.name}|THIS={int(self.this_update)}|NEXT={int(self.next_update)}".encode("utf-8")
        expected = hmac.new(responder_pub_key + b"_priv", payload, hashlib.sha256).digest()
        return hmac.compare_digest(self.signature, expected)


class OCSPResponder:
    """Simulates an authoritative CA OCSP responder answering real-time status queries."""

    def __init__(self, ca_cn: str, ca_priv_key: bytes, ca_pub_key: bytes):
        self.ca_cn = ca_cn
        self.ca_priv_key = ca_priv_key
        self.ca_pub_key = ca_pub_key
        self.registry: Dict[int, Tuple[CertStatus, Optional[RevocationReason]]] = {}

    def register_certificate(self, serial: int, status: CertStatus = CertStatus.GOOD, reason: Optional[RevocationReason] = None):
        self.registry[serial] = (status, reason)

    def revoke_certificate(self, serial: int, reason: RevocationReason = RevocationReason.KEY_COMPROMISE):
        self.registry[serial] = (CertStatus.REVOKED, reason)

    def query(self, serial: int, validity_duration: float = 3600.0) -> OCSPResponse:
        now = time.time()
        if serial not in self.registry:
            status, reason = CertStatus.UNKNOWN, None
        else:
            status, reason = self.registry[serial]

        resp = OCSPResponse(
            serial_number=serial,
            status=status,
            this_update=now,
            next_update=now + validity_duration,
            revocation_reason=reason
        )
        resp.sign(self.ca_priv_key)
        return resp


class TLSServerWithStapling:
    """TLS Server maintaining an active OCSP Staple cache to present during handshakes."""

    def __init__(self, server_serial: int, responder: OCSPResponder):
        self.serial = server_serial
        self.responder = responder
        self.cached_staple: Optional[OCSPResponse] = None

    def refresh_staple(self):
        """Fetch fresh OCSP response from CA responder."""
        self.cached_staple = self.responder.query(self.serial)

    def get_handshake_staple(self, current_time: float) -> Optional[OCSPResponse]:
        """Return cached staple, refreshing if missing or expired."""
        if self.cached_staple is None or current_time >= self.cached_staple.next_update:
            self.refresh_staple()
        return self.cached_staple


class RevocationPolicy(enum.Enum):
    SOFT_FAIL = 0  # Ignore missing revocation info, fail only on confirmed revoked
    HARD_FAIL = 1  # Strictly abort if fresh revocation evidence is absent


class TLSClientRevocationVerifier:
    """Client verifying OCSP staples and CRLs during TLS connection establishment."""

    def __init__(self, policy: RevocationPolicy, responder_pub_key: bytes):
        self.policy = policy
        self.responder_pub_key = responder_pub_key

    def verify_stapled_response(self, staple: Optional[OCSPResponse], expected_serial: int, current_time: float) -> bool:
        """Validate OCSP staple delivered inside TLS CertificateStatus message."""
        if staple is None:
            if self.policy == RevocationPolicy.HARD_FAIL:
                raise ValueError("HARD-FAIL REVOCATION ERROR: No OCSP staple delivered by server!")
            return True  # Soft-fail permits connection

        # Verify serial match
        if staple.serial_number != expected_serial:
            raise ValueError(f"STAPLE MISMATCH: Response serial {staple.serial_number} != expected {expected_serial}")

        # Check temporal freshness with 60-second clock-skew allowance
        clock_skew = 60.0
        if current_time < (staple.this_update - clock_skew) or current_time > (staple.next_update + clock_skew):
            raise ValueError(f"EXPIRED OCSP STAPLE: Time {current_time} outside [{staple.this_update}, {staple.next_update}]")

        # Verify signature
        if not staple.verify_signature(self.responder_pub_key):
            raise ValueError("INVALID OCSP STAPLE SIGNATURE: Responder signature failed verification!")

        # Evaluate certificate status
        if staple.status == CertStatus.REVOKED:
            raise ValueError(f"CERTIFICATE REVOKED: Reason={staple.revocation_reason}")
        if staple.status == CertStatus.UNKNOWN and self.policy == RevocationPolicy.HARD_FAIL:
            raise ValueError("HARD-FAIL: OCSP status is UNKNOWN.")

        return True


def main():
    print("[+] Initializing PKI Revocation Testbed (CRL & OCSP Stapling)...")
    ca_pub = b"enterprise_ca_root_pub"
    ca_priv = ca_pub + b"_priv"
    now = time.time()

    # 1. Test Certificate Revocation List (CRL)
    crl = CertificateRevocationList(
        issuer_cn="Zero-Gap Root CA",
        this_update=now - 300,
        next_update=now + 86400
    )
    crl.revoked_certs[77701] = RevokedEntry(77701, now - 1000, RevocationReason.KEY_COMPROMISE)
    crl.sign(ca_priv)

    is_rev, entry = crl.is_revoked(77701, now)
    assert is_rev is True, "Serial 77701 must be reported as revoked"
    assert entry.reason == RevocationReason.KEY_COMPROMISE

    is_rev_good, _ = crl.is_revoked(77702, now)
    assert is_rev_good is False, "Serial 77702 must not be revoked"
    print("[+] CRL lookup verified successfully for revoked and good serial numbers.")

    # 2. Test OCSP Responder & Server Stapling
    responder = OCSPResponder("Zero-Gap Root CA", ca_priv, ca_pub)
    server_serial = 88801
    responder.register_certificate(server_serial, CertStatus.GOOD)

    server = TLSServerWithStapling(server_serial, responder)
    staple = server.get_handshake_staple(now)
    assert staple is not None, "Server must obtain initial staple"
    assert staple.status == CertStatus.GOOD
    print(f"[*] Server obtained valid OCSP staple for SN {server_serial}: Status={staple.status.name}")

    # 3. Client Verifier (Good connection)
    client_hard = TLSClientRevocationVerifier(RevocationPolicy.HARD_FAIL, ca_pub)
    assert client_hard.verify_stapled_response(staple, server_serial, now) is True
    print("[+] Client successfully verified valid OCSP staple under HARD_FAIL policy.")

    # 4. Certificate Compromise & Real-Time Revocation Test
    print("[*] Simulating emergency key compromise on server certificate...")
    responder.revoke_certificate(server_serial, RevocationReason.KEY_COMPROMISE)
    server.refresh_staple()  # Server updates cache
    revoked_staple = server.get_handshake_staple(now)

    revocation_caught = False
    try:
        client_hard.verify_stapled_response(revoked_staple, server_serial, now)
    except ValueError as e:
        revocation_caught = True
        print(f"[+] Client correctly blocked connection to compromised server: {e}")
    assert revocation_caught, "Client must immediately reject revoked certificate"

    # 5. Soft-Fail vs Hard-Fail Policy Comparison (Missing Staple)
    client_soft = TLSClientRevocationVerifier(RevocationPolicy.SOFT_FAIL, ca_pub)
    assert client_soft.verify_stapled_response(None, server_serial, now) is True
    print("[+] Soft-fail client permits connection when staple is absent.")

    hard_fail_caught = False
    try:
        client_hard.verify_stapled_response(None, server_serial, now)
    except ValueError as e:
        hard_fail_caught = True
        print(f"[+] Hard-fail client rejected missing staple: {e}")
    assert hard_fail_caught, "Hard-fail policy must reject missing staple"

    print("[*] All CRL, OCSP responder, and stapling verifier assertions passed successfully!")


if __name__ == "__main__":
    main()
