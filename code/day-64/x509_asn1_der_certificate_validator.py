"""
X.509 Certificate Chain Validator & ASN.1 DER Parser
Pure Python standard library implementation of ASN.1 DER TLV parsing,
X.509 certificate path validation, temporal checks, and SAN verification.
"""

import hashlib
import hmac
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


# ASN.1 Universal Tags
TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_PRINTABLE_STRING = 0x13
TAG_UTC_TIME = 0x17
TAG_SEQUENCE = 0x30
TAG_SET = 0x31


@dataclass
class Asn1Tlv:
    """Represents an ASN.1 Tag-Length-Value triple."""
    tag: int
    length: int
    value: bytes
    children: List["Asn1Tlv"] = field(default_factory=list)


def parse_der_length(data: bytes, offset: int) -> Tuple[int, int]:
    """Parse DER length field. Returns (length_value, new_offset)."""
    if offset >= len(data):
        raise ValueError("Unexpected end of data reading length")
    first = data[offset]
    offset += 1
    if (first & 0x80) == 0:
        # Short form (0..127)
        return first, offset
    # Long form
    num_bytes = first & 0x7F
    if num_bytes == 0 or offset + num_bytes > len(data):
        raise ValueError("Invalid DER long form length")
    length = int.from_bytes(data[offset:offset + num_bytes], byteorder="big")
    return length, offset + num_bytes


def parse_asn1_der(data: bytes, offset: int = 0) -> Tuple[Asn1Tlv, int]:
    """Recursively parse an ASN.1 DER data structure."""
    if offset >= len(data):
        raise ValueError("Offset exceeds data length")
    tag = data[offset]
    offset += 1
    length, offset = parse_der_length(data, offset)
    val = data[offset:offset + length]
    new_offset = offset + length

    node = Asn1Tlv(tag=tag, length=length, value=val)
    # If constructed type (e.g. SEQUENCE or SET)
    if (tag & 0x20) != 0 or tag == TAG_SEQUENCE or tag == TAG_SET:
        sub_offset = 0
        while sub_offset < len(val):
            child, sub_offset = parse_asn1_der(val, sub_offset)
            node.children.append(child)

    return node, new_offset


def encode_der_tlv(tag: int, value: bytes) -> bytes:
    """Encode value into DER TLV format."""
    length = len(value)
    if length <= 127:
        len_bytes = bytes([length])
    else:
        # Long form
        b = length.to_bytes((length.bit_length() + 7) // 8, byteorder="big")
        len_bytes = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + len_bytes + value


@dataclass
class X509Certificate:
    """In-memory model of an X.509 Public Key Certificate."""
    serial_number: int
    subject_cn: str
    issuer_cn: str
    not_before: float
    not_after: float
    is_ca: bool
    sans: List[str]
    public_key: bytes
    signature: bytes = b""

    def get_tbs_bytes(self) -> bytes:
        """Serialize To-Be-Signed (TBS) certificate bytes."""
        payload = (
            f"SERIAL={self.serial_number}|SUBJ={self.subject_cn}|"
            f"ISSUER={self.issuer_cn}|NB={int(self.not_before)}|NA={int(self.not_after)}|"
            f"IS_CA={self.is_ca}|SANS={','.join(self.sans)}|PUB={self.public_key.hex()}"
        ).encode("utf-8")
        return encode_der_tlv(TAG_SEQUENCE, payload)

    def sign(self, issuer_private_key: bytes):
        """Sign TBS bytes with issuer's private key using HMAC-SHA256 simulation."""
        tbs = self.get_tbs_bytes()
        self.signature = hmac.new(issuer_private_key, tbs, hashlib.sha256).digest()

    def verify_signature(self, issuer_public_key: bytes) -> bool:
        """Verify signature using issuer's public key."""
        tbs = self.get_tbs_bytes()
        # In our simulated PKI, issuer_private_key = issuer_public_key + b"_priv"
        expected = hmac.new(issuer_public_key + b"_priv", tbs, hashlib.sha256).digest()
        diff = 0
        for b1, b2 in zip(self.signature, expected):
            diff |= b1 ^ b2
        return diff == 0 and len(self.signature) == len(expected)


class X509ChainValidator:
    """Validates certificate trust chains, validity dates, CA constraints, and SAN hostnames."""

    def __init__(self, trust_anchors: List[X509Certificate]):
        self.trust_anchors = {anchor.subject_cn: anchor for anchor in trust_anchors}

    def validate_hostname(self, cert: X509Certificate, target_hostname: str) -> bool:
        """Match target hostname against Subject CN and Subject Alternative Names."""
        names = cert.sans if cert.sans else [cert.subject_cn]
        target = target_hostname.lower()
        for name in names:
            name = name.lower()
            if name == target:
                return True
            # Wildcard matching (e.g. *.example.com)
            if name.startswith("*.") and target.count(".") >= 2:
                suffix = name[2:]
                if target.endswith(suffix) and target.count(".") == suffix.count(".") + 1:
                    return True
        return False

    def validate_chain(self, chain: List[X509Certificate], target_hostname: str, current_time: Optional[float] = None) -> bool:
        """Validate entire chain from leaf (index 0) up to trusted root."""
        if not chain:
            raise ValueError("Certificate chain cannot be empty.")
        if current_time is None:
            current_time = time.time()

        leaf = chain[0]

        # 1. Hostname validation on leaf
        if not self.validate_hostname(leaf, target_hostname):
            raise ValueError(f"HOSTNAME MISMATCH: Cert SANs {leaf.sans} do not match target '{target_hostname}'")

        # 2. Iterate and validate each certificate in the path
        for i in range(len(chain)):
            current = chain[i]

            # Temporal check
            if current_time < current.not_before:
                raise ValueError(f"CERT NOT YET VALID: '{current.subject_cn}' valid from {current.not_before}")
            if current_time > current.not_after:
                raise ValueError(f"CERT EXPIRED: '{current.subject_cn}' expired at {current.not_after}")

            # Parent resolution
            if i + 1 < len(chain):
                issuer_cert = chain[i + 1]
                if current.issuer_cn != issuer_cert.subject_cn:
                    raise ValueError(f"CHAIN BREAK: '{current.subject_cn}' issuer '{current.issuer_cn}' != parent '{issuer_cert.subject_cn}'")

                # Basic constraints check on issuer
                if not issuer_cert.is_ca:
                    raise ValueError(f"BASIC CONSTRAINTS VIOLATION: Parent '{issuer_cert.subject_cn}' is not a CA!")

                # Signature verification
                if not current.verify_signature(issuer_cert.public_key):
                    raise ValueError(f"SIGNATURE VERIFICATION FAILED on '{current.subject_cn}' signed by '{issuer_cert.subject_cn}'")
            else:
                # Top of provided chain must match a trust anchor
                if current.issuer_cn not in self.trust_anchors:
                    raise ValueError(f"UNTRUSTED ROOT: Certificate '{current.subject_cn}' signed by unknown root '{current.issuer_cn}'")

                anchor = self.trust_anchors[current.issuer_cn]
                if not current.verify_signature(anchor.public_key):
                    raise ValueError(f"ROOT SIGNATURE INVALID for '{current.subject_cn}'")

        return True


def main():
    print("[+] Testing ASN.1 DER TLV Parsing...")
    # Test ASN.1 DER TLV encoding and decoding
    test_val = b"Zero-Gap Networks"
    encoded_tlv = encode_der_tlv(TAG_PRINTABLE_STRING, test_val)
    parsed_node, offset = parse_asn1_der(encoded_tlv)
    assert parsed_node.tag == TAG_PRINTABLE_STRING
    assert parsed_node.value == test_val
    print(f"[*] ASN.1 DER TLV round-trip parsed successfully: Tag={parsed_node.tag}, Len={parsed_node.length}")

    # Build a 3-tier PKI: Root CA -> Intermediate CA -> Leaf
    now = time.time()
    day = 86400

    # 1. Root CA (Trust Anchor)
    root_ca = X509Certificate(
        serial_number=1001,
        subject_cn="Zero-Gap Root CA",
        issuer_cn="Zero-Gap Root CA",
        not_before=now - (365 * day),
        not_after=now + (3650 * day),
        is_ca=True,
        sans=[],
        public_key=b"root_ca_pub_9999"
    )
    root_ca.sign(root_ca.public_key + b"_priv")  # Self-signed

    # 2. Intermediate CA
    inter_ca = X509Certificate(
        serial_number=2001,
        subject_cn="Zero-Gap Intermediate CA",
        issuer_cn="Zero-Gap Root CA",
        not_before=now - (180 * day),
        not_after=now + (1825 * day),
        is_ca=True,
        sans=[],
        public_key=b"intermediate_ca_pub_8888"
    )
    inter_ca.sign(root_ca.public_key + b"_priv")  # Signed by Root

    # 3. Leaf / End-Entity Certificate
    leaf_cert = X509Certificate(
        serial_number=3001,
        subject_cn="api.zerogap.internal",
        issuer_cn="Zero-Gap Intermediate CA",
        not_before=now - (10 * day),
        not_after=now + (80 * day),
        is_ca=False,
        sans=["api.zerogap.internal", "*.service.zerogap.internal"],
        public_key=b"leaf_pub_7777"
    )
    leaf_cert.sign(inter_ca.public_key + b"_priv")  # Signed by Intermediate

    # Validator initialized with Root CA
    validator = X509ChainValidator(trust_anchors=[root_ca])

    # Test 1: Valid Chain & Hostname Validation
    chain = [leaf_cert, inter_ca]
    assert validator.validate_chain(chain, "api.zerogap.internal") is True
    assert validator.validate_chain(chain, "auth.service.zerogap.internal") is True
    print("[+] Valid certificate chain and wildcard SANs verified successfully!")

    # Test 2: Hostname Mismatch Detection
    mismatch_caught = False
    try:
        validator.validate_chain(chain, "attacker.com")
    except ValueError as e:
        mismatch_caught = True
        print(f"[+] Caught hostname mismatch: {e}")
    assert mismatch_caught, "Hostname mismatch must be rejected"

    # Test 3: Expired Certificate Rejection
    expired_caught = False
    future_time = now + (90 * day)  # Past leaf expiry
    try:
        validator.validate_chain(chain, "api.zerogap.internal", current_time=future_time)
    except ValueError as e:
        expired_caught = True
        print(f"[+] Caught expired cert: {e}")
    assert expired_caught, "Expired certificate must be rejected"

    # Test 4: Basic Constraints Violation (Leaf acting as CA)
    bogus_cert = X509Certificate(
        serial_number=4001,
        subject_cn="fake.corp",
        issuer_cn="api.zerogap.internal",  # Issued by non-CA leaf!
        not_before=now - (5 * day),
        not_after=now + (30 * day),
        is_ca=False,
        sans=["fake.corp"],
        public_key=b"bogus_pub_1111"
    )
    bogus_cert.sign(leaf_cert.public_key + b"_priv")
    bogus_chain = [bogus_cert, leaf_cert, inter_ca]

    basic_constraint_caught = False
    try:
        validator.validate_chain(bogus_chain, "fake.corp")
    except ValueError as e:
        basic_constraint_caught = True
        print(f"[+] Caught CA basic constraint violation: {e}")
    assert basic_constraint_caught, "Non-CA issuer must fail validation"

    print("[*] All X.509 ASN.1 DER and PKI chain validation test assertions passed!")


if __name__ == "__main__":
    main()
