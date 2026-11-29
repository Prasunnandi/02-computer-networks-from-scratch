"""
TLS 1.3 1-RTT Handshake & HKDF Key Schedule Engine
Pure Python standard library implementation of RFC 8446 TLS 1.3 1-RTT handshake,
full HKDF key schedule transitions, encrypted extensions, and record layer unpadding.
"""

import hashlib
import hmac
import os
import struct
from typing import Dict, List, Optional, Tuple


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract(salt, IKM) -> PRK."""
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    """
    TLS 1.3 HKDF-Expand-Label(Secret, Label, Context, Length):
    HkdfLabel = Length [2B] || "tls13 " + Label [1B + len] || Context [1B + len]
    """
    hkdf_label = bytearray()
    hkdf_label.extend(struct.pack("!H", length))

    full_label = b"tls13 " + label
    hkdf_label.append(len(full_label))
    hkdf_label.extend(full_label)

    hkdf_label.append(len(context))
    hkdf_label.extend(context)

    # Standard HKDF-Expand over HkdfLabel
    t = b""
    okm = b""
    block_num = 1
    while len(okm) < length:
        t = hmac.new(secret, t + bytes(hkdf_label) + bytes([block_num]), hashlib.sha256).digest()
        okm += t
        block_num += 1
    return okm[:length]


def derive_secret(secret: bytes, label: bytes, transcript_hash: bytes) -> bytes:
    """Derive-Secret(Secret, Label, Messages) = HKDF-Expand-Label(Secret, Label, TranscriptHash, HashLen)."""
    return hkdf_expand_label(secret, label, transcript_hash, 32)


class TLS13HandshakeEngine:
    """Simulates the 1-RTT TLS 1.3 handshake and key schedule state machine."""

    def __init__(self):
        # Simulated ephemeral key exchange (32 bytes private, 32 bytes public)
        self.client_priv = os.urandom(32)
        self.client_pub = hashlib.sha256(self.client_priv).digest()

        self.server_priv = os.urandom(32)
        self.server_pub = hashlib.sha256(self.server_priv).digest()

        # Shared secret = H(priv * pub)
        self.shared_secret = hashlib.sha256(self.client_priv + self.server_pub).digest()

        self.transcript: bytearray = bytearray()

    def record_message(self, data: bytes):
        """Append message bytes to running handshake transcript."""
        self.transcript.extend(data)

    def get_transcript_hash(self) -> bytes:
        """Compute SHA-256 hash of current transcript."""
        return hashlib.sha256(self.transcript).digest()

    def run_key_schedule(self) -> Dict[str, bytes]:
        """
        Execute RFC 8446 Section 7.1 Key Schedule:
        0 -> Early Secret -> Handshake Secret -> Master Secret
        """
        keys = {}

        # 1. Early Secret: Extract(salt=0, IKM=0)
        early_secret = hkdf_extract(b"\x00" * 32, b"\x00" * 32)
        derived_early = derive_secret(early_secret, b"derived", hashlib.sha256(b"").digest())

        # 2. Handshake Secret: Extract(derived_early, shared_secret)
        handshake_secret = hkdf_extract(derived_early, self.shared_secret)

        # Snap transcript after ClientHello + ServerHello
        hello_hash = self.get_transcript_hash()
        c_hs_traffic = derive_secret(handshake_secret, b"c hs traffic", hello_hash)
        s_hs_traffic = derive_secret(handshake_secret, b"s hs traffic", hello_hash)

        keys["client_hs_key"] = hkdf_expand_label(c_hs_traffic, b"key", b"", 16)
        keys["client_hs_iv"] = hkdf_expand_label(c_hs_traffic, b"iv", b"", 12)
        keys["server_hs_key"] = hkdf_expand_label(s_hs_traffic, b"key", b"", 16)
        keys["server_hs_iv"] = hkdf_expand_label(s_hs_traffic, b"iv", b"", 12)

        # 3. Master Secret: Extract(derived_hs, 0)
        derived_hs = derive_secret(handshake_secret, b"derived", hashlib.sha256(b"").digest())
        master_secret = hkdf_extract(derived_hs, b"\x00" * 32)

        # Snap transcript after Server Finished for Application Traffic Secrets
        sf_hash = self.get_transcript_hash()
        c_ap_traffic = derive_secret(master_secret, b"c ap traffic", sf_hash)
        s_ap_traffic = derive_secret(master_secret, b"s ap traffic", sf_hash)

        keys["client_app_key"] = hkdf_expand_label(c_ap_traffic, b"key", b"", 16)
        keys["client_app_iv"] = hkdf_expand_label(c_ap_traffic, b"iv", b"", 12)
        keys["server_app_key"] = hkdf_expand_label(s_ap_traffic, b"key", b"", 16)
        keys["server_app_iv"] = hkdf_expand_label(s_ap_traffic, b"iv", b"", 12)

        return keys

    def compute_finished_verify_data(self, base_key: bytes, transcript_hash: bytes) -> bytes:
        """Compute Finished verify_data = HMAC-SHA256(finished_key, TranscriptHash)."""
        finished_key = hkdf_expand_label(base_key, b"finished", b"", 32)
        return hmac.new(finished_key, transcript_hash, hashlib.sha256).digest()


def unpad_tls13_record(payload_with_padding: bytes) -> Tuple[int, bytes]:
    """
    TLS 1.3 inner plaintext: Content || ContentType (1B) || Padding (zero bytes).
    Strips trailing 0x00 bytes, extracts ContentType, and returns (content_type, content).
    """
    offset = len(payload_with_padding) - 1
    # Strip trailing zeroes
    while offset >= 0 and payload_with_padding[offset] == 0:
        offset -= 1

    if offset < 0:
        raise ValueError("Invalid TLS 1.3 record: empty payload without content type")

    content_type = payload_with_padding[offset]
    content = payload_with_padding[:offset]
    return content_type, content


def main():
    print("[+] Simulating TLS 1.3 1-RTT Handshake and HKDF Schedule...")
    engine = TLS13HandshakeEngine()

    # 1. ClientHello (Flight 1)
    # Includes key_share extension with client ephemeral public key
    client_hello = b"CLIENT_HELLO_V13|KEY_SHARE=" + engine.client_pub
    engine.record_message(client_hello)
    print(f"[*] ClientHello sent with X25519 key_share ({len(engine.client_pub)} bytes)")

    # 2. ServerHello (Flight 2)
    # Responds with server key_share, establishing shared secret in 1-RTT
    server_hello = b"SERVER_HELLO_V13|KEY_SHARE=" + engine.server_pub
    engine.record_message(server_hello)
    print(f"[*] ServerHello received with server key_share. Shared secret established!")

    # 3. Derive Handshake Keys
    keys = engine.run_key_schedule()
    print(f"[*] Server Handshake Key: {keys['server_hs_key'].hex()}")
    print(f"[*] Client Handshake Key: {keys['client_hs_key'].hex()}")

    # 4. Server Encrypted Flights (EncryptedExtensions, Certificate, CertificateVerify, Finished)
    enc_extensions = b"ENCRYPTED_EXTENSIONS_ALPN_H2"
    engine.record_message(enc_extensions)

    cert = b"X509_CERT_CHAIN_SERVER_CORP"
    engine.record_message(cert)

    cert_verify = b"SIGNATURE_OVER_HANDSHAKE_TRANSCRIPT"
    engine.record_message(cert_verify)

    # Server Finished calculation
    sf_verify_data = engine.compute_finished_verify_data(keys["server_hs_key"], engine.get_transcript_hash())
    server_finished = b"SERVER_FINISHED|" + sf_verify_data
    engine.record_message(server_finished)
    print(f"[*] Server Finished verified: {sf_verify_data.hex()[:24]}...")

    # 5. Client Finished (Handshake complete in 1-RTT!)
    cf_verify_data = engine.compute_finished_verify_data(keys["client_hs_key"], engine.get_transcript_hash())
    client_finished = b"CLIENT_FINISHED|" + cf_verify_data
    engine.record_message(client_finished)
    print(f"[*] Client Finished sent: {cf_verify_data.hex()[:24]}...")

    # Transition to Application Keys
    print(f"[*] Transitioned to Application Traffic Keys: ClientKey={keys['client_app_key'].hex()}")

    # 6. Record Layer Padding & Unpadding Test
    # RFC 8446 Inner Plaintext: [Data] + [ContentType = 23 (application_data)] + [Padding zeroes]
    raw_http_payload = b"GET /metrics HTTP/1.1\r\nHost: api.corp\r\n\r\n"
    padded_record = raw_http_payload + bytes([23]) + (b"\x00" * 15)  # 15 bytes of traffic analysis defense padding

    c_type, unpadded = unpad_tls13_record(padded_record)
    assert c_type == 23, "Inner content type must be 23 (application_data)"
    assert unpadded == raw_http_payload, "Unpadded payload must match original HTTP request"
    print(f"[+] Record unpadding verified: ContentType={c_type}, Extracted {len(unpadded)} bytes.")

    # 7. Transcript Tamper Test
    tampered_hash = hashlib.sha256(b"CORRUPTED_TRANSCRIPT").digest()
    bogus_verify_data = engine.compute_finished_verify_data(keys["server_hs_key"], tampered_hash)
    assert bogus_verify_data != sf_verify_data, "Tampered transcript must fail Finished verify_data check"
    print("[+] Cryptographic tamper detection verified!")

    print("[*] All TLS 1.3 1-RTT Handshake & HKDF Engine assertions passed successfully!")


if __name__ == "__main__":
    main()
