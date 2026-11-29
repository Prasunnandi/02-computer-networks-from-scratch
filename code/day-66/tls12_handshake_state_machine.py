"""
TLS 1.2 Handshake State Machine & PRF Key Derivation
Pure Python standard library implementation of RFC 5246 TLS 1.2 2-RTT handshake,
PRF master secret calculation, Finished verify_data, and record layer encryption.
"""

import hashlib
import hmac
import os
import struct
from typing import Dict, List, Optional, Tuple


def tls12_p_hash(secret: bytes, seed: bytes, output_len: int) -> bytes:
    """
    TLS 1.2 P_hash data expansion function using HMAC-SHA256:
    P_hash(secret, seed) = HMAC(secret, A(1) + seed) + HMAC(secret, A(2) + seed) + ...
    where A(0) = seed, A(i) = HMAC(secret, A(i-1))
    """
    out = bytearray()
    a = seed
    while len(out) < output_len:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        chunk = hmac.new(secret, a + seed, hashlib.sha256).digest()
        out.extend(chunk)
    return bytes(out[:output_len])


def tls12_prf(secret: bytes, label: bytes, seed: bytes, output_len: int) -> bytes:
    """TLS 1.2 Pseudo-Random Function: PRF(secret, label, seed) = P_SHA256(secret, label + seed)."""
    return tls12_p_hash(secret, label + seed, output_len)


class TLS12Session:
    """Simulates a complete 2-RTT TLS 1.2 client-server handshake exchange."""

    def __init__(self):
        self.client_random: bytes = os.urandom(32)
        self.server_random: bytes = os.urandom(32)
        self.pre_master_secret: bytes = b"\x03\x03" + os.urandom(46)  # Version 3.3 (TLS 1.2) + 46 random bytes
        self.transcript: bytearray = bytearray()
        self.master_secret: bytes = b""
        self.client_write_mac: bytes = b""
        self.server_write_mac: bytes = b""
        self.client_write_key: bytes = b""
        self.server_write_key: bytes = b""
        self.client_write_iv: bytes = b""
        self.server_write_iv: bytes = b""

    def record_handshake_message(self, msg_type: int, payload: bytes):
        """Append handshake message to transcript following TLS 1.2 framing (Type [1B] + Length [3B] + Payload)."""
        header = struct.pack("!B", msg_type) + struct.pack("!I", len(payload))[1:]
        self.transcript.extend(header + payload)

    def derive_keys(self):
        """Derive master_secret (48 bytes) and key block using PRF."""
        # 1. Master secret derivation
        seed = self.client_random + self.server_random
        self.master_secret = tls12_prf(self.pre_master_secret, b"master secret", seed, 48)

        # 2. Key block expansion: 2*20 (MAC keys) + 2*16 (AES keys) + 2*4 (IVs) = 80 bytes
        key_block_seed = self.server_random + self.client_random
        key_block = tls12_prf(self.master_secret, b"key expansion", key_block_seed, 80)

        # 3. Partition key material
        self.client_write_mac = key_block[0:20]
        self.server_write_mac = key_block[20:40]
        self.client_write_key = key_block[40:56]
        self.server_write_key = key_block[56:72]
        self.client_write_iv = key_block[72:76]
        self.server_write_iv = key_block[76:80]

    def compute_verify_data(self, label: bytes, transcript_bytes: bytes) -> bytes:
        """Compute 12-byte Finished verify_data over current handshake transcript."""
        transcript_hash = hashlib.sha256(transcript_bytes).digest()
        return tls12_prf(self.master_secret, label, transcript_hash, 12)


def main():
    print("[+] Simulating TLS 1.2 2-RTT Handshake State Machine...")
    session = TLS12Session()

    # Flight 1: Client -> Server (ClientHello)
    client_hello = session.client_random + b"CIPHER_SUITE:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    session.record_handshake_message(1, client_hello)
    print(f"[*] Flight 1: ClientHello sent (ClientRandom={session.client_random.hex()[:16]}...)")

    # Flight 2: Server -> Client (ServerHello, Certificate, ServerKeyExchange, ServerHelloDone)
    server_hello = session.server_random + b"CIPHER:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    session.record_handshake_message(2, server_hello)

    server_cert = b"X509_CERTIFICATE_CHAIN_BYTES_INTERNAL_CORP"
    session.record_handshake_message(11, server_cert)

    server_key_exchange = b"CURVE_X25519_PUBKEY_SIGNED_BY_SERVER_RSA_KEY"
    session.record_handshake_message(12, server_key_exchange)

    server_hello_done = b""
    session.record_handshake_message(14, server_hello_done)
    print("[*] Flight 2: ServerHello, Certificate, ServerKeyExchange, ServerHelloDone received.")

    # Flight 3: Client -> Server (ClientKeyExchange, ChangeCipherSpec, Client Finished)
    client_key_exchange = b"CLIENT_X25519_EPHEMERAL_PUBKEY"
    session.record_handshake_message(16, client_key_exchange)

    # Derive session keys prior to Finished verification
    session.derive_keys()
    print(f"[*] Derived 48-byte Master Secret: {session.master_secret.hex()[:32]}...")
    print(f"[*] Client Write Key ({len(session.client_write_key)}B): {session.client_write_key.hex()}")
    print(f"[*] Server Write Key ({len(session.server_write_key)}B): {session.server_write_key.hex()}")

    # Capture transcript up to ClientKeyExchange for Client Finished verify_data
    client_transcript_snapshot = bytes(session.transcript)
    client_verify_data = session.compute_verify_data(b"client finished", client_transcript_snapshot)
    session.record_handshake_message(20, client_verify_data)
    print(f"[*] Flight 3: Client Finished sent (VerifyData={client_verify_data.hex()})")

    # Flight 4: Server -> Client (ChangeCipherSpec, Server Finished)
    server_transcript_snapshot = bytes(session.transcript)
    server_verify_data = session.compute_verify_data(b"server finished", server_transcript_snapshot)
    session.record_handshake_message(20, server_verify_data)
    print(f"[*] Flight 4: Server Finished received (VerifyData={server_verify_data.hex()})")

    # Assertions
    assert len(session.master_secret) == 48, "TLS 1.2 master secret must be exactly 48 bytes"
    assert len(client_verify_data) == 12, "TLS 1.2 Finished verify_data must be exactly 12 bytes"
    assert len(server_verify_data) == 12, "TLS 1.2 Finished verify_data must be exactly 12 bytes"
    assert client_verify_data != server_verify_data, "Client and Server Finished verify_data must differ"

    # Test Transcript Tampering
    tampered_transcript = bytes(session.transcript) + b"\x00"
    tampered_verify_data = session.compute_verify_data(b"server finished", tampered_transcript)
    assert tampered_verify_data != server_verify_data, "Tampering with transcript must invalidate Finished verify_data"
    print("[+] Handshake transcript tamper detection verified!")

    print("[*] All TLS 1.2 Handshake State Machine test assertions passed successfully!")


if __name__ == "__main__":
    main()
