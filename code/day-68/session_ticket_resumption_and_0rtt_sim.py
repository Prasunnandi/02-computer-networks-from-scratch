"""
TLS Session Ticket Resumption & 0-RTT Early Data Replay Guard
Pure Python standard library implementation of stateless session tickets (STEK),
0-RTT Early Data transmission, and strike-register anti-replay defense.
"""

import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass
from typing import Dict, Optional, Set, Tuple


@dataclass
class SessionTicketState:
    psk: bytes
    cipher_suite: str
    created_at: float
    max_early_data: int = 16384


class StekManager:
    """Manages Session Ticket Encryption Keys (STEK) for stateless cluster resumption."""

    def __init__(self, key_name: bytes, stek_key: bytes):
        if len(key_name) != 16:
            raise ValueError("Key Name must be 16 bytes")
        if len(stek_key) != 32:
            raise ValueError("STEK key must be 32 bytes")
        self.key_name = key_name
        self.stek_key = stek_key

    def encrypt_ticket(self, state: SessionTicketState) -> bytes:
        """Serialize and encrypt ticket payload using HMAC-authenticated ciphertext."""
        iv = os.urandom(16)
        plaintext = (
            f"PSK={state.psk.hex()}|CIPHER={state.cipher_suite}|"
            f"TS={int(state.created_at)}|EARLY={state.max_early_data}"
        ).encode("utf-8")

        # Keystream XOR simulation
        keystream = hashlib.sha256(self.stek_key + iv).digest()
        # Expand keystream if plaintext > 32 bytes
        extended_ks = bytearray()
        idx = 0
        while len(extended_ks) < len(plaintext):
            extended_ks.extend(hashlib.sha256(keystream + struct.pack("!I", idx)).digest())
            idx += 1

        ciphertext = bytes(p ^ k for p, k in zip(plaintext, extended_ks[:len(plaintext)]))
        # Authenticate key_name + iv + ciphertext
        auth_tag = hmac.new(self.stek_key, self.key_name + iv + ciphertext, hashlib.sha256).digest()

        # Wire format: KeyName [16B] + IV [16B] + CiphertextLen [2B] + Ciphertext + Tag [32B]
        return self.key_name + iv + struct.pack("!H", len(ciphertext)) + ciphertext + auth_tag

    def decrypt_ticket(self, ticket: bytes) -> SessionTicketState:
        """Verify authentication tag and decrypt ticket payload."""
        if len(ticket) < 16 + 16 + 2 + 32:
            raise ValueError("Invalid ticket: buffer too short")

        key_name = ticket[:16]
        iv = ticket[16:32]
        ct_len = struct.unpack("!H", ticket[32:34])[0]
        ciphertext = ticket[34:34 + ct_len]
        tag = ticket[34 + ct_len:34 + ct_len + 32]

        if key_name != self.key_name:
            raise ValueError("UNKNOWN STEK: Ticket encrypted with outdated or unknown key")

        # Verify HMAC
        expected_tag = hmac.new(self.stek_key, key_name + iv + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("TAMPERED TICKET: HMAC authentication tag failed verification")

        # Decrypt
        keystream = hashlib.sha256(self.stek_key + iv).digest()
        extended_ks = bytearray()
        idx = 0
        while len(extended_ks) < len(ciphertext):
            extended_ks.extend(hashlib.sha256(keystream + struct.pack("!I", idx)).digest())
            idx += 1

        plaintext = bytes(c ^ k for c, k in zip(ciphertext, extended_ks[:len(ciphertext)]))
        fields = dict(item.split("=") for item in plaintext.decode("utf-8").split("|"))

        return SessionTicketState(
            psk=bytes.fromhex(fields["PSK"]),
            cipher_suite=fields["CIPHER"],
            created_at=float(fields["TS"]),
            max_early_data=int(fields["EARLY"])
        )


class ZeroRttServer:
    """TLS 1.3 Server supporting 0-RTT session resumption with anti-replay defenses."""

    def __init__(self, stek_mgr: StekManager, max_ticket_age: float = 604800.0):
        self.stek = stek_mgr
        self.max_ticket_age = max_ticket_age
        # Strike register: set of observed (ticket_hash, client_random) tuples within valid window
        self.strike_register: Set[bytes] = set()

    def handle_0rtt_request(
        self,
        ticket: bytes,
        client_random: bytes,
        early_data_payload: bytes,
        http_method: str,
        current_time: float
    ) -> Tuple[bool, str]:
        """
        Processes 0-RTT early data flight.
        Enforces:
        1. Method safety (GET/HEAD only; POST rejected to prevent state mutation)
        2. Ticket validity & age expiration
        3. Strike register replay prevention
        """
        # 1. Reject non-idempotent HTTP methods in 0-RTT
        if http_method.upper() not in ["GET", "HEAD", "OPTIONS"]:
            return False, f"REJECTED: Non-idempotent method '{http_method}' forbidden in 0-RTT Early Data"

        # 2. Decrypt and validate ticket
        try:
            state = self.stek.decrypt_ticket(ticket)
        except ValueError as e:
            return False, f"REJECTED: Ticket validation failed ({e})"

        ticket_age = current_time - state.created_at
        if ticket_age < 0 or ticket_age > self.max_ticket_age:
            return False, f"REJECTED: Ticket expired (Age: {ticket_age}s > Max: {self.max_ticket_age}s)"

        if len(early_data_payload) > state.max_early_data:
            return False, f"REJECTED: Payload size {len(early_data_payload)} exceeds max {state.max_early_data}"

        # 3. Check Strike Register for replay attack
        request_unique_id = hashlib.sha256(ticket + client_random).digest()
        if request_unique_id in self.strike_register:
            return False, "REJECTED: REPLAY ATTACK DETECTED! Request already processed."

        # Record in strike register
        self.strike_register.add(request_unique_id)
        return True, "ACCEPTED: 0-RTT early data accepted and processed"


def main():
    print("[+] Initializing Stateless Session Ticket & 0-RTT Engine...")
    key_name = b"CLUSTER_STEK_001"
    stek_secret = b"cluster_master_encryption_key_32"
    stek_mgr = StekManager(key_name, stek_secret)

    now = time.time()
    initial_psk = os.urandom(32)
    session_state = SessionTicketState(
        psk=initial_psk,
        cipher_suite="TLS_AES_128_GCM_SHA256",
        created_at=now,
        max_early_data=8192
    )

    # 1. Generate Stateless Ticket
    encrypted_ticket = stek_mgr.encrypt_ticket(session_state)
    print(f"[*] Generated Stateless Ticket ({len(encrypted_ticket)} bytes): {encrypted_ticket.hex()[:32]}...")

    # 2. Decrypt Ticket on independent cluster node
    decrypted_state = stek_mgr.decrypt_ticket(encrypted_ticket)
    assert decrypted_state.psk == initial_psk, "Decrypted PSK must match original session"
    assert decrypted_state.cipher_suite == "TLS_AES_128_GCM_SHA256"
    print("[+] Stateless ticket successfully decrypted and verified across cluster nodes.")

    # 3. Test 0-RTT Early Data Flow (Valid Idempotent GET)
    server = ZeroRttServer(stek_mgr)
    client_random_1 = os.urandom(32)
    get_payload = b"GET /api/v1/user/profile HTTP/1.1\r\nHost: example.internal\r\n\r\n"

    accepted, msg = server.handle_0rtt_request(encrypted_ticket, client_random_1, get_payload, "GET", now)
    assert accepted is True, "Valid GET request in 0-RTT must be accepted"
    print(f"[+] 0-RTT Request 1: {msg}")

    # 4. Test Replay Attack Prevention (Attacker replays identical packet)
    print("[*] Attacker intercepts network packet and attempts replay attack...")
    replayed, replay_msg = server.handle_0rtt_request(encrypted_ticket, client_random_1, get_payload, "GET", now + 1.0)
    assert replayed is False, "Replayed 0-RTT packet must be rejected"
    assert "REPLAY ATTACK DETECTED" in replay_msg
    print(f"[+] Strike Register Defense: {replay_msg}")

    # 5. Test Non-Idempotent Method Rejection (Prevent financial double-spend)
    client_random_2 = os.urandom(32)
    post_payload = b"POST /api/v1/wire-transfer?amount=50000 HTTP/1.1\r\n\r\n"
    post_accepted, post_msg = server.handle_0rtt_request(encrypted_ticket, client_random_2, post_payload, "POST", now + 2.0)
    assert post_accepted is False, "POST must be rejected in 0-RTT early data"
    assert "Non-idempotent method" in post_msg
    print(f"[+] Method Safety Guard: {post_msg}")

    # 6. Test Tampered Ticket Rejection
    tampered_ticket = bytearray(encrypted_ticket)
    tampered_ticket[-1] ^= 0x01
    tamper_caught = False
    try:
        stek_mgr.decrypt_ticket(bytes(tampered_ticket))
    except ValueError as e:
        tamper_caught = True
        print(f"[+] Ticket tamper caught: {e}")
    assert tamper_caught, "Modified ticket must fail verification"

    print("[*] All Session Ticket, 0-RTT, and Anti-Replay test assertions passed successfully!")


if __name__ == "__main__":
    main()
