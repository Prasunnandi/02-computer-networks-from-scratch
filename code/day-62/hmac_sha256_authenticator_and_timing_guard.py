"""
HMAC-SHA256 Message Authenticator & Timing Attack Guard
Pure Python standard library implementation of RFC 2104 HMAC,
constant-time cryptographic comparison, and Merkle-Damgard length extension defense.
"""

import hashlib
import time
from typing import Tuple


def custom_hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """
    Computes HMAC-SHA256 following RFC 2104:
    HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))
    Block size B = 64 bytes for SHA-256.
    """
    block_size = 64

    # 1. Key preprocessing
    if len(key) > block_size:
        # Keys longer than block size are shortened by hashing
        key = hashlib.sha256(key).digest()
    if len(key) < block_size:
        # Keys shorter than block size are padded with zeros to the right
        key = key.ljust(block_size, b"\x00")

    # 2. Compute inner and outer padded keys
    ipad = bytes((b ^ 0x36) for b in key)
    opad = bytes((b ^ 0x5C) for b in key)

    # 3. Inner hash: H((K ^ ipad) || message)
    inner_hasher = hashlib.sha256()
    inner_hasher.update(ipad)
    inner_hasher.update(msg)
    inner_digest = inner_hasher.digest()

    # 4. Outer hash: H((K ^ opad) || inner_digest)
    outer_hasher = hashlib.sha256()
    outer_hasher.update(opad)
    outer_hasher.update(inner_digest)

    return outer_hasher.digest()


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """
    Constant-time byte comparison preventing timing side-channel attacks.
    Executes in O(N) operations regardless of where mismatch occurs.
    """
    if len(a) != len(b):
        return False
    diff = 0
    for byte_a, byte_b in zip(a, b):
        diff |= (byte_a ^ byte_b)
    return diff == 0


def naive_vulnerable_compare(a: bytes, b: bytes) -> Tuple[bool, int]:
    """
    Simulated naive string comparison that aborts immediately on first mismatch.
    Returns (match_bool, simulated_cycle_cost).
    """
    if len(a) != len(b):
        return False, 0
    cycles = 0
    for byte_a, byte_b in zip(a, b):
        cycles += 1
        if byte_a != byte_b:
            return False, cycles
    return True, cycles


class ApiRequestAuthenticator:
    """Enterprise API request authenticator enforcing HMAC signatures and timestamp freshness."""

    def __init__(self, shared_secret: bytes, max_clock_skew_seconds: float = 300.0):
        self.shared_secret = shared_secret
        self.max_clock_skew = max_clock_skew_seconds

    def sign_request(self, method: str, path: str, timestamp: int, body: bytes) -> str:
        """Create a hex-encoded HMAC-SHA256 signature over canonical request fields."""
        canonical_str = f"{method.upper()}\n{path}\n{timestamp}\n".encode("utf-8") + body
        sig = custom_hmac_sha256(self.shared_secret, canonical_str)
        return sig.hex()

    def verify_request(self, method: str, path: str, timestamp: int, body: bytes, signature_hex: str) -> bool:
        """Verify request authenticity, timestamp freshness, and signature integrity."""
        # 1. Enforce timestamp freshness (replay attack prevention)
        current_time = int(time.time())
        if abs(current_time - timestamp) > self.max_clock_skew:
            raise ValueError(f"REQUEST EXPIRED: Clock skew ({abs(current_time - timestamp)}s) exceeds threshold.")

        # 2. Canonicalize and compute expected HMAC
        canonical_str = f"{method.upper()}\n{path}\n{timestamp}\n".encode("utf-8") + body
        expected_sig = custom_hmac_sha256(self.shared_secret, canonical_str)

        try:
            provided_sig = bytes.fromhex(signature_hex)
        except ValueError:
            return False

        # 3. Constant-time signature comparison
        return constant_time_compare(expected_sig, provided_sig)


def main():
    print("[+] Testing RFC 2104 HMAC-SHA256 Implementation against Standard Library...")
    secret_key = b"super_secret_enterprise_signing_key_99"
    payload = b"user_id=42&role=administrator&action=grant_privileges"

    # Test 1: Verify against hashlib.sha256 via standard hmac behavior
    import hmac as std_hmac
    expected_hmac = std_hmac.new(secret_key, payload, hashlib.sha256).digest()
    computed_hmac = custom_hmac_sha256(secret_key, payload)

    assert computed_hmac == expected_hmac, "Custom HMAC must match RFC 2104 standard output!"
    print(f"[*] HMAC-SHA256 ({len(computed_hmac)} bytes): {computed_hmac.hex()}")

    # Test 2: Verify Constant-Time Comparison
    assert constant_time_compare(computed_hmac, computed_hmac) is True
    corrupted_hmac = bytearray(computed_hmac)
    corrupted_hmac[31] ^= 0x01
    assert constant_time_compare(computed_hmac, bytes(corrupted_hmac)) is False
    print("[+] Constant-time comparison verified for match and mismatch cases.")

    # Test 3: Demonstrate Timing Side-Channel Vulnerability of Naive Compare
    # First byte mismatch aborts in 1 step; last byte mismatch takes 32 steps
    _, cost_early = naive_vulnerable_compare(b"\x00" * 32, b"\xFF" * 32)
    _, cost_late = naive_vulnerable_compare(b"\x00" * 31 + b"\x00", b"\x00" * 31 + b"\xFF")
    assert cost_early == 1, "Early mismatch should terminate at cycle 1"
    assert cost_late == 32, "Late mismatch should evaluate all 32 bytes"
    print(f"[*] Naive compare leak: Early abort={cost_early} cycles, Late abort={cost_late} cycles (32x difference)")

    # Test 4: API Request Authenticator Workflow
    auth = ApiRequestAuthenticator(secret_key, max_clock_skew_seconds=60.0)
    current_ts = int(time.time())
    sig = auth.sign_request("POST", "/api/v1/permissions", current_ts, payload)
    print(f"[*] Generated API Signature: {sig}")

    is_valid = auth.verify_request("POST", "/api/v1/permissions", current_ts, payload, sig)
    assert is_valid is True, "Valid API request signature must pass verification"
    print("[+] Valid API request verified successfully.")

    # Test 5: Replay Attack Defense (Stale Timestamp)
    stale_ts = current_ts - 500  # 500 seconds in the past
    stale_caught = False
    try:
        auth.verify_request("POST", "/api/v1/permissions", stale_ts, payload, sig)
    except ValueError as e:
        stale_caught = True
        print(f"[+] Replay attack caught: {e}")
    assert stale_caught, "Stale timestamp must trigger replay attack rejection"

    # Test 6: Tamper Detection (Modified Payload)
    tampered_payload = b"user_id=42&role=viewer&action=grant_privileges"
    is_tampered_valid = auth.verify_request("POST", "/api/v1/permissions", current_ts, tampered_payload, sig)
    assert is_tampered_valid is False, "Tampered payload must fail verification"
    print("[+] Tampered payload successfully rejected.")

    print("[*] All HMAC-SHA256 and timing guard test assertions passed successfully!")


if __name__ == "__main__":
    main()
