"""
ChaCha20-Poly1305 AEAD Engine & Nonce Reuse Guard
Pure Python standard library implementation of the ChaCha20 stream cipher
core quarter-round permutation and Authenticated Encryption with Associated Data (AEAD).
"""

import struct
from typing import Tuple, Set


def _rotl32(v: int, c: int) -> int:
    """32-bit bitwise left rotation."""
    return ((v << c) & 0xFFFFFFFF) | ((v & 0xFFFFFFFF) >> (32 - c))


def chacha20_quarter_round(a: int, b: int, c: int, d: int) -> Tuple[int, int, int, int]:
    """Execute a ChaCha20 quarter-round permutation on four 32-bit state words."""
    a = (a + b) & 0xFFFFFFFF
    d = _rotl32(d ^ a, 16)

    c = (c + d) & 0xFFFFFFFF
    b = _rotl32(b ^ c, 12)

    a = (a + b) & 0xFFFFFFFF
    d = _rotl32(d ^ a, 8)

    c = (c + d) & 0xFFFFFFFF
    b = _rotl32(b ^ c, 7)

    return a, b, c, d


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """Generate a single 64-byte keystream block from key, counter, and nonce."""
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be exactly 32 bytes (256 bits).")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be exactly 12 bytes (96 bits).")

    # Initial state constants: "expand 32-byte k" in little-endian 32-bit words
    state = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce)
    ]

    working_state = list(state)

    # 20 rounds = 10 iterations of column rounds + diagonal rounds
    for _ in range(10):
        # Column round
        working_state[0], working_state[4], working_state[8], working_state[12] = (
            chacha20_quarter_round(working_state[0], working_state[4], working_state[8], working_state[12])
        )
        working_state[1], working_state[5], working_state[9], working_state[13] = (
            chacha20_quarter_round(working_state[1], working_state[5], working_state[9], working_state[13])
        )
        working_state[2], working_state[6], working_state[10], working_state[14] = (
            chacha20_quarter_round(working_state[2], working_state[6], working_state[10], working_state[14])
        )
        working_state[3], working_state[7], working_state[11], working_state[15] = (
            chacha20_quarter_round(working_state[3], working_state[7], working_state[11], working_state[15])
        )

        # Diagonal round
        working_state[0], working_state[5], working_state[10], working_state[15] = (
            chacha20_quarter_round(working_state[0], working_state[5], working_state[10], working_state[15])
        )
        working_state[1], working_state[6], working_state[11], working_state[12] = (
            chacha20_quarter_round(working_state[1], working_state[6], working_state[11], working_state[12])
        )
        working_state[2], working_state[7], working_state[8], working_state[13] = (
            chacha20_quarter_round(working_state[2], working_state[7], working_state[8], working_state[13])
        )
        working_state[3], working_state[4], working_state[9], working_state[14] = (
            chacha20_quarter_round(working_state[3], working_state[4], working_state[9], working_state[14])
        )

    # Add initial state back to working state (mod 2^32)
    output_words = [((w + s) & 0xFFFFFFFF) for w, s in zip(working_state, state)]
    return struct.pack("<16I", *output_words)


def chacha20_crypt(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt data by XORing with consecutive ChaCha20 keystream blocks."""
    out = bytearray(len(data))
    block_index = 0
    while block_index * 64 < len(data):
        keystream = chacha20_block(key, counter + block_index, nonce)
        chunk_len = min(64, len(data) - block_index * 64)
        for i in range(chunk_len):
            out[block_index * 64 + i] = data[block_index * 64 + i] ^ keystream[i]
        block_index += 1
    return bytes(out)


def poly1305_mac(key: bytes, msg: bytes) -> bytes:
    """
    Standard Poly1305 one-time authenticator.
    Key is 32 bytes: first 16 bytes is r (clamped), second 16 bytes is s.
    Prime p = 2^130 - 5.
    """
    if len(key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes.")

    r_bytes = bytearray(key[:16])
    # Clamp r
    r_bytes[3] &= 15
    r_bytes[7] &= 15
    r_bytes[11] &= 15
    r_bytes[15] &= 15
    r_bytes[4] &= 252
    r_bytes[8] &= 252
    r_bytes[12] &= 252

    r = int.from_bytes(r_bytes, byteorder="little")
    s = int.from_bytes(key[16:], byteorder="little")
    p = (1 << 130) - 5

    accumulator = 0
    for offset in range(0, len(msg), 16):
        chunk = msg[offset:offset + 16]
        # Append 0x01 byte to chunk as the 17th byte
        n = int.from_bytes(chunk + b"\x01", byteorder="little")
        accumulator = ((accumulator + n) * r) % p

    tag_int = (accumulator + s) % (1 << 128)
    return tag_int.to_bytes(16, byteorder="little")


class ChaCha20Poly1305Engine:
    """Authenticated Encryption with Associated Data (AEAD) following RFC 8439."""

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AEAD key must be 32 bytes.")
        self.key = key
        self.seen_nonces: Set[bytes] = set()

    def encrypt(self, nonce: bytes, plaintext: bytes, associated_data: bytes = b"") -> Tuple[bytes, bytes]:
        """Encrypt plaintext and return (ciphertext, 16-byte authentication tag)."""
        if nonce in self.seen_nonces:
            raise RuntimeError(f"CRITICAL FAULT: Nonce reuse detected for nonce: {nonce.hex()}!")
        self.seen_nonces.add(nonce)

        # 1. Generate one-time Poly1305 key from counter 0
        poly_key_block = chacha20_block(self.key, 0, nonce)
        poly_key = poly_key_block[:32]

        # 2. Encrypt plaintext starting at counter 1
        ciphertext = chacha20_crypt(self.key, 1, nonce, plaintext)

        # 3. Construct Poly1305 authenticated message
        # Format: AAD || pad(AAD) || Ciphertext || pad(Ciphertext) || len(AAD) [8B] || len(CT) [8B]
        mac_data = bytearray()
        mac_data.extend(associated_data)
        if len(associated_data) % 16 != 0:
            mac_data.extend(b"\x00" * (16 - (len(associated_data) % 16)))

        mac_data.extend(ciphertext)
        if len(ciphertext) % 16 != 0:
            mac_data.extend(b"\x00" * (16 - (len(ciphertext) % 16)))

        mac_data.extend(struct.pack("<Q", len(associated_data)))
        mac_data.extend(struct.pack("<Q", len(ciphertext)))

        # 4. Generate 16-byte authentication tag
        tag = poly1305_mac(poly_key, bytes(mac_data))
        return ciphertext, tag

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, associated_data: bytes = b"") -> bytes:
        """Verify authentication tag and decrypt ciphertext into plaintext."""
        if len(tag) != 16:
            raise ValueError("Authentication tag must be 16 bytes.")

        # 1. Derive one-time Poly1305 key
        poly_key_block = chacha20_block(self.key, 0, nonce)
        poly_key = poly_key_block[:32]

        # 2. Reconstruct authenticated message
        mac_data = bytearray()
        mac_data.extend(associated_data)
        if len(associated_data) % 16 != 0:
            mac_data.extend(b"\x00" * (16 - (len(associated_data) % 16)))

        mac_data.extend(ciphertext)
        if len(ciphertext) % 16 != 0:
            mac_data.extend(b"\x00" * (16 - (len(ciphertext) % 16)))

        mac_data.extend(struct.pack("<Q", len(associated_data)))
        mac_data.extend(struct.pack("<Q", len(ciphertext)))

        # 3. Compute expected tag and verify in constant time
        expected_tag = poly1305_mac(poly_key, bytes(mac_data))
        diff = 0
        for b1, b2 in zip(tag, expected_tag):
            diff |= b1 ^ b2

        if diff != 0:
            raise ValueError("TAMPER DETECTED: Authentication tag verification failed!")

        # 4. Decrypt ciphertext starting at counter 1
        return chacha20_crypt(self.key, 1, nonce, ciphertext)


def main():
    print("[+] Initializing ChaCha20-Poly1305 AEAD Engine...")
    key = b"\x00" * 31 + b"\x01"  # 32-byte 256-bit symmetric key
    engine = ChaCha20Poly1305Engine(key)

    nonce1 = b"\x00" * 11 + b"\x01"  # 12-byte 96-bit nonce
    plaintext = b"GET /admin/vault HTTP/1.1\r\nHost: internal.corp\r\n\r\n"
    aad = b"TLS_1_3_RECORD_HEADER_EPOCH_1"

    # Test 1: Encryption & Authentication
    ciphertext, tag = engine.encrypt(nonce1, plaintext, associated_data=aad)
    print(f"[*] Ciphertext ({len(ciphertext)} bytes): {ciphertext.hex()[:40]}...")
    print(f"[*] Auth Tag   ({len(tag)} bytes): {tag.hex()}")
    assert len(tag) == 16, "Tag must be 16 bytes"
    assert ciphertext != plaintext, "Ciphertext must not match plaintext"

    # Test 2: Successful Decryption
    decrypted = engine.decrypt(nonce1, ciphertext, tag, associated_data=aad)
    assert decrypted == plaintext, "Decrypted message must match original plaintext"
    print(f"[+] Decryption successful! Plaintext verified: {decrypted.decode()}")

    # Test 3: Tamper Detection (Ciphertext modification)
    tampered_ct = bytearray(ciphertext)
    tampered_ct[0] ^= 0x01
    tamper_caught = False
    try:
        engine.decrypt(nonce1, bytes(tampered_ct), tag, associated_data=aad)
    except ValueError as e:
        tamper_caught = True
        print(f"[+] Tamper successfully caught: {e}")
    assert tamper_caught, "Modified ciphertext must fail authentication"

    # Test 4: Tamper Detection (AAD modification)
    tampered_aad = b"TLS_1_3_RECORD_HEADER_EPOCH_2"
    aad_tamper_caught = False
    try:
        engine.decrypt(nonce1, ciphertext, tag, associated_data=tampered_aad)
    except ValueError as e:
        aad_tamper_caught = True
        print(f"[+] AAD tamper successfully caught: {e}")
    assert aad_tamper_caught, "Modified AAD must fail authentication"

    # Test 5: Catastrophic Nonce Reuse Prevention
    nonce_reuse_caught = False
    try:
        engine.encrypt(nonce1, b"Another secret message", associated_data=aad)
    except RuntimeError as e:
        nonce_reuse_caught = True
        print(f"[+] Nonce reuse attempt successfully rejected: {e}")
    assert nonce_reuse_caught, "Engine must reject duplicate nonce"

    print("[*] All ChaCha20-Poly1305 AEAD test assertions passed successfully!")


if __name__ == "__main__":
    main()
