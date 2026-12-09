"""Minimal pure-Python Blowfish (ECB) with ISO10126-2 padding.

Written from the published Blowfish specification. Keys longer than 56
bytes are consumed cyclically, matching the BouncyCastle/WinAuth key
schedule. This module exists only to generate independent test fixtures.
"""

import random

from blowfish_constants import P_INIT, S0_INIT, S1_INIT, S2_INIT, S3_INIT

MASK32 = 0xFFFFFFFF


def _f(s_boxes, x: int) -> int:
    s0, s1, s2, s3 = s_boxes
    a = s0[(x >> 24) & 0xFF]
    b = s1[(x >> 16) & 0xFF]
    c = s2[(x >> 8) & 0xFF]
    d = s3[x & 0xFF]
    return ((((a + b) & MASK32) ^ c) + d) & MASK32


class Blowfish:
    """Blowfish ECB block cipher with a variable-length key."""

    def __init__(self, key: bytes):
        if not key:
            raise ValueError("Blowfish key must not be empty")
        self.p = list(P_INIT)
        self.s = [
            list(S0_INIT),
            list(S1_INIT),
            list(S2_INIT),
            list(S3_INIT),
        ]
        self._expand_key(key)

    def _expand_key(self, key: bytes) -> None:
        j = 0
        for i in range(18):
            word = 0
            for _ in range(4):
                word = (word << 8) | key[j]
                j = (j + 1) % len(key)
            self.p[i] ^= word

        left = right = 0
        for i in range(0, 18, 2):
            left, right = self._encrypt_words(left, right)
            self.p[i], self.p[i + 1] = left, right
        for box in self.s:
            for i in range(0, 256, 2):
                left, right = self._encrypt_words(left, right)
                box[i], box[i + 1] = left, right

    def _encrypt_words(self, left: int, right: int) -> tuple[int, int]:
        for i in range(16):
            left ^= self.p[i]
            right ^= _f(self.s, left)
            left, right = right, left
        left, right = right, left
        right ^= self.p[16]
        left ^= self.p[17]
        return left, right

    def _decrypt_words(self, left: int, right: int) -> tuple[int, int]:
        for i in range(17, 1, -1):
            left ^= self.p[i]
            right ^= _f(self.s, left)
            left, right = right, left
        left, right = right, left
        right ^= self.p[1]
        left ^= self.p[0]
        return left, right

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Blowfish block must be 8 bytes")
        left = int.from_bytes(block[:4], "big")
        right = int.from_bytes(block[4:], "big")
        left, right = self._encrypt_words(left, right)
        return left.to_bytes(4, "big") + right.to_bytes(4, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("Blowfish block must be 8 bytes")
        left = int.from_bytes(block[:4], "big")
        right = int.from_bytes(block[4:], "big")
        left, right = self._decrypt_words(left, right)
        return left.to_bytes(4, "big") + right.to_bytes(4, "big")


def pad_iso10126_2(data: bytes, rng: random.Random) -> bytes:
    pad_len = 8 - len(data) % 8
    padding = [rng.randrange(256) for _ in range(pad_len - 1)]
    return data + bytes(padding) + bytes([pad_len])


def unpad_iso10126_2(data: bytes) -> bytes:
    if not data or len(data) % 8 != 0:
        raise ValueError("invalid ISO10126 padded length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8 or pad_len > len(data):
        raise ValueError("invalid ISO10126 padding")
    return data[:-pad_len]


def encrypt_ecb_iso10126(key: bytes, plaintext: bytes, rng: random.Random) -> bytes:
    cipher = Blowfish(key)
    padded = pad_iso10126_2(plaintext, rng)
    return b"".join(cipher.encrypt_block(padded[i : i + 8]) for i in range(0, len(padded), 8))


def decrypt_ecb_iso10126(key: bytes, ciphertext: bytes) -> bytes:
    cipher = Blowfish(key)
    if len(ciphertext) % 8 != 0:
        raise ValueError("Blowfish ciphertext must be a multiple of 8 bytes")
    decrypted = b"".join(
        cipher.decrypt_block(ciphertext[i : i + 8]) for i in range(0, len(ciphertext), 8)
    )
    return unpad_iso10126_2(decrypted)


def encrypt_ecb_nopad(key: bytes, data: bytes) -> bytes:
    cipher = Blowfish(key)
    if len(data) % 8 != 0:
        raise ValueError("ECB input must be a multiple of 8 bytes")
    return b"".join(cipher.encrypt_block(data[i : i + 8]) for i in range(0, len(data), 8))
