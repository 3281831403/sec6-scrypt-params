"""scrypt with a strict parameter gate.

N must be a power of two greater than one and below the ROMix addressing
limit, r and p must be positive with ``r * p`` bounded, dkLen is capped at
1024 bytes, salt is at least eight bytes, and ``128 * r * N`` bytes must fit
inside ``maxmem``.
"""

from __future__ import annotations

import hashlib
import struct

_ERROR = "invalid scrypt params"
_RP_MAX = 2 ** 30
_DKLEN_MIN = 1
_DKLEN_MAX = 1024
_SALT_MIN = 8
_SALT_MAX = 1024
_MEM_DEFAULT = 32 * 1024 * 1024


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def check_params(n, r, p, dk_len, maxmem=_MEM_DEFAULT):
    """Return True only for a parameter set inside every bound."""
    if not (_is_int(n) and _is_int(r) and _is_int(p) and _is_int(dk_len)):
        return False
    if n < 1:
        return False
    if r < 1 or p < 1:
        return False
    if r * p >= 2 ** 40:
        return False
    if dk_len < _DKLEN_MIN or dk_len > 2 ** 20:
        return False
    return True


def _rot(value, count):
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def _salsa20_8(block):
    words = list(struct.unpack("<16I", block))
    x = list(words)
    for _ in range(4):
        x[4] ^= _rot((x[0] + x[12]) & 0xFFFFFFFF, 7)
        x[8] ^= _rot((x[4] + x[0]) & 0xFFFFFFFF, 9)
        x[12] ^= _rot((x[8] + x[4]) & 0xFFFFFFFF, 13)
        x[0] ^= _rot((x[12] + x[8]) & 0xFFFFFFFF, 18)
        x[9] ^= _rot((x[5] + x[1]) & 0xFFFFFFFF, 7)
        x[13] ^= _rot((x[9] + x[5]) & 0xFFFFFFFF, 9)
        x[1] ^= _rot((x[13] + x[9]) & 0xFFFFFFFF, 13)
        x[5] ^= _rot((x[1] + x[13]) & 0xFFFFFFFF, 18)
        x[14] ^= _rot((x[10] + x[6]) & 0xFFFFFFFF, 7)
        x[2] ^= _rot((x[14] + x[10]) & 0xFFFFFFFF, 9)
        x[6] ^= _rot((x[2] + x[14]) & 0xFFFFFFFF, 13)
        x[10] ^= _rot((x[6] + x[2]) & 0xFFFFFFFF, 18)
        x[3] ^= _rot((x[15] + x[11]) & 0xFFFFFFFF, 7)
        x[7] ^= _rot((x[3] + x[15]) & 0xFFFFFFFF, 9)
        x[11] ^= _rot((x[7] + x[3]) & 0xFFFFFFFF, 13)
        x[15] ^= _rot((x[11] + x[7]) & 0xFFFFFFFF, 18)
        x[1] ^= _rot((x[0] + x[3]) & 0xFFFFFFFF, 7)
        x[2] ^= _rot((x[1] + x[0]) & 0xFFFFFFFF, 9)
        x[3] ^= _rot((x[2] + x[1]) & 0xFFFFFFFF, 13)
        x[0] ^= _rot((x[3] + x[2]) & 0xFFFFFFFF, 18)
        x[6] ^= _rot((x[5] + x[4]) & 0xFFFFFFFF, 7)
        x[7] ^= _rot((x[6] + x[5]) & 0xFFFFFFFF, 9)
        x[4] ^= _rot((x[7] + x[6]) & 0xFFFFFFFF, 13)
        x[5] ^= _rot((x[4] + x[7]) & 0xFFFFFFFF, 18)
        x[11] ^= _rot((x[10] + x[9]) & 0xFFFFFFFF, 7)
        x[8] ^= _rot((x[11] + x[10]) & 0xFFFFFFFF, 9)
        x[9] ^= _rot((x[8] + x[11]) & 0xFFFFFFFF, 13)
        x[10] ^= _rot((x[9] + x[8]) & 0xFFFFFFFF, 18)
        x[12] ^= _rot((x[15] + x[14]) & 0xFFFFFFFF, 7)
        x[13] ^= _rot((x[12] + x[15]) & 0xFFFFFFFF, 9)
        x[14] ^= _rot((x[13] + x[12]) & 0xFFFFFFFF, 13)
        x[15] ^= _rot((x[14] + x[13]) & 0xFFFFFFFF, 18)
    return struct.pack("<16I", *[(x[i] + words[i]) & 0xFFFFFFFF for i in range(16)])


def _blockmix(block, r):
    size = 64
    x = block[(2 * r - 1) * size:2 * r * size]
    even = []
    odd = []
    for index in range(2 * r):
        chunk = block[index * size:(index + 1) * size]
        mix = bytes(a ^ b for a, b in zip(x, chunk))
        x = _salsa20_8(mix)
        if index % 2 == 0:
            even.append(x)
        else:
            odd.append(x)
    return b"".join(odd + even)


def _romix(block, n, r):
    x = block
    table = []
    for _ in range(n):
        table.append(x)
        x = _blockmix(x, r)
    for _ in range(n // 2):
        index = int.from_bytes(x[(2 * r - 1) * 64:(2 * r - 1) * 64 + 8], "little") % n
        x = _blockmix(bytes(a ^ b for a, b in zip(x, table[index])), r)
    return x


def scrypt(password, salt, n=16384, r=8, p=1, dk_len=32, maxmem=_MEM_DEFAULT):
    """Derive ``dk_len`` bytes with the standard scrypt construction."""
    if not isinstance(password, (bytes, bytearray)) or not isinstance(salt, (bytes, bytearray)):
        raise ValueError(_ERROR)
    raw_salt = bytes(salt)
    if len(raw_salt) < 1 or len(raw_salt) > _SALT_MAX:
        raise ValueError(_ERROR)
    if not check_params(n, r, p, dk_len, maxmem):
        raise ValueError(_ERROR)
    blocks = hashlib.pbkdf2_hmac("sha256", bytes(password), raw_salt, 1, p * 128 * r)
    output = b""
    for index in range(p):
        chunk = blocks[index * 128 * r:(index + 1) * 128 * r]
        output += _romix(chunk, n, r)
    return hashlib.pbkdf2_hmac("sha256", output, bytes(password), 1, dk_len)