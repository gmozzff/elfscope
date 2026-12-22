"""Static signature matching for common cryptographic constants."""

from __future__ import annotations

import struct
from functools import lru_cache

from .models import CryptoSignature, SectionInfo


def _gf_multiply(left: int, right: int) -> int:
    product = 0
    for _ in range(8):
        if right & 1:
            product ^= left
        high_bit = left & 0x80
        left = (left << 1) & 0xFF
        if high_bit:
            left ^= 0x1B
        right >>= 1
    return product


def _gf_inverse(value: int) -> int:
    if value == 0:
        return 0
    result = 1
    base = value
    exponent = 254
    while exponent:
        if exponent & 1:
            result = _gf_multiply(result, base)
        base = _gf_multiply(base, base)
        exponent >>= 1
    return result


def _rotate_byte(value: int, count: int) -> int:
    return ((value << count) | (value >> (8 - count))) & 0xFF


def _aes_sbox() -> bytes:
    values = []
    for value in range(256):
        inverse = _gf_inverse(value)
        values.append(
            inverse
            ^ _rotate_byte(inverse, 1)
            ^ _rotate_byte(inverse, 2)
            ^ _rotate_byte(inverse, 3)
            ^ _rotate_byte(inverse, 4)
            ^ 0x63
        )
    return bytes(values)


def _crc32_table(byte_order: str) -> bytes:
    values = []
    for value in range(256):
        crc = value
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
        values.append(crc)
    return b"".join(struct.pack(byte_order + "I", value) for value in values)


@lru_cache(maxsize=1)
def known_crypto_signatures() -> tuple[tuple[str, bytes], ...]:
    """Return exact byte signatures; short markers are documented as heuristics."""
    sha256_iv = bytes.fromhex(
        "6a09e667bb67ae853c6ef372a54ff53a"
        "510e527f9b05688c1f83d9ab5be0cd19"
    )
    return (
        ("AES S-box", _aes_sbox()),
        ("SHA-256 IV", sha256_iv),
        ("SHA-256 IV", b"".join(sha256_iv[index:index + 4][::-1] for index in range(0, 32, 4))),
        ("CRC32 table", _crc32_table("<")),
        ("CRC32 table", _crc32_table(">")),
        ("RC4 initial permutation", bytes(range(256))),
        ("ChaCha20 constants", b"expand 32-byte k"),
        ("ChaCha20 constants", b"expand 16-byte k"),
    )


def scan_crypto_constants(data: bytes, sections: list[SectionInfo]) -> list[CryptoSignature]:
    """Find known constant tables only in initialized data and read-only data sections."""
    signatures = known_crypto_signatures()
    findings: list[CryptoSignature] = []
    for section in sections:
        if not (section.name == ".data" or section.name == ".rodata"
                or section.name.startswith(".data.") or section.name.startswith(".rodata.")):
            continue
        if section.sh_offset < 0 or section.sh_size <= 0 or section.sh_offset >= len(data):
            continue
        end = min(len(data), section.sh_offset + section.sh_size)
        content = data[section.sh_offset:end]
        for name, signature in signatures:
            start = 0
            while True:
                match = content.find(signature, start)
                if match < 0:
                    break
                findings.append(
                    CryptoSignature(
                        name=name,
                        section=section.name,
                        file_offset=section.sh_offset + match,
                        size=len(signature),
                    )
                )
                start = match + 1
    findings.sort(key=lambda item: (item.file_offset, item.name, item.section))
    return findings
