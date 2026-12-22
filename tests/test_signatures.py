"""Tests for exact cryptographic constant scanning."""

from __future__ import annotations

import unittest

from elfscope.models import SectionInfo
from elfscope.signatures import _aes_sbox, _crc32_table, known_crypto_signatures, scan_crypto_constants


def _section(name: str, offset: int, size: int) -> SectionInfo:
    return SectionInfo(
        name=name,
        sh_type=1,
        sh_flags=0,
        sh_addr=0,
        sh_offset=offset,
        sh_size=size,
        sh_link=0,
        sh_entsize=0,
    )


class CryptoSignatureTests(unittest.TestCase):
    def test_standard_table_prefixes(self) -> None:
        self.assertEqual(_aes_sbox()[:4], bytes.fromhex("637c777b"))
        self.assertEqual(_crc32_table("<")[:16], bytes.fromhex("00000000963007772c610eeeba510999"))

    def test_scans_only_data_sections_and_reports_file_offsets(self) -> None:
        signatures = dict(known_crypto_signatures())
        payload = b"prefix" + signatures["AES S-box"] + b"outside"
        sections = [
            _section(".rodata", 6, len(signatures["AES S-box"])),
            _section(".text", 0, len(payload)),
        ]

        findings = scan_crypto_constants(payload, sections)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].name, "AES S-box")
        self.assertEqual(findings[0].file_offset, 6)
        self.assertEqual(findings[0].section, ".rodata")

    def test_detects_hash_crc_rc4_and_chacha_signatures(self) -> None:
        signatures = known_crypto_signatures()
        selected = [
            ("SHA-256 IV", next(value for name, value in signatures if name == "SHA-256 IV")),
            ("CRC32 table", next(value for name, value in signatures if name == "CRC32 table")),
            ("RC4 initial permutation", next(value for name, value in signatures if name == "RC4 initial permutation")),
            ("ChaCha20 constants", b"expand 32-byte k"),
        ]
        payload = b"".join(value for _name, value in selected)
        findings = scan_crypto_constants(payload, [_section(".data", 0, len(payload))])

        self.assertEqual({finding.name for finding in findings}, {name for name, _value in selected})


if __name__ == "__main__":
    unittest.main()
