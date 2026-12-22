"""Unit tests for the pure-Python ELF32/ELF64 parser."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from elfscope.parser import (
    ELFCLASS32,
    ELFCLASS64,
    ELFDATA2LSB,
    ELFDATA2MSB,
    ET_DYN,
    ET_EXEC,
    ELFParseError,
    parse_elf,
    parse_elf_bytes,
)


def _make_minimal_elf64(
    *,
    endian: str = "<",
    e_type: int = ET_DYN,
    e_machine: int = 62,
    e_entry: int = 0x1060,
) -> bytes:
    ei_data = ELFDATA2LSB if endian == "<" else ELFDATA2MSB
    e_ident = b"\x7fELF" + bytes([ELFCLASS64, ei_data, 1, 0]) + b"\x00" * 8
    header_rest = struct.pack(
        f"{endian}HHIQQQIHHHHHH",
        e_type,
        e_machine,
        1,
        e_entry,
        0,
        0,
        0,
        64,
        56,
        0,
        64,
        0,
        0,
    )
    return e_ident + header_rest


def _make_minimal_elf32(
    *,
    endian: str = "<",
    e_type: int = ET_EXEC,
    e_machine: int = 3,
    e_entry: int = 0x08048400,
) -> bytes:
    ei_data = ELFDATA2LSB if endian == "<" else ELFDATA2MSB
    e_ident = b"\x7fELF" + bytes([ELFCLASS32, ei_data, 1, 0]) + b"\x00" * 8
    header_rest = struct.pack(
        f"{endian}HHIIIIIHHHHHH",
        e_type,
        e_machine,
        1,
        e_entry,
        0,
        0,
        0,
        52,
        32,
        0,
        40,
        0,
        0,
    )
    return e_ident + header_rest


class TestELFParser(unittest.TestCase):
    def test_parse_minimal_elf64_little_endian(self) -> None:
        raw = _make_minimal_elf64(endian="<", e_type=ET_DYN, e_machine=62, e_entry=0x401000)
        info = parse_elf_bytes(raw, "sample64")
        self.assertEqual(info.bits, 64)
        self.assertEqual(info.endianness, "little")
        self.assertEqual(info.machine, "x86-64 (AMD64)")
        self.assertEqual(info.entry_point, 0x401000)
        self.assertEqual(info.file_size, 64)

    def test_parse_minimal_elf32_big_endian_mips(self) -> None:
        raw = _make_minimal_elf32(endian=">", e_type=ET_EXEC, e_machine=8, e_entry=0x00400500)
        info = parse_elf_bytes(raw, "mips32")
        self.assertEqual(info.bits, 32)
        self.assertEqual(info.endianness, "big")
        self.assertEqual(info.machine, "MIPS")
        self.assertEqual(info.entry_point, 0x00400500)

    def test_reject_non_elf_magic(self) -> None:
        with self.assertRaises(ELFParseError):
            parse_elf_bytes(b"MZ" + b"\x00" * 100)

    def test_reject_empty_and_truncated_files(self) -> None:
        with self.assertRaises(ELFParseError):
            parse_elf_bytes(b"")
        with self.assertRaises(ELFParseError):
            parse_elf_bytes(b"\x7fELF" + bytes([ELFCLASS64, ELFDATA2LSB]) + b"\x00" * 50)

    def test_reject_invalid_class_and_endianness(self) -> None:
        bad_class = bytearray(_make_minimal_elf64())
        bad_class[4] = 99
        with self.assertRaises(ELFParseError):
            parse_elf_bytes(bytes(bad_class))

        bad_endian = bytearray(_make_minimal_elf64())
        bad_endian[5] = 99
        with self.assertRaises(ELFParseError):
            parse_elf_bytes(bytes(bad_endian))

    def test_corrupt_out_of_bounds_offsets_do_not_crash(self) -> None:
        e_ident = b"\x7fELF" + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
        corrupt = e_ident + struct.pack(
            "<HHIQQQIHHHHHH",
            ET_EXEC,
            62,
            1,
            0x401000,
            0xFFFFFF,  # out-of-bounds phoff
            0xFFFFFF,  # out-of-bounds shoff
            0,
            64,
            56,
            10,
            64,
            10,
            99,
        )
        info = parse_elf_bytes(corrupt, "corrupt.elf")
        self.assertEqual(info.program_headers, [])
        self.assertEqual(info.sections, [])

    def test_truncated_header_prefixes_fail_without_struct_errors(self) -> None:
        raw = _make_minimal_elf64()
        for size in range(len(raw)):
            with self.subTest(size=size):
                try:
                    parse_elf_bytes(raw[:size], "truncated.elf")
                except ELFParseError:
                    pass

    def test_parse_missing_file_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ELFParseError):
                parse_elf(Path(tmpdir) / "does_not_exist")
            with self.assertRaises(ELFParseError):
                parse_elf(tmpdir)


if __name__ == "__main__":
    unittest.main()
