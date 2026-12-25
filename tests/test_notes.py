"""Unit and integration tests for GNU Build-ID and .comment compiler fingerprinting."""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from elfscope.cli import analyze_file
from elfscope.models import ProgramHeader
from elfscope.parser import (
    ELFCLASS64,
    ELFDATA2LSB,
    ET_EXEC,
    _extract_build_id,
    _scan_note_blob,
    parse_elf_bytes,
)

SIMPLE_C = r"""
#include <stdio.h>
int main(void) {
    puts("elfscope build-id test");
    return 0;
}
"""


def _make_note_entry(name: bytes, desc: bytes, n_type: int, endian: str = "<") -> bytes:
    name_pad = name + b"\x00" * ((4 - len(name) % 4) % 4)
    desc_pad = desc + b"\x00" * ((4 - len(desc) % 4) % 4)
    return struct.pack(f"{endian}III", len(name), len(desc), n_type) + name_pad + desc_pad


class TestBuildIdAndCompiler(unittest.TestCase):
    def test_scan_note_blob_and_pt_note_fallback(self) -> None:
        fake_id = bytes.fromhex("deadbeef0102030405060708aabbccddeeff0011")
        other_note = _make_note_entry(b"GNU\x00", struct.pack("<IIII", 0, 3, 2, 0), 1)
        build_note = _make_note_entry(b"GNU\x00", fake_id, 3)
        blob = other_note + build_note

        self.assertEqual(_scan_note_blob(blob, "<"), fake_id.hex())

        e_ident = b"\x7fELF" + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
        ph_off = 64
        note_off = 128
        ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", ET_EXEC, 62, 1, 0x401000, ph_off, 0, 0, 64, 56, 1, 64, 0, 0)
        phdr = struct.pack("<IIQQQQQQ", 4, 4, note_off, 0x400080, 0x400080, len(blob), len(blob), 4)
        elf_bytes = ehdr + phdr + b"\x00" * (note_off - len(ehdr) - len(phdr)) + blob

        info = parse_elf_bytes(elf_bytes, "note_only.elf")
        self.assertEqual(info.build_id, fake_id.hex())
        self.assertIsNone(info.compiler)

    def test_truncated_and_malformed_note_safety(self) -> None:
        self.assertIsNone(_scan_note_blob(b"", "<"))
        self.assertIsNone(_scan_note_blob(b"\x01\x00\x00\x00\x02\x00", "<"))
        bad = struct.pack("<III", 0xFFFFFFFF, 0xFFFFFFFF, 3) + b"GNU\x00"
        self.assertIsNone(_scan_note_blob(bad, "<"))
        self.assertIsNone(_extract_build_id(bad, "<", [ProgramHeader(4, 4, 0, 0, 9999, 9999)], []))

    @unittest.skipUnless(shutil.which("gcc") is not None, "gcc not available")
    def test_gcc_compiled_binary_build_id_and_compiler(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            src = tmp / "note_test.c"
            exe = tmp / "note_test"
            src.write_text(SIMPLE_C, encoding="utf-8")
            subprocess.run(
                ["gcc", str(src), "-o", str(exe), "-Wl,--build-id=sha1"],
                check=True,
                capture_output=True,
            )

            report = analyze_file(exe)
            self.assertIsNotNone(report.elf.build_id)
            assert report.elf.build_id is not None
            self.assertEqual(len(report.elf.build_id), 40)
            self.assertIsNotNone(report.elf.compiler)
            assert report.elf.compiler is not None
            self.assertIn("GCC", report.elf.compiler)

            data = report.to_dict()
            self.assertEqual(data["file"]["build_id"], report.elf.build_id)
            self.assertEqual(data["file"]["compiler"], report.elf.compiler)


if __name__ == "__main__":
    unittest.main()
