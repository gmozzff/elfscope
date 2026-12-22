"""Unit and integration tests for mitigations, entropy, and dangerous symbol scanning."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from elfscope.cli import analyze_file
from elfscope.entropy import shannon_entropy
from elfscope.scanner import extract_strings

VULN_C_SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char buf[64];
    if (argc > 1) {
        strcpy(buf, argv[1]);
        printf(buf);
    }
    if (argc > 99) {
        system("/bin/sh");
    }
    return 0;
}
"""

HARDENED_C_SOURCE = r"""
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buf[64];
    if (argc > 1) {
        strcpy(buf, argv[1]);
        printf("%s %d\n", buf, argc);
    }
    return 0;
}
"""


class TestEntropyAndStrings(unittest.TestCase):
    def test_shannon_entropy_bounds(self) -> None:
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"A" * 1024), 0.0)
        uniform = bytes(range(256)) * 4
        self.assertAlmostEqual(shannon_entropy(uniform), 8.0, places=5)

    def test_extract_strings_and_regex_filter(self) -> None:
        blob = b"\x00\x01flag{elfscope_test}\x00\x02/bin/sh\x00abc\x00"
        all_strs = extract_strings(blob, min_length=5)
        values = [s.value for s in all_strs]
        self.assertIn("flag{elfscope_test}", values)
        self.assertIn("/bin/sh", values)
        self.assertNotIn("abc", values)

        filtered = extract_strings(blob, min_length=5, pattern=r"flag\{.*\}")
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0].value, "flag{elfscope_test}")
        self.assertEqual(filtered[0].offset, 2)

    def test_extract_utf16le_strings(self) -> None:
        blob = "firmware".encode("utf-16le")
        strings = extract_strings(blob, min_length=8, include_utf16le=True)
        self.assertEqual(len(strings), 1)
        self.assertEqual(strings[0].value, "firmware")
        self.assertEqual(strings[0].encoding, "UTF-16LE")
        self.assertEqual(strings[0].offset, 0)

    def test_extract_strings_invalid_params(self) -> None:
        with self.assertRaises(ValueError):
            extract_strings(b"hello", min_length=0)
        with self.assertRaises(ValueError):
            extract_strings(b"hello", limit=0)


@unittest.skipUnless(shutil.which("gcc") is not None, "gcc not available for compiling test ELF binaries")
class TestCompiledELFIntegration(unittest.TestCase):
    def test_vulnerable_vs_hardened_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            vuln_src = tmp / "vuln.c"
            vuln_bin = tmp / "vuln"
            hard_src = tmp / "hardened.c"
            hard_bin = tmp / "hardened"

            vuln_src.write_text(VULN_C_SOURCE, encoding="utf-8")
            hard_src.write_text(HARDENED_C_SOURCE, encoding="utf-8")

            subprocess.run(
                [
                    "gcc",
                    str(vuln_src),
                    "-o",
                    str(vuln_bin),
                    "-fno-stack-protector",
                    "-z",
                    "execstack",
                    "-no-pie",
                    "-Wl,-z,norelro",
                ],
                check=True,
                capture_output=True,
            )

            subprocess.run(
                [
                    "gcc",
                    str(hard_src),
                    "-o",
                    str(hard_bin),
                    "-O2",
                    "-D_FORTIFY_SOURCE=2",
                    "-fstack-protector-strong",
                    "-fPIE",
                    "-pie",
                    "-Wl,-z,relro,-z,now",
                ],
                check=True,
                capture_output=True,
            )

            vuln_report = analyze_file(vuln_bin, include_strings=True, include_utf16le=True, include_crypto=True, string_pattern=r"/bin/sh")
            self.assertEqual(vuln_report.mitigations.relro, "None")
            self.assertFalse(vuln_report.mitigations.canary)
            self.assertFalse(vuln_report.mitigations.nx)
            self.assertEqual(vuln_report.mitigations.pie, "Disabled")
            self.assertFalse(vuln_report.mitigations.stripped)

            found_list = [f.symbol for f in vuln_report.findings]
            self.assertEqual(len(found_list), len(set(found_list)), "Duplicate symbol findings detected")
            found_symbols = set(found_list)
            self.assertIn("strcpy", found_symbols)
            self.assertIn("system", found_symbols)
            self.assertIn("printf", found_symbols)
            self.assertTrue(any("/bin/sh" in s.value for s in vuln_report.strings))

            printf_jump = next(
                relocation for relocation in vuln_report.elf.relocations
                if relocation.symbol == "printf" and relocation.type_name == "R_X86_64_JUMP_SLOT"
            )
            self.assertTrue(printf_jump.is_unresolved)
            self.assertIsNotNone(printf_jump.got_address)
            self.assertIsNotNone(printf_jump.plt_address)

            hard_report = analyze_file(hard_bin)
            self.assertEqual(hard_report.mitigations.relro, "Full")
            self.assertTrue(hard_report.mitigations.canary)
            self.assertTrue(hard_report.mitigations.nx)
            self.assertEqual(hard_report.mitigations.pie, "Enabled")
            self.assertTrue(hard_report.mitigations.fortify)


if __name__ == "__main__":
    unittest.main()
