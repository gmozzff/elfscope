"""CLI end-to-end tests for terminal, JSON, Markdown, and error exit codes."""

from __future__ import annotations

import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from elfscope.cli import main
from elfscope.parser import ELFCLASS64, ELFDATA2LSB, ET_DYN


def _write_minimal_elf(path: Path) -> None:
    e_ident = b"\x7fELF" + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    header = e_ident + struct.pack("<HHIQQQIHHHHHH", ET_DYN, 62, 1, 0x1000, 0, 0, 0, 64, 56, 0, 64, 0, 0)
    path.write_bytes(header)


class TestCLI(unittest.TestCase):
    def test_cli_json_and_markdown_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bin_path = Path(tmpdir) / "mini.elf"
            out_md = Path(tmpdir) / "report.md"
            _write_minimal_elf(bin_path)

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = main([str(bin_path), "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(stdout.getvalue())
            self.assertEqual(parsed["file"]["bits"], 64)
            self.assertEqual(parsed["file"]["machine"], "x86-64 (AMD64)")

            rc_md = main([str(bin_path), "--markdown", "-o", str(out_md)])
            self.assertEqual(rc_md, 0)
            content = out_md.read_text(encoding="utf-8")
            self.assertIn("## ELF Triage Report:", content)
            self.assertIn("### Security Mitigations", content)

            stdout_line = io.StringIO()
            with redirect_stdout(stdout_line):
                rc_line = main([str(bin_path), "--oneline"])
            self.assertEqual(rc_line, 0)
            self.assertIn("RELRO=", stdout_line.getvalue())
            self.assertIn("PIE=", stdout_line.getvalue())

    def test_cli_mutually_exclusive_and_bad_regex(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = main(["dummy", "--json", "--markdown"])
        self.assertEqual(rc, 2)

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = main(["dummy", "--json", "--oneline"])
        self.assertEqual(rc, 2)

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = main(["dummy", "--strings", "--string-filter", "[unclosed"])
        self.assertEqual(rc, 2)

    def test_cli_missing_file_returns_nonzero(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = main(["/nonexistent/path/to/binary"])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
