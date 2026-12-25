"""Command-line interface and analysis pipeline orchestration for elfscope."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .entropy import annotate_section_entropy, shannon_entropy
from .formatter import format_json, format_markdown, format_terminal
from .mitigations import check_mitigations
from .models import AnalysisReport, ELFInfo
from .parser import ELFParseError, parse_elf_bytes
from .scanner import extract_strings, scan_dangerous_symbols
from .signatures import scan_crypto_constants


def analyze_file(
    path: str | Path,
    *,
    include_info: bool = False,
    include_strings: bool = False,
    min_str_len: int = 5,
    string_pattern: str | None = None,
    string_limit: int = 100,
    include_utf16le: bool = False,
    include_crypto: bool = False,
) -> AnalysisReport:
    """Run the full ELF analysis pipeline on a single file."""
    file_path = Path(path)
    if not file_path.exists():
        raise ELFParseError(f"File not found: {file_path}")
    if file_path.is_dir():
        raise ELFParseError(f"Path is a directory, not an ELF file: {file_path}")

    try:
        data = file_path.read_bytes()
    except OSError as exc:
        raise ELFParseError(f"Unable to read file '{file_path}': {exc}") from exc

    elf_raw = parse_elf_bytes(data, str(file_path))
    annotated_sections = annotate_section_entropy(data, elf_raw.sections)
    elf = ELFInfo(
        path=elf_raw.path,
        file_size=elf_raw.file_size,
        bits=elf_raw.bits,
        endianness=elf_raw.endianness,
        elf_type=elf_raw.elf_type,
        elf_type_raw=elf_raw.elf_type_raw,
        machine=elf_raw.machine,
        entry_point=elf_raw.entry_point,
        interpreter=elf_raw.interpreter,
        program_headers=elf_raw.program_headers,
        sections=annotated_sections,
        dynamic_entries=elf_raw.dynamic_entries,
        needed_libs=elf_raw.needed_libs,
        rpath=elf_raw.rpath,
        runpath=elf_raw.runpath,
        symbols=elf_raw.symbols,
        has_symtab=elf_raw.has_symtab,
        relocations=elf_raw.relocations,
        build_id=elf_raw.build_id,
        compiler=elf_raw.compiler,
    )

    mitigations = check_mitigations(elf)
    file_ent = shannon_entropy(data)
    findings = scan_dangerous_symbols(elf, include_info=include_info)
    strings = (
        extract_strings(
            data,
            min_length=min_str_len,
            pattern=string_pattern,
            limit=string_limit,
            include_utf16le=include_utf16le,
        )
        if include_strings or include_utf16le
        else []
    )
    crypto_signatures = scan_crypto_constants(data, elf.sections) if include_crypto else []

    return AnalysisReport(
        elf=elf,
        mitigations=mitigations,
        file_entropy=file_ent,
        findings=findings,
        strings=strings,
        crypto_signatures=crypto_signatures,
    )


def format_oneline(report: AnalysisReport) -> str:
    """Render a compact checksec-style line with stable, script-friendly fields."""
    mitigation = report.mitigations
    canary = "Yes" if mitigation.canary else "No"
    nx = "Enabled" if mitigation.nx else "Disabled"
    fortify = "Yes" if mitigation.fortify else "No"
    return (
        f"{report.elf.path}: ELF{report.elf.bits} {report.elf.machine} "
        f"RELRO={mitigation.relro} Canary={canary} NX={nx} "
        f"PIE={mitigation.pie} FORTIFY={fortify}"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="elfscope",
        description="Zero-dependency ELF binary triage and security analyzer for Reverse Engineering & Pwn.",
    )
    parser.add_argument("files", nargs="+", help="One or more ELF binary file paths to analyze.")
    parser.add_argument("--json", action="store_true", help="Output analysis results as JSON.")
    parser.add_argument("--markdown", action="store_true", help="Output analysis results as Markdown.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal output.")
    parser.add_argument("--all-symbols", action="store_true", help="Include INFO-level heap symbols (malloc/free).")
    parser.add_argument("--strings", action="store_true", help="Extract printable ASCII strings with offsets.")
    parser.add_argument("--utf16le", action="store_true", help="Also extract UTF-16LE strings (implies --strings).")
    parser.add_argument("--crypto", action="store_true", help="Scan .rodata/.data for known crypto constants.")
    parser.add_argument("--oneline", action="store_true", help="Print a compact checksec-style summary.")
    parser.add_argument("--min-str-len", type=int, default=5, help="Minimum string length (default: 5).")
    parser.add_argument("--string-filter", type=str, default=None, help="Regex filter for extracted strings.")
    parser.add_argument("--string-limit", type=int, default=100, help="Maximum strings to display (default: 100).")
    parser.add_argument("-o", "--output", type=str, default=None, help="Write report output to a file.")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if sum((args.json, args.markdown, args.oneline)) > 1:
        print("Error: --json, --markdown, and --oneline are mutually exclusive.", file=sys.stderr)
        return 2

    if args.string_filter:
        try:
            re.compile(args.string_filter)
        except re.error as exc:
            print(f"Error: Invalid regex in --string-filter: {exc}", file=sys.stderr)
            return 2

    reports: list[AnalysisReport] = []
    had_errors = False

    for target in args.files:
        try:
            report = analyze_file(
                target,
                include_info=args.all_symbols,
                include_strings=args.strings,
                min_str_len=args.min_str_len,
                string_pattern=args.string_filter,
                string_limit=args.string_limit,
                include_utf16le=args.utf16le,
                include_crypto=args.crypto,
            )
            reports.append(report)
        except (ELFParseError, ValueError) as exc:
            print(f"Error analyzing '{target}': {exc}", file=sys.stderr)
            had_errors = True

    if not reports:
        return 1

    if args.json:
        rendered = format_json(reports)
    elif args.markdown:
        rendered = "\n\n---\n\n".join(format_markdown(r) for r in reports)
    elif args.oneline:
        rendered = "\n".join(format_oneline(report) for report in reports)
    else:
        use_color = (not args.no_color) and (args.output is None) and sys.stdout.isatty()
        rendered = "\n\n".join(format_terminal(r, use_color=use_color) for r in reports)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file '{args.output}': {exc}", file=sys.stderr)
            return 1
    else:
        print(rendered)

    return 1 if had_errors else 0
