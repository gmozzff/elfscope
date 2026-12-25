"""Output formatters for terminal, JSON, and Markdown CTF writeup reports."""

from __future__ import annotations

import json

from .models import AnalysisReport

# ANSI color codes
RESET = "\033[0m"
BOLD = "\033[1m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
CYAN = "\033[36m"
DIM = "\033[2m"


def _c(text: str, color: str, use_color: bool) -> str:
    return f"{color}{text}{RESET}" if use_color else text


def format_terminal(report: AnalysisReport, use_color: bool = True) -> str:
    """Format an AnalysisReport for clean terminal display."""
    elf = report.elf
    mit = report.mitigations
    lines: list[str] = []

    lines.append(_c(f"=== elfscope :: {elf.path} ===", BOLD + CYAN, use_color))
    lines.append(
        f"  Arch/Format : ELF{elf.bits} {elf.endianness}-endian | {elf.machine} | {elf.elf_type}"
    )
    lines.append(
        f"  Entry Point : {hex(elf.entry_point)} | Size: {elf.file_size:,} bytes | Entropy: {report.file_entropy:.2f}"
    )
    if elf.interpreter:
        lines.append(f"  Interpreter : {elf.interpreter}")
    if elf.build_id:
        lines.append(f"  Build ID    : {elf.build_id}")
    if elf.compiler:
        lines.append(f"  Compiler    : {elf.compiler}")
    if elf.needed_libs:
        lines.append(f"  Linked Libs : {', '.join(elf.needed_libs)}")

    lines.append("")
    lines.append(_c("[Security Mitigations]", BOLD, use_color))

    relro_color = GREEN if mit.relro == "Full" else (YELLOW if mit.relro == "Partial" else RED)
    canary_str = _c("Enabled", GREEN, use_color) if mit.canary else _c("Disabled", RED, use_color)
    nx_str = _c("Enabled", GREEN, use_color) if mit.nx else _c("Disabled (RWX Stack)", RED, use_color)
    pie_color = GREEN if mit.pie == "Enabled" else (CYAN if mit.pie == "DSO" else RED)
    fortify_str = _c("Enabled", GREEN, use_color) if mit.fortify else _c("Disabled", YELLOW, use_color)
    stripped_str = _c("Yes", YELLOW, use_color) if mit.stripped else _c("No (Symbols Present)", GREEN, use_color)

    lines.append(f"  RELRO       : {_c(mit.relro, relro_color, use_color)}")
    lines.append(f"  Stack Canary: {canary_str}")
    lines.append(f"  NX          : {nx_str}")
    lines.append(f"  PIE         : {_c(mit.pie, pie_color, use_color)}")
    lines.append(f"  FORTIFY     : {fortify_str}")
    lines.append(f"  Stripped    : {stripped_str}")
    if mit.rpath:
        lines.append(f"  RPATH       : {_c(mit.rpath, RED, use_color)}")
    if mit.runpath:
        lines.append(f"  RUNPATH     : {_c(mit.runpath, YELLOW, use_color)}")

    suspicious = [s for s in elf.sections if s.suspicious_entropy]
    if suspicious:
        lines.append("")
        lines.append(_c("[High-Entropy Sections (>= 7.00 — Possible Packing/Encryption)]", BOLD + YELLOW, use_color))
        for sec in suspicious:
            lines.append(
                f"  {sec.name or '<unnamed>':<18} offset={hex(sec.sh_offset)} size={sec.sh_size} entropy={sec.entropy:.2f}"
            )

    lines.append("")

    relocations = [relocation for relocation in report.elf.relocations if relocation.is_plt or relocation.got_address is not None]
    if relocations:
        lines.append("")
        lines.append(_c(f"[PLT/GOT Relocations ({len(relocations)})]", BOLD, use_color))
        for relocation in relocations:
            got = hex(relocation.got_address) if relocation.got_address is not None else "-"
            plt = hex(relocation.plt_address) if relocation.plt_address is not None else "-"
            unresolved = " unresolved-import" if relocation.is_unresolved else ""
            lines.append(
                f"  {relocation.type_name:<24} {relocation.symbol or '<none>':<24} "
                f"GOT={got:<14} PLT={plt:<14}{unresolved}"
            )

    if report.crypto_signatures:
        lines.append("")
        lines.append(_c(f"[Crypto Constants ({len(report.crypto_signatures)})]", BOLD, use_color))
        for signature in report.crypto_signatures:
            lines.append(
                f"  {signature.name:<24} {signature.section:<18} "
                f"offset={hex(signature.file_offset)} size={signature.size}"
            )

    lines.append(_c(f"[Dangerous / Notable Symbols ({len(report.findings)})]", BOLD, use_color))
    if not report.findings:
        lines.append(_c("  None detected in symbol tables.", DIM, use_color))
    else:
        for f in report.findings:
            sev_color = RED if f.severity == "HIGH" else (YELLOW if f.severity == "MEDIUM" else CYAN)
            lines.append(
                f"  [{_c(f.severity, sev_color, use_color):<6}] {f.symbol:<12} ({f.category}) - {f.note}"
            )

    if report.strings:
        lines.append("")
        lines.append(_c(f"[Extracted Strings ({len(report.strings)})]", BOLD, use_color))
        for st in report.strings:
            lines.append(f"  {hex(st.offset):>10} [{st.encoding}] : {st.value}")

    return "\n".join(lines)


def format_markdown(report: AnalysisReport) -> str:
    """Format an AnalysisReport as a clean Markdown report suitable for CTF writeups."""
    elf = report.elf
    mit = report.mitigations
    lines: list[str] = [
        f"## ELF Triage Report: `{elf.path}`",
        "",
        "| Property | Value |",
        "| :--- | :--- |",
        f"| **Format** | ELF{elf.bits} ({elf.endianness}-endian) |",
        f"| **Architecture** | {elf.machine} |",
        f"| **Type** | {elf.elf_type} |",
        f"| **Entry Point** | `{hex(elf.entry_point)}` |",
        f"| **File Size** | {elf.file_size:,} bytes |",
        f"| **File Entropy** | {report.file_entropy:.2f} / 8.00 |",
        f"| **Interpreter** | `{elf.interpreter or 'None'}` |",
        f"| **Build ID** | `{elf.build_id or 'None'}` |",
        f"| **Compiler** | `{elf.compiler or 'Unknown'}` |",
        "",
        "### Security Mitigations",
        "",
        "| Mitigation | Status |",
        "| :--- | :--- |",
        f"| **RELRO** | {mit.relro} |",
        f"| **Stack Canary** | {'Enabled' if mit.canary else 'Disabled'} |",
        f"| **NX** | {'Enabled' if mit.nx else 'Disabled'} |",
        f"| **PIE** | {mit.pie} |",
        f"| **FORTIFY** | {'Enabled' if mit.fortify else 'Disabled'} |",
        f"| **Stripped** | {'Yes' if mit.stripped else 'No'} |",
    ]


    relocations = [relocation for relocation in report.elf.relocations if relocation.is_plt or relocation.got_address is not None]
    if relocations:
        lines.extend(
            [
                "",
                "### PLT/GOT Relocations",
                "",
                "| Type | Symbol | Relocation/GOT address | PLT address | State |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for relocation in relocations:
            state = "Undefined import" if relocation.is_unresolved else "Defined or non-symbol"
            got = hex(relocation.got_address) if relocation.got_address is not None else "—"
            plt = hex(relocation.plt_address) if relocation.plt_address is not None else "—"
            lines.append(
                f"| {relocation.type_name} | {relocation.symbol or '<none>'} | "
                f"{got} | {plt} | {state} |"
            )

    if report.crypto_signatures:
        lines.extend(
            [
                "",
                "### Crypto Constant Signatures",
                "",
                "| Signature | Section | File offset | Size |",
                "| :--- | :--- | :--- | ---: |",
            ]
        )
        for signature in report.crypto_signatures:
            lines.append(
                f"| {signature.name} | {signature.section} | "
                f"{hex(signature.file_offset)} | {signature.size} |"
            )

    if report.findings:
        lines.extend(
            [
                "",
                "### Notable Symbols",
                "",
                "| Severity | Symbol | Category | Note |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            lines.append(f"| **{f.severity}** | `{f.symbol}` | {f.category} | {f.note} |")

    if report.strings:
        lines.extend(["", "### Extracted Strings", "", "```text"])
        for st in report.strings:
            lines.append(f"{hex(st.offset)} [{st.encoding}]: {st.value}")
        lines.append("```")

    return "\n".join(lines)


def format_json(reports: list[AnalysisReport]) -> str:
    """Format one or more AnalysisReports as pretty-printed JSON."""
    payload = reports[0].to_dict() if len(reports) == 1 else [r.to_dict() for r in reports]
    return json.dumps(payload, indent=2, ensure_ascii=False)
