"""Dangerous symbol scanner and printable string extractor for RE/Pwn triage."""

from __future__ import annotations

import re

from .models import ELFInfo, ExtractedString, SecurityFinding

# Curated symbol triage rules for CTF Pwn & Reverse Engineering analysis.
# Format: symbol -> (category, severity, short technical note)
DANGEROUS_SYMBOLS: dict[str, tuple[str, str, str]] = {
    "gets": ("Memory Corruption", "HIGH", "Unbounded stack/buffer read; classic buffer overflow sink."),
    "strcpy": ("Memory Corruption", "HIGH", "No bounds check on destination buffer."),
    "strcat": ("Memory Corruption", "HIGH", "No bounds check when concatenating strings."),
    "sprintf": ("Memory Corruption", "HIGH", "Unbounded formatted write to buffer."),
    "vsprintf": ("Memory Corruption", "HIGH", "Unbounded variadic formatted write."),
    "scanf": ("Memory Corruption", "MEDIUM", "Unbounded %s specifier can overflow buffers."),
    "sscanf": ("Memory Corruption", "MEDIUM", "Check format string width specifiers."),
    "memcpy": ("Memory Corruption", "LOW", "Verify length parameter against destination size."),
    "strncpy": ("Memory Corruption", "LOW", "May omit NUL terminator if source >= n."),
    "read": ("Memory Corruption", "LOW", "Check byte count vs. buffer capacity."),
    "printf": ("Format String", "MEDIUM", "Format string vulnerability if user controls format arg."),
    "fprintf": ("Format String", "LOW", "Check whether format string is user-controlled."),
    "snprintf": ("Format String", "LOW", "Check format string and signed return-value handling."),
    "vprintf": ("Format String", "MEDIUM", "Variadic format string sink."),
    "system": ("Command Execution", "HIGH", "Executes shell command; high-value target in Pwn/RE."),
    "popen": ("Command Execution", "HIGH", "Spawns shell process; check command arguments."),
    "execve": ("Command Execution", "HIGH", "Direct program execution syscall wrapper."),
    "execl": ("Command Execution", "MEDIUM", "Direct process replacement."),
    "execvp": ("Command Execution", "MEDIUM", "PATH-resolved process execution."),
    "mprotect": ("Memory Protection", "MEDIUM", "Changes page permissions (e.g., RWX shellcode stage)."),
    "mmap": ("Memory Protection", "LOW", "Maps memory regions; inspect protection flags."),
    "malloc": ("Heap", "INFO", "Dynamic heap allocation present."),
    "calloc": ("Heap", "INFO", "Zero-initialized heap allocation present."),
    "realloc": ("Heap", "INFO", "Heap resizing present; watch for UAF/null handling."),
    "free": ("Heap", "INFO", "Heap deallocation present; inspect for UAF / double-free."),
}

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def scan_dangerous_symbols(elf: ELFInfo, include_info: bool = False) -> list[SecurityFinding]:
    """Identify unique security-relevant symbols imported or defined in the ELF binary."""
    findings: list[SecurityFinding] = []
    seen_base: set[str] = set()

    for sym in elf.symbols:
        base_name = sym.split("@", 1)[0]
        if base_name in seen_base:
            continue
        rule = DANGEROUS_SYMBOLS.get(base_name)
        if not rule:
            continue
        category, severity, note = rule
        if severity == "INFO" and not include_info:
            continue
        seen_base.add(base_name)
        findings.append(
            SecurityFinding(
                symbol=base_name,
                category=category,
                severity=severity,
                note=note,
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.symbol))
    return findings


def extract_strings(
    data: bytes,
    min_length: int = 5,
    pattern: str | None = None,
    limit: int = 100,
    include_utf16le: bool = False,
) -> list[ExtractedString]:
    """Extract printable ASCII strings with file offsets, optionally filtered by regex."""
    if min_length < 1:
        raise ValueError("min_length must be >= 1")
    if limit < 1:
        raise ValueError("limit must be >= 1")

    ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode("ascii") + rb",}")
    filter_re = re.compile(pattern, re.IGNORECASE) if pattern else None

    results: list[ExtractedString] = []
    for match in ascii_re.finditer(data):
        text = match.group().decode("ascii", errors="ignore")
        if filter_re and not filter_re.search(text):
            continue
        results.append(ExtractedString(offset=match.start(), value=text, encoding="ASCII"))
        if len(results) >= limit:
            break

    if include_utf16le:
        utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_length).encode("ascii") + rb",}")
        utf16_results: list[ExtractedString] = []
        for match in utf16_re.finditer(data):
            text = match.group().decode("utf-16le", errors="ignore")
            if filter_re and not filter_re.search(text):
                continue
            utf16_results.append(ExtractedString(offset=match.start(), value=text, encoding="UTF-16LE"))
            if len(utf16_results) >= limit:
                break
        results.extend(utf16_results)
        results.sort(key=lambda item: (item.offset, item.encoding))
    return results[:limit]
