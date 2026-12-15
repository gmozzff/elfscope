"""ELF binary exploit mitigation checker (RELRO, Canary, NX, PIE, FORTIFY)."""

from __future__ import annotations

from .models import ELFInfo, MitigationReport
from .parser import (
    DT_BIND_NOW,
    DT_FLAGS,
    DT_FLAGS_1,
    ET_DYN,
    PT_GNU_RELRO,
    PT_GNU_STACK,
)

PF_X = 0x1
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

CANARY_SYMBOLS = frozenset({"__stack_chk_fail", "__stack_chk_guard", "__intel_security_cookie"})


def check_mitigations(elf: ELFInfo) -> MitigationReport:
    """Evaluate standard Linux ELF exploit mitigations from parsed ELF metadata."""
    has_relro_segment = any(ph.p_type == PT_GNU_RELRO for ph in elf.program_headers)
    bind_now = False
    has_pie_flag = False

    for tag, val in elf.dynamic_entries:
        if tag == DT_BIND_NOW:
            bind_now = True
        elif tag == DT_FLAGS and (val & DF_BIND_NOW):
            bind_now = True
        elif tag == DT_FLAGS_1:
            if val & DF_1_NOW:
                bind_now = True
            if val & DF_1_PIE:
                has_pie_flag = True

    if has_relro_segment and bind_now:
        relro = "Full"
    elif has_relro_segment:
        relro = "Partial"
    else:
        relro = "None"

    # NX: enabled unless PT_GNU_STACK explicitly has PF_X set
    nx = True
    for ph in elf.program_headers:
        if ph.p_type == PT_GNU_STACK:
            nx = (ph.p_flags & PF_X) == 0
            break

    # PIE: ET_DYN with DF_1_PIE or PT_INTERP is a PIE executable; otherwise DSO
    if elf.elf_type_raw == ET_DYN:
        if has_pie_flag or elf.interpreter is not None:
            pie = "Enabled"
        else:
            pie = "DSO"
    else:
        pie = "Disabled"

    base_symbols = {sym.split("@", 1)[0] for sym in elf.symbols}
    canary = bool(base_symbols & CANARY_SYMBOLS)
    fortify = any(
        sym.startswith("__") and sym.endswith("_chk") and sym not in CANARY_SYMBOLS
        for sym in base_symbols
    )

    return MitigationReport(
        relro=relro,
        canary=canary,
        nx=nx,
        pie=pie,
        fortify=fortify,
        rpath=elf.rpath,
        runpath=elf.runpath,
        stripped=not elf.has_symtab,
    )
