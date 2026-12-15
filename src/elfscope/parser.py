"""Pure-Python ELF32 and ELF64 binary parser using only the standard library."""

from __future__ import annotations

import struct
from pathlib import Path

from .models import ELFInfo, ProgramHeader, SectionInfo

ELF_MAGIC = b"\x7fELF"

# ELF class & data encoding
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

# ELF file types
ET_NONE = 0
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

ELF_TYPES: dict[int, str] = {
    ET_NONE: "NONE",
    ET_REL: "REL (Relocatable)",
    ET_EXEC: "EXEC (Executable)",
    ET_DYN: "DYN (Shared / PIE)",
    ET_CORE: "CORE",
}

# Common ELF architectures
ELF_MACHINES: dict[int, str] = {
    0: "None",
    3: "x86 (i386)",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86-64 (AMD64)",
    183: "AArch64 (ARM64)",
    243: "RISC-V",
}

# Program header types
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

# Section header types
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_DYNSYM = 11

# Dynamic table tags
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB


class ELFParseError(ValueError):
    """Raised when a file is not a valid or readable ELF binary."""


def _read_c_string(buf: bytes, offset: int) -> str:
    """Safely read a NUL-terminated UTF-8/latin-1 string from a byte buffer."""
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def _safe_slice(data: bytes, offset: int, size: int) -> bytes:
    """Return a bounded slice without raising on corrupted header offsets."""
    if offset < 0 or size <= 0 or offset >= len(data):
        return b""
    return data[offset : min(len(data), offset + size)]


def parse_elf(path: str | Path) -> ELFInfo:
    """Parse an ELF32 or ELF64 file from disk into an ELFInfo structure."""
    file_path = Path(path)
    if not file_path.exists():
        raise ELFParseError(f"File not found: {file_path}")
    if file_path.is_dir():
        raise ELFParseError(f"Path is a directory, not an ELF file: {file_path}")

    try:
        data = file_path.read_bytes()
    except OSError as exc:
        raise ELFParseError(f"Unable to read file '{file_path}': {exc}") from exc

    return parse_elf_bytes(data, str(file_path))


def parse_elf_bytes(data: bytes, path_label: str = "<memory>") -> ELFInfo:
    """Parse raw ELF bytes into an ELFInfo structure."""
    if len(data) < 52:
        raise ELFParseError(f"File too small ({len(data)} bytes) to be a valid ELF binary.")
    if data[:4] != ELF_MAGIC:
        raise ELFParseError("Invalid ELF magic bytes (expected 0x7f 'E' 'L' 'F').")

    ei_class = data[4]
    ei_data = data[5]

    if ei_class == ELFCLASS32:
        bits = 32
    elif ei_class == ELFCLASS64:
        bits = 64
        if len(data) < 64:
            raise ELFParseError("Truncated ELF64 header.")
    else:
        raise ELFParseError(f"Unsupported ELF class: {ei_class}")

    if ei_data == ELFDATA2LSB:
        endian_prefix = "<"
        endianness = "little"
    elif ei_data == ELFDATA2MSB:
        endian_prefix = ">"
        endianness = "big"
    else:
        raise ELFParseError(f"Unsupported ELF endianness: {ei_data}")

    if bits == 64:
        hdr_fmt = f"{endian_prefix}HHIQQQIHHHHHH"
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(hdr_fmt, data, 16)
    else:
        hdr_fmt = f"{endian_prefix}HHIIIIIHHHHHH"
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(hdr_fmt, data, 16)

    program_headers = _parse_program_headers(data, bits, endian_prefix, e_phoff, e_phentsize, e_phnum)
    interpreter = _extract_interpreter(data, program_headers)
    raw_sections = _parse_section_headers(data, bits, endian_prefix, e_shoff, e_shentsize, e_shnum, e_shstrndx)

    dynamic_entries, dynstr_bytes = _parse_dynamic(data, bits, endian_prefix, program_headers, raw_sections)
    needed_libs: list[str] = []
    rpath: str | None = None
    runpath: str | None = None

    for tag, val in dynamic_entries:
        if tag == DT_NEEDED and dynstr_bytes:
            lib_name = _read_c_string(dynstr_bytes, val)
            if lib_name:
                needed_libs.append(lib_name)
        elif tag == DT_RPATH and dynstr_bytes:
            rpath = _read_c_string(dynstr_bytes, val) or None
        elif tag == DT_RUNPATH and dynstr_bytes:
            runpath = _read_c_string(dynstr_bytes, val) or None

    symbols, has_symtab = _parse_symbols(data, bits, endian_prefix, raw_sections)

    return ELFInfo(
        path=path_label,
        file_size=len(data),
        bits=bits,
        endianness=endianness,
        elf_type=ELF_TYPES.get(e_type, f"UNKNOWN ({e_type})"),
        elf_type_raw=e_type,
        machine=ELF_MACHINES.get(e_machine, f"Unknown ({e_machine})"),
        entry_point=e_entry,
        interpreter=interpreter,
        program_headers=program_headers,
        sections=raw_sections,
        dynamic_entries=dynamic_entries,
        needed_libs=needed_libs,
        rpath=rpath,
        runpath=runpath,
        symbols=symbols,
        has_symtab=has_symtab,
    )


def _parse_program_headers(
    data: bytes,
    bits: int,
    endian: str,
    phoff: int,
    phentsize: int,
    phnum: int,
) -> list[ProgramHeader]:
    headers: list[ProgramHeader] = []
    if phoff == 0 or phnum == 0 or phentsize == 0:
        return headers

    min_size = 56 if bits == 64 else 32
    if phentsize < min_size:
        return headers

    for i in range(phnum):
        off = phoff + i * phentsize
        if off + min_size > len(data):
            break
        if bits == 64:
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                struct.unpack_from(f"{endian}IIQQQQQQ", data, off)
            )
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = (
                struct.unpack_from(f"{endian}IIIIIIII", data, off)
            )
        headers.append(
            ProgramHeader(
                p_type=p_type,
                p_flags=p_flags,
                p_offset=p_offset,
                p_vaddr=p_vaddr,
                p_filesz=p_filesz,
                p_memsz=p_memsz,
            )
        )
    return headers


def _extract_interpreter(data: bytes, program_headers: list[ProgramHeader]) -> str | None:
    for ph in program_headers:
        if ph.p_type == PT_INTERP and ph.p_filesz > 0:
            raw = _safe_slice(data, ph.p_offset, ph.p_filesz)
            interp = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
            return interp or None
    return None


def _parse_section_headers(
    data: bytes,
    bits: int,
    endian: str,
    shoff: int,
    shentsize: int,
    shnum: int,
    shstrndx: int,
) -> list[SectionInfo]:
    if shoff == 0 or shnum == 0 or shentsize == 0:
        return []

    min_size = 64 if bits == 64 else 40
    if shentsize < min_size:
        return []

    raw_entries: list[tuple[int, int, int, int, int, int, int, int]] = []
    for i in range(shnum):
        off = shoff + i * shentsize
        if off + min_size > len(data):
            break
        if bits == 64:
            (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                _sh_info,
                _sh_addralign,
                sh_entsize,
            ) = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, off)
        else:
            (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                _sh_info,
                _sh_addralign,
                sh_entsize,
            ) = struct.unpack_from(f"{endian}IIIIIIIIII", data, off)
        raw_entries.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))

    shstrtab = b""
    if 0 <= shstrndx < len(raw_entries):
        _, _, _, _, str_off, str_size, _, _ = raw_entries[shstrndx]
        shstrtab = _safe_slice(data, str_off, str_size)

    sections: list[SectionInfo] = []
    for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize in raw_entries:
        name = _read_c_string(shstrtab, sh_name) if shstrtab else ""
        sections.append(
            SectionInfo(
                name=name,
                sh_type=sh_type,
                sh_flags=sh_flags,
                sh_addr=sh_addr,
                sh_offset=sh_offset,
                sh_size=sh_size,
                sh_link=sh_link,
                sh_entsize=sh_entsize,
            )
        )
    return sections


def _parse_dynamic(
    data: bytes,
    bits: int,
    endian: str,
    program_headers: list[ProgramHeader],
    sections: list[SectionInfo],
) -> tuple[list[tuple[int, int]], bytes]:
    dyn_offset = 0
    dyn_size = 0
    dynstr_bytes = b""

    for sec in sections:
        if sec.sh_type == SHT_DYNAMIC:
            dyn_offset = sec.sh_offset
            dyn_size = sec.sh_size
            if 0 <= sec.sh_link < len(sections):
                str_sec = sections[sec.sh_link]
                dynstr_bytes = _safe_slice(data, str_sec.sh_offset, str_sec.sh_size)
            break

    if dyn_offset == 0:
        for ph in program_headers:
            if ph.p_type == PT_DYNAMIC:
                dyn_offset = ph.p_offset
                dyn_size = ph.p_filesz
                break

    if dyn_offset == 0 or dyn_size == 0:
        return [], dynstr_bytes

    entry_size = 16 if bits == 64 else 8
    fmt = f"{endian}qQ" if bits == 64 else f"{endian}iI"
    entries: list[tuple[int, int]] = []

    raw_dyn = _safe_slice(data, dyn_offset, dyn_size)
    for pos in range(0, len(raw_dyn) - entry_size + 1, entry_size):
        d_tag, d_val = struct.unpack_from(fmt, raw_dyn, pos)
        if d_tag == DT_NULL:
            break
        entries.append((d_tag, d_val))

    return entries, dynstr_bytes


def _parse_symbols(
    data: bytes,
    bits: int,
    endian: str,
    sections: list[SectionInfo],
) -> tuple[list[str], bool]:
    seen: set[str] = set()
    symbols: list[str] = []
    has_symtab = False

    sym_entry_size = 24 if bits == 64 else 16

    for sec in sections:
        if sec.sh_type not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        if sec.sh_type == SHT_SYMTAB:
            has_symtab = True

        if not (0 <= sec.sh_link < len(sections)):
            continue
        str_sec = sections[sec.sh_link]
        strtab = _safe_slice(data, str_sec.sh_offset, str_sec.sh_size)
        sym_data = _safe_slice(data, sec.sh_offset, sec.sh_size)
        step = sec.sh_entsize if sec.sh_entsize >= sym_entry_size else sym_entry_size

        for pos in range(0, len(sym_data) - sym_entry_size + 1, step):
            (st_name,) = struct.unpack_from(f"{endian}I", sym_data, pos)
            if st_name == 0:
                continue
            name = _read_c_string(strtab, st_name)
            if name and name not in seen:
                seen.add(name)
                symbols.append(name)

    return symbols, has_symtab
