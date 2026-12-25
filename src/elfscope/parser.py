"""Pure-Python ELF32 and ELF64 binary parser using only the standard library."""

from __future__ import annotations

import struct
from pathlib import Path

from .models import ELFInfo, ProgramHeader, RelocationInfo, SectionInfo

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
SHT_RELA = 4
SHT_REL = 9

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
    relocations = _parse_relocations(data, bits, endian_prefix, raw_sections, e_machine)
    build_id = _extract_build_id(data, endian_prefix, program_headers, raw_sections)
    compiler = _extract_compiler(data, raw_sections)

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
        relocations=relocations,
        build_id=build_id,
        compiler=compiler,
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


X86_64_RELOCATION_TYPES: dict[int, str] = {
    0: "R_X86_64_NONE",
    1: "R_X86_64_64",
    2: "R_X86_64_PC32",
    3: "R_X86_64_GOT32",
    4: "R_X86_64_PLT32",
    5: "R_X86_64_COPY",
    6: "R_X86_64_GLOB_DAT",
    7: "R_X86_64_JUMP_SLOT",
    8: "R_X86_64_RELATIVE",
    9: "R_X86_64_GOTPCREL",
    10: "R_X86_64_32",
    11: "R_X86_64_32S",
    12: "R_X86_64_16",
    13: "R_X86_64_PC16",
    14: "R_X86_64_8",
    15: "R_X86_64_PC8",
    16: "R_X86_64_DTPMOD64",
    17: "R_X86_64_DTPOFF64",
    18: "R_X86_64_TPOFF64",
    19: "R_X86_64_TLSGD",
    20: "R_X86_64_TLSLD",
    21: "R_X86_64_DTPOFF32",
    22: "R_X86_64_GOTTPOFF",
    23: "R_X86_64_TPOFF32",
    24: "R_X86_64_PC64",
    25: "R_X86_64_GOTOFF64",
    26: "R_X86_64_GOTPC32",
    27: "R_X86_64_GOT64",
    28: "R_X86_64_GOTPCREL64",
    29: "R_X86_64_GOTPC64",
    30: "R_X86_64_GOTPLT64",
    31: "R_X86_64_PLTOFF64",
    32: "R_X86_64_SIZE32",
    33: "R_X86_64_SIZE64",
    34: "R_X86_64_GOTPC32_TLSDESC",
    35: "R_X86_64_TLSDESC_CALL",
    36: "R_X86_64_TLSDESC",
    37: "R_X86_64_IRELATIVE",
    38: "R_X86_64_RELATIVE64",
    41: "R_X86_64_GOTPCRELX",
    42: "R_X86_64_REX_GOTPCRELX",
}


def _symbol_records(
    data: bytes,
    bits: int,
    endian: str,
    sections: list[SectionInfo],
    section_index: int,
) -> list[tuple[str, int, int]]:
    if not (0 <= section_index < len(sections)):
        return []
    symbol_section = sections[section_index]
    if symbol_section.sh_type not in (SHT_SYMTAB, SHT_DYNSYM):
        return []
    if not (0 <= symbol_section.sh_link < len(sections)):
        return []

    strings_section = sections[symbol_section.sh_link]
    string_data = _safe_slice(data, strings_section.sh_offset, strings_section.sh_size)
    symbol_data = _safe_slice(data, symbol_section.sh_offset, symbol_section.sh_size)
    minimum_size = 24 if bits == 64 else 16
    entry_size = symbol_section.sh_entsize if symbol_section.sh_entsize >= minimum_size else minimum_size
    records: list[tuple[str, int, int]] = []

    for offset in range(0, len(symbol_data) - minimum_size + 1, entry_size):
        if bits == 64:
            name_offset, _info, _other, section_index, value, _size = struct.unpack_from(
                f"{endian}IBBHQQ", symbol_data, offset
            )
        else:
            name_offset, value, _size, _info, _other, section_index = struct.unpack_from(
                f"{endian}IIIBBH", symbol_data, offset
            )
        records.append((_read_c_string(string_data, name_offset), value, section_index))
    return records


def _parse_relocations(
    data: bytes,
    bits: int,
    endian: str,
    sections: list[SectionInfo],
    machine: int,
) -> list[RelocationInfo]:
    relocations: list[RelocationInfo] = []
    plt_sections = [section for section in sections if section.name in (".plt.sec", ".plt")]
    plt_section = next((section for section in plt_sections if section.name == ".plt.sec"), None)
    if plt_section is None:
        plt_section = next((section for section in plt_sections if section.name == ".plt"), None)
    plt_entry_size = plt_section.sh_entsize if plt_section and plt_section.sh_entsize >= 8 else 16
    plt_ordinal = 0

    for relocation_section in sections:
        if relocation_section.sh_type not in (SHT_RELA, SHT_REL):
            continue
        if not (0 <= relocation_section.sh_link < len(sections)):
            continue

        symbol_records = _symbol_records(data, bits, endian, sections, relocation_section.sh_link)
        if relocation_section.sh_type == SHT_RELA:
            entry_format = f"{endian}QQq" if bits == 64 else f"{endian}IIi"
            minimum_size = 24 if bits == 64 else 12
        else:
            entry_format = f"{endian}QQ" if bits == 64 else f"{endian}II"
            minimum_size = 16 if bits == 64 else 8
        entry_size = relocation_section.sh_entsize if relocation_section.sh_entsize >= minimum_size else minimum_size
        raw = _safe_slice(data, relocation_section.sh_offset, relocation_section.sh_size)
        is_plt_section = ".plt" in relocation_section.name

        for position in range(0, len(raw) - minimum_size + 1, entry_size):
            values = struct.unpack_from(entry_format, raw, position)
            relocation_offset, relocation_info = values[:2]
            addend = values[2] if relocation_section.sh_type == SHT_RELA else None
            if bits == 64:
                symbol_index = relocation_info >> 32
                relocation_type = relocation_info & 0xFFFFFFFF
            else:
                symbol_index = relocation_info >> 8
                relocation_type = relocation_info & 0xFF

            if 0 <= symbol_index < len(symbol_records):
                symbol_name, symbol_value, symbol_section_index = symbol_records[symbol_index]
            else:
                symbol_name, symbol_value, symbol_section_index = "", 0, 0

            if machine == 62:
                type_name = X86_64_RELOCATION_TYPES.get(
                    relocation_type, f"R_X86_64_{relocation_type}"
                )
            else:
                type_name = f"R_MACHINE_{machine}_{relocation_type}"

            got_address = relocation_offset if relocation_type in (6, 7) and machine == 62 else None
            plt_address = None
            if relocation_type == 7 and is_plt_section and plt_section is not None:
                reserved_entries = 0 if plt_section.name == ".plt.sec" else 1
                plt_address = plt_section.sh_addr + (plt_ordinal + reserved_entries) * plt_entry_size
                plt_ordinal += 1

            relocations.append(
                RelocationInfo(
                    offset=relocation_offset,
                    symbol=symbol_name,
                    relocation_type=relocation_type,
                    type_name=type_name,
                    section=relocation_section.name,
                    is_plt=is_plt_section,
                    is_unresolved=bool(symbol_name and symbol_value == 0 and symbol_section_index == 0),
                    got_address=got_address,
                    plt_address=plt_address,
                    addend=addend,
                )
            )

    return relocations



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


_PT_NOTE = 4
_SHT_NOTE = 7
_NT_GNU_BUILD_ID = 3


def _align4(val: int) -> int:
    return (val + 3) & ~3


def _scan_note_blob(blob: bytes, endian: str) -> str | None:
    pos = 0
    while pos + 12 <= len(blob):
        namesz, descsz, n_type = struct.unpack_from(f"{endian}III", blob, pos)
        pos += 12
        name_end = pos + _align4(namesz)
        desc_start = name_end
        desc_end = desc_start + _align4(descsz)
        if name_end > len(blob) or desc_start + descsz > len(blob):
            break
        name = blob[pos : pos + namesz].rstrip(b"\x00")
        if name == b"GNU" and n_type == _NT_GNU_BUILD_ID and descsz > 0:
            return blob[desc_start : desc_start + descsz].hex()
        if desc_end <= pos:
            break
        pos = desc_end
    return None


def _extract_build_id(
    data: bytes,
    endian: str,
    program_headers: list[ProgramHeader],
    sections: list[SectionInfo],
) -> str | None:
    for sec in sections:
        if sec.sh_type == _SHT_NOTE and sec.sh_size > 0:
            hit = _scan_note_blob(_safe_slice(data, sec.sh_offset, sec.sh_size), endian)
            if hit:
                return hit
    for ph in program_headers:
        if ph.p_type == _PT_NOTE and ph.p_filesz > 0:
            hit = _scan_note_blob(_safe_slice(data, ph.p_offset, ph.p_filesz), endian)
            if hit:
                return hit
    return None


def _extract_compiler(data: bytes, sections: list[SectionInfo]) -> str | None:
    for sec in sections:
        if sec.name == ".comment" and sec.sh_size > 0:
            raw = _safe_slice(data, sec.sh_offset, sec.sh_size)
            parts = [p.decode("utf-8", errors="replace").strip() for p in raw.split(b"\x00") if p.strip()]
            return "; ".join(dict.fromkeys(parts)) if parts else None
    return None
