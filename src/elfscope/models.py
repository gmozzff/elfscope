"""Data models representing parsed ELF metadata and security analysis results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ProgramHeader:
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_filesz: int
    p_memsz: int


@dataclass(frozen=True)
class SectionInfo:
    name: str
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_entsize: int
    entropy: float = 0.0
    suspicious_entropy: bool = False


@dataclass(frozen=True)
class ELFInfo:
    path: str
    file_size: int
    bits: int
    endianness: str
    elf_type: str
    elf_type_raw: int
    machine: str
    entry_point: int
    interpreter: str | None
    program_headers: list[ProgramHeader] = field(default_factory=list)
    sections: list[SectionInfo] = field(default_factory=list)
    dynamic_entries: list[tuple[int, int]] = field(default_factory=list)
    needed_libs: list[str] = field(default_factory=list)
    rpath: str | None = None
    runpath: str | None = None
    symbols: list[str] = field(default_factory=list)
    has_symtab: bool = False
    relocations: list[RelocationInfo] = field(default_factory=list)
    build_id: str | None = None
    compiler: str | None = None


@dataclass(frozen=True)
class MitigationReport:
    relro: str
    canary: bool
    nx: bool
    pie: str
    fortify: bool
    rpath: str | None
    runpath: str | None
    stripped: bool


@dataclass(frozen=True)
class SecurityFinding:
    symbol: str
    category: str
    severity: str
    note: str


@dataclass(frozen=True)
class ExtractedString:
    offset: int
    value: str
    encoding: str = "ASCII"


@dataclass(frozen=True)
class RelocationInfo:
    offset: int
    symbol: str
    relocation_type: int
    type_name: str
    section: str
    is_plt: bool
    is_unresolved: bool
    got_address: int | None = None
    plt_address: int | None = None
    addend: int | None = None


@dataclass(frozen=True)
class CryptoSignature:
    name: str
    section: str
    file_offset: int
    size: int


@dataclass(frozen=True)
class AnalysisReport:
    elf: ELFInfo
    mitigations: MitigationReport
    file_entropy: float
    findings: list[SecurityFinding] = field(default_factory=list)
    strings: list[ExtractedString] = field(default_factory=list)
    crypto_signatures: list[CryptoSignature] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-friendly dictionary."""
        return {
            "file": {
                "path": self.elf.path,
                "size_bytes": self.elf.file_size,
                "bits": self.elf.bits,
                "endianness": self.elf.endianness,
                "type": self.elf.elf_type,
                "machine": self.elf.machine,
                "entry_point": hex(self.elf.entry_point),
                "interpreter": self.elf.interpreter,
                "build_id": self.elf.build_id,
                "compiler": self.elf.compiler,
                "needed_libs": self.elf.needed_libs,
                "file_entropy": round(self.file_entropy, 4),
            },
            "mitigations": asdict(self.mitigations),
            "relocations": [
                {
                    "offset": hex(rel.offset),
                    "symbol": rel.symbol,
                    "type": rel.type_name,
                    "type_id": rel.relocation_type,
                    "section": rel.section,
                    "is_plt": rel.is_plt,
                    "is_unresolved": rel.is_unresolved,
                    "got_address": hex(rel.got_address) if rel.got_address is not None else None,
                    "plt_address": hex(rel.plt_address) if rel.plt_address is not None else None,
                    "addend": rel.addend,
                }
                for rel in self.elf.relocations
            ],
            "crypto_signatures": [
                {
                    "name": signature.name,
                    "section": signature.section,
                    "file_offset": hex(signature.file_offset),
                    "size": signature.size,
                }
                for signature in self.crypto_signatures
            ],
            "sections": [
                {
                    "name": s.name,
                    "addr": hex(s.sh_addr),
                    "offset": hex(s.sh_offset),
                    "size": s.sh_size,
                    "entropy": round(s.entropy, 4),
                    "suspicious_entropy": s.suspicious_entropy,
                }
                for s in self.elf.sections
                if s.name or s.sh_size > 0
            ],
            "findings": [asdict(f) for f in self.findings],
            "strings": [
                {"offset": hex(st.offset), "encoding": st.encoding, "value": st.value}
                for st in self.strings
            ],
        }
