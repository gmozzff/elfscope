"""elfscope: Zero-dependency ELF binary triage and security analyzer for RE & Pwn."""

from .models import (
    AnalysisReport,
    CryptoSignature,
    ELFInfo,
    ExtractedString,
    MitigationReport,
    RelocationInfo,
    SectionInfo,
    SecurityFinding,
)
from .parser import ELFParseError, parse_elf

__all__ = [
    "AnalysisReport",
    "CryptoSignature",
    "ELFInfo",
    "ELFParseError",
    "ExtractedString",
    "MitigationReport",
    "RelocationInfo",
    "SectionInfo",
    "SecurityFinding",
    "parse_elf",
    "__version__",
]

__version__ = "0.2.0"
