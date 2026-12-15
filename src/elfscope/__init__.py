"""elfscope: Zero-dependency ELF binary triage and security analyzer for RE & Pwn."""

from .models import AnalysisReport, ELFInfo, MitigationReport, SectionInfo, SecurityFinding
from .parser import ELFParseError, parse_elf

__all__ = [
    "AnalysisReport",
    "ELFInfo",
    "ELFParseError",
    "MitigationReport",
    "SectionInfo",
    "SecurityFinding",
    "parse_elf",
    "__version__",
]

__version__ = "0.1.0"
