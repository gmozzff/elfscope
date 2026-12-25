# Changelog

All notable changes to **elfscope** are documented in this file.

## [0.3.0] - 2026-12-25

### Added
- GNU Build-ID extraction from `SHT_NOTE` and `PT_NOTE` (`NT_GNU_BUILD_ID = 3`) with bounds-hardened note parsing (`parser.py`, `models.py`).
- Compiler fingerprinting from `.comment` section entries surfaced in terminal, Markdown, and JSON reports (`parser.py`, `formatter.py`).
- Unit and `gcc`-compiled ELF integration tests (`tests/test_notes.py`).

## [0.2.0] - Unreleased

### Added
- x86-64 relocation inventory with GOT addresses, conventional PLT entry estimates, and undefined dynamic import status.
- Exact signatures for AES S-box, SHA-256 IV, CRC32 lookup tables, RC4 initial permutation, and ChaCha20 constants in `.data` and `.rodata`.
- UTF-16LE ASCII string extraction and compact `--oneline` mitigation summaries.
- Deterministic malformed-header regression coverage and an opt-in benchmark script.

### Changed
- JSON, terminal, and Markdown reports now include relocation and crypto signature results when requested.
- CI covers Python 3.9 through 3.13 and compiles sources.

## [0.1.0] - 2026-12-15

### Added
- Pure-Python ELF32 and ELF64 parser supporting little-endian and big-endian binaries (`parser.py`).
- Exploit mitigation checker for RELRO (Full/Partial/None), Stack Canary, NX, PIE/DSO, FORTIFY_SOURCE, RPATH/RUNPATH, and stripped status (`mitigations.py`).
- Shannon entropy analyzer for full files and individual sections to flag potential packing or encryption (`entropy.py`).
- Dangerous/notable symbol scanner for memory corruption, format string, command execution, and heap surfaces plus regex-filtered ASCII string extractor (`scanner.py`).
- Terminal, JSON, and Markdown report formatters (`formatter.py`) and CLI with batch scanning (`cli.py`).
- Unit and `gcc`-compiled ELF integration test suite (`tests/`) and GitHub Actions CI workflow.

