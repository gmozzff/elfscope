# Changelog

All notable changes to **elfscope** are documented in this file.

## [0.1.0] - 2026-12-15

### Added
- Pure-Python ELF32 and ELF64 parser supporting little-endian and big-endian binaries (`parser.py`).
- Exploit mitigation checker for RELRO (Full/Partial/None), Stack Canary, NX, PIE/DSO, FORTIFY_SOURCE, RPATH/RUNPATH, and stripped status (`mitigations.py`).
- Shannon entropy analyzer for full files and individual sections to flag potential packing or encryption (`entropy.py`).
- Dangerous/notable symbol scanner for memory corruption, format string, command execution, and heap surfaces plus regex-filtered ASCII string extractor (`scanner.py`).
- Terminal, JSON, and Markdown report formatters (`formatter.py`) and CLI with batch scanning (`cli.py`).
- Unit and `gcc`-compiled ELF integration test suite (`tests/`) and GitHub Actions CI workflow.
