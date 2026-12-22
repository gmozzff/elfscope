<div align="center">

<h1>elfscope</h1>

<p>
  <b>Zero-dependency ELF binary triage &amp; security analyzer for Reverse Engineering and Pwn</b>
</p>

<p>
  <img src="https://img.shields.io/badge/Python-3.9%2B-0D1117?style=flat-square&logo=python&logoColor=58A6FF" alt="Python 3.9+" />
  <img src="https://img.shields.io/badge/Dependencies-0-0D1117?style=flat-square&logoColor=3FB950" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/License-MIT-0D1117?style=flat-square&logoColor=C9D1D9" alt="MIT License" />
</p>

</div>

## 1. Project Overview

`elfscope` is a lightweight, pure-Python command-line tool that combines initial ELF binary inspection (`file`, `checksec`, `readelf`, dangerous symbol triage, section entropy analysis, and string extraction) into a single fast command.

It parses **ELF32** and **ELF64** binaries (both little-endian and big-endian) directly from raw bytes using Python's standard library—requiring **zero third-party runtime dependencies**—making it portable across Linux, Kali, WSL, and minimal CTF environments.

## 2. Features

- **Pure-Python ELF32 / ELF64 Parser:** Extracts architecture, endianness, entry point, program headers, sections, interpreter, dynamic linked libraries (`DT_NEEDED`), and symbol tables (`.dynsym`, `.symtab`).
- **Exploit Mitigation Analysis:** Checks **RELRO** (`Full` / `Partial` / `None`), **Stack Canary**, **NX**, **PIE / DSO**, **FORTIFY_SOURCE**, **RPATH / RUNPATH**, and **Stripped** status.
- **Dangerous Symbol Scanner:** Flags high-interest Pwn/RE functions across Memory Corruption (`gets`, `strcpy`, `sprintf`), Format String (`printf`, `vprintf`), Command Execution (`system`, `popen`, `execve`), Memory Protection (`mprotect`, `mmap`), and optional Heap (`malloc`/`free`) categories.
- **Shannon Entropy Analysis:** Calculates file-level and per-section entropy (`0.00–8.00`) and flags high-entropy sections (`>= 7.00`) that may indicate packing or encryption.
- **Regex String Extraction:** Extracts printable ASCII strings with exact file offsets and regex filtering (e.g., `/bin/sh`, `flag\{.*\}`).
- **ELF Relocations:** Reports x86-64 relocation types, undefined imports, GOT slots, and conventional `.plt` / `.plt.sec` entry estimates.
- **Crypto Constant Triage:** Searches `.data` and `.rodata` for AES S-box, SHA-256 IV, CRC32 table, RC4 permutation, and ChaCha20 constant signatures. A match is a triage lead, not proof of algorithm use.
- **String Extraction:** Extracts printable ASCII and optional UTF-16LE strings with exact file offsets and regex filtering.
- **Multiple Output Formats:** Clean terminal output, structured `--json`, `--markdown`, and compact checksec-style `--oneline` reports.

## 3. Demo

```console
$ elfscope ./challenge --strings --string-filter "/bin/sh"
=== elfscope :: ./challenge ===
  Arch/Format : ELF64 little-endian | x86-64 (AMD64) | EXEC (Executable)
  Entry Point : 0x401060 | Size: 16,120 bytes | Entropy: 3.12
  Interpreter : /lib64/ld-linux-x86-64.so.2
  Linked Libs : libc.so.6

[Security Mitigations]
  RELRO       : None
  Stack Canary: Disabled
  NX          : Disabled (RWX Stack)
  PIE         : Disabled
  FORTIFY     : Disabled
  Stripped    : No (Symbols Present)

[Dangerous / Notable Symbols (3)]
  [HIGH  ] strcpy       (Memory Corruption) - No bounds check on destination buffer.
  [HIGH  ] system       (Command Execution) - Executes shell command; high-value target in Pwn/RE.
  [MEDIUM] printf       (Format String) - Format string vulnerability if user controls format arg.

[Extracted Strings (1)]
      0x2004 : /bin/sh
```

## 4. Architecture

```text
CLI (cli.py)
  ├── parser.py       -> Raw ELF32/ELF64 header, segment, section, dynamic & symbol parsing
  ├── entropy.py      -> File & section Shannon entropy annotation
  ├── mitigations.py  -> RELRO, Canary, NX, PIE, FORTIFY, RPATH/RUNPATH evaluation
  ├── scanner.py      -> Dangerous symbols and ASCII/UTF-16LE extraction
  ├── signatures.py   -> Exact crypto table/constant signatures in data sections
  └── formatter.py    -> Terminal, JSON, Markdown, and one-line output
```

All modules communicate through immutable typed dataclasses defined in `models.py`, keeping parsing, analysis, and output cleanly separated.

Relocation output marks undefined dynamic symbols as imports requiring loader resolution. Conventional PLT addresses are estimates from relocation order and `.plt` / `.plt.sec` entry size; verify unusual linker layouts against disassembly. Crypto signatures are triage indicators, not proof that an algorithm is implemented or used.

## 5. Installation

Requires **Python 3.9+** (no external packages needed).

```bash
git clone https://github.com/gmozzff/elfscope.git
cd elfscope
pip install -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python3 -m elfscope /bin/ls
```

## 6. Usage

```bash
elfscope [OPTIONS] <file1> [file2 ...]
```

| Flag | Description |
| :--- | :--- |
| `--json` | Output structured JSON report |
| `--markdown` | Output Markdown report for CTF writeups |
| `--no-color` | Disable ANSI colors in terminal output |
| `--all-symbols` | Include `INFO`-level heap symbols (`malloc`, `calloc`, `realloc`, `free`) |
| `--strings` | Extract printable ASCII strings with file offsets |
| `--utf16le` | Also extract UTF-16LE strings; implies `--strings` |
| `--crypto` | Scan `.data` and `.rodata` for known crypto constants |
| `--oneline` | Print compact checksec-style mitigation summaries |
| `--min-str-len N` | Minimum string length (default: `5`) |
| `--string-filter REGEX` | Case-insensitive regex filter for extracted strings |
| `--string-limit N` | Maximum number of strings to return (default: `100`) |
| `-o, --output PATH` | Write report to a file |
| `-V, --version` | Show installed version |

## 7. Examples

Analyze a binary and export a Markdown writeup section:

```bash
elfscope ./chall --markdown -o triage.md
```

Batch-scan multiple binaries to JSON and inspect mitigations with `jq`:

```bash
elfscope ./chall1 ./chall2 --json | jq '.[].mitigations'
```

Scan printable ASCII and UTF-16LE strings, then check data sections for exact signatures:

```bash
elfscope ./chall --strings --utf16le --crypto --json
```

Print a compact mitigation summary:

```bash
elfscope ./chall --oneline
```

## 8. Configuration

`elfscope` requires no configuration files or environment variables. Terminal color output automatically disables when piping stdout or writing to a file via `-o`.

## 9. Testing

Run the full unit and integration test suite:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

When `gcc` is present on the host, `tests/test_analysis.py` compiles hardened and unhardened ELF64 binaries and checks real PLT/GOT relocations end-to-end. The parser suite also exercises every truncated prefix of a valid ELF header.

Run the reproducible local benchmark against an ELF binary:

```bash
PYTHONPATH=src python3 benchmarks/benchmark.py /bin/ls --iterations 25
```

The benchmark prints median analysis time and analyses per second; timings vary by host.

## 10. Roadmap

- [ ] Add bounded support for ELF extended section/program header numbering.
- [ ] Add architecture-specific relocation decoders for AArch64 and RISC-V.
- [ ] Add optional JSON schema versioning and stable API guarantees.

## Release

`pyproject.toml` tracks the next package version. After tests pass, publish the GitHub Release from a semantic version tag:

```bash
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
```

The tag workflow runs tests and creates release notes from merged changes.

## 11. Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

## 12. Security & Ethical Use

`elfscope` is strictly a static analysis tool for Reverse Engineering, CTF challenges, and authorized security research. See [SECURITY.md](SECURITY.md).

## 13. License

Released under the [MIT License](LICENSE).
