# Contributing to elfscope

Thank you for considering contributing to **elfscope**!

## Development Setup

```bash
git clone https://github.com/gmozzff/elfscope.git
cd elfscope
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

If `gcc` is installed, the test suite automatically compiles hardened and unhardened ELF test fixtures to validate mitigation detection end-to-end.

## Guidelines

- Keep runtime dependencies at **zero** (Python 3.9+ standard library only).
- Add unit tests for every new ELF feature, mitigation check, or edge case.
- Handle malformed/truncated binary inputs safely without unhandled exceptions.
- Use clear commit messages (e.g., `feat:`, `fix:`, `test:`, `docs:`).
