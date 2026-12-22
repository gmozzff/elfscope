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

If `gcc` is installed, the suite compiles hardened and unhardened ELF fixtures and checks relocation/GOT/PLT reporting. Run the opt-in benchmark with `PYTHONPATH=src python3 benchmarks/benchmark.py /bin/ls --iterations 25`.

## Guidelines

- Keep runtime dependencies at **zero** (Python 3.9+ standard library only).
- Add unit tests for every new ELF feature, mitigation check, or edge case.
- Keep crypto signatures explicit and report them as triage indicators, not algorithm proof.
- Document any heuristic used to estimate PLT addresses from section order.
- Handle malformed/truncated binary inputs safely without unhandled exceptions.
- Use clear commit messages (e.g., `feat:`, `fix:`, `test:`, `docs:`).
