"""Measure repeated elfscope analysis runs without third-party tooling."""

from __future__ import annotations

import argparse
import statistics
import time
from pathlib import Path

from elfscope.cli import analyze_file


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="ELF file to analyze")
    parser.add_argument("--iterations", type=int, default=25)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be at least 1")

    samples = []
    for _ in range(args.iterations):
        start = time.perf_counter()
        analyze_file(args.binary, include_strings=True, include_crypto=True)
        samples.append(time.perf_counter() - start)

    median = statistics.median(samples)
    print(f"file: {args.binary}")
    print(f"iterations: {args.iterations}")
    print(f"median_seconds: {median:.6f}")
    print(f"analyses_per_second: {1.0 / median:.2f}" if median else "analyses_per_second: inf")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
