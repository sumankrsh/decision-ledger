"""Time appends and verification on a throwaway ledger.

Run from the project root:  python scripts/benchmark.py [count]

Each append takes the file lock, writes one line and calls fsync, so the append
rate mostly measures the disk.
"""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

from decision_ledger import Ledger, verify_file


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    with tempfile.TemporaryDirectory() as tmp:
        ledger = Ledger(Path(tmp) / "bench")
        start = time.perf_counter()
        for n in range(count):
            ledger.record_decision(
                system="bench",
                input_ref=f"case/{n}",
                model={"name": "m", "version": "1"},
                output="approve",
                confidence=0.9,
            )
        append = time.perf_counter() - start
        start = time.perf_counter()
        result = verify_file(ledger.path)
        check = time.perf_counter() - start
    print(f"{count} appends: {count / append:,.0f} a second")
    print(f"verify {result.entries} entries: {result.entries / check:,.0f} a second (ok={result.ok})")


if __name__ == "__main__":
    main()
