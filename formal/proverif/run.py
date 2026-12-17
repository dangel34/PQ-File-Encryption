#!/usr/bin/env python3
"""Runs every ProVerif model in this folder and checks the results.

Models in this folder state properties pqfile claims: every query must
prove true. Models in attacks/ reproduce known weaknesses (legacy formats,
inherent limits): every query must fail, which shows the model is able to
find these flaws.

Usage: python run.py [path/to/proverif]   (default: $PROVERIF, then `proverif` on PATH)
Exits non-zero if any result is not the expected one.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_proverif() -> str:
    if len(sys.argv) > 1:
        return sys.argv[1]
    exe = os.environ.get("PROVERIF") or shutil.which("proverif")
    if not exe:
        sys.exit("proverif not found: pass its path, set PROVERIF, or put it on PATH")
    return exe


def run(proverif: str, model: Path) -> list[str]:
    # proverif -lib takes the library path without its .pvl extension.
    proc = subprocess.run(
        [proverif, "-lib", str(HERE / "primitives"), str(model)],
        capture_output=True,
        text=True,
        timeout=1800,
    )
    results = [l for l in proc.stdout.splitlines() if l.startswith("RESULT")]
    if proc.returncode != 0 or not results:
        print(proc.stdout[-2000:], proc.stderr[-2000:], sep="\n")
        sys.exit(f"{model.name}: proverif failed (exit {proc.returncode})")
    return results


def main() -> None:
    proverif = find_proverif()
    failures = 0
    groups = [
        ("property", sorted(HERE.glob("*.pv")), True),
        ("attack", sorted((HERE / "attacks").glob("*.pv")), False),
    ]
    for kind, models, want_true in groups:
        for model in models:
            name = model.relative_to(HERE).as_posix()
            for line in run(proverif, model):
                proved = line.rstrip().endswith("is true.")
                ok = proved == want_true
                failures += not ok
                status = "ok  " if ok else "FAIL"
                expect = "" if ok else f"  (expected {'true' if want_true else 'not true'})"
                print(f"{status} {kind:8} {name}: {line[len('RESULT '):]}{expect}")
    if failures:
        sys.exit(f"{failures} unexpected result(s)")
    print("all results as expected")


if __name__ == "__main__":
    main()
