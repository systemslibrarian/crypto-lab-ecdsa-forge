#!/usr/bin/env python3
"""Run a starter or solution against fresh ECDSA Forge games."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path

from oracle import Oracle


def load_recover(path: Path):
    spec = importlib.util.spec_from_file_location("student_solution", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    recover = getattr(module, "recover", None)
    if not callable(recover):
        raise TypeError("the file must define recover(oracle) -> bytes")
    return recover


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("program", type=Path)
    parser.add_argument("--policy", choices=("reuse", "counter", "rfc6979"), default="reuse")
    parser.add_argument("--trials", type=int, default=20)
    args = parser.parse_args()
    if not 1 <= args.trials <= 1_000:
        parser.error("--trials must be between 1 and 1000")
    recover = load_recover(args.program)
    wins = 0
    for _ in range(args.trials):
        oracle = Oracle(args.policy)
        wins += int(oracle.check(recover(oracle)))
    print(f"policy={args.policy} successes={wins}/{args.trials} rate={wins / args.trials:.6f}")


if __name__ == "__main__":
    main()
