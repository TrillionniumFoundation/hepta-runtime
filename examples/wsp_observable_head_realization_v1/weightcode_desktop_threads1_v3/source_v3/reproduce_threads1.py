# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Original SCAN run API, with only its configured numerical thread count changed to one."""
from __future__ import annotations
import argparse
import importlib.util
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, require, save_new
from prepare_output import OUTPUT

THREAD_NAMES = ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    require(args.out == OUTPUT, "only the frozen new output root is allowed")
    require(Path(sys.prefix).resolve() == (ROOT / "venv").resolve(), "wrong original venv")
    require(sys.dont_write_bytecode, "wrapper requires explicit -B")
    require(os.sched_getaffinity(0) == {0}, "wrapper requires original single CPU")
    require(all(os.environ.get(name) == "1" for name in THREAD_NAMES), "thread environment differs")
    expected = ROOT / "upstream" / "weightcode" / "examples" / "scan.py"
    require(Path(importlib.util.find_spec("weightcode.examples.scan").origin).resolve() == expected.resolve(),
            "SCAN API resolves outside original audited source")
    try:
        from weightcode.examples import scan as module
        from weightcode.sandbox.program import PROGRAM_WALL_S, UnisolatedRunner
        require(PROGRAM_WALL_S == 300.0, "original program deadline changed")
        runner = UnisolatedRunner(python=Path(sys.executable), memory_bytes=8 * 2**30, threads=1)
        save_new(ROOT / "attempt_threads1_v3" / "RUNNER_CONFIGURATION.json",
                 {"schema": "hepta.weightcode_scan.thread1_original_api_v3",
                  "API": "weightcode.examples.scan.run(out, runner)",
                  "scan_source": str(expected), "runner": runner.as_dict(),
                  "thread_environment": {name: os.environ[name] for name in THREAD_NAMES},
                  "affinity": [0], "program_wall_seconds": PROGRAM_WALL_S,
                  "thread_count_kind": "configured; no hardware-thread counter is claimed",
                  "scientific_parameters_changed": ["configured numerical threads: 4 to 1"],
                  "unchanged": ["original program", "data", "batch", "300-second deadline",
                                "parent", "exact child and test gates", "original forward"]})
        print("Running the original published SCAN API with one configured numerical thread.", flush=True)
        summary = module.run(args.out, runner)
        return 0 if summary.get("matches_paper") else 1
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        print(f"weightcode: {exc}", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
