#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Rebuild both fixed HIA source rewrites, check resources and optionally measure them."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent
B3 = "6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"
PHASES = [
    ("stage1", "source_map_stage1_v1.hepta",
     "dbf22ac96e85ed3068c28f17a3d9649e8e2ce6def36f5c3caaa7461db14b011d",
     "e17c9731060b068785aac71a70895bb8268f95c607cde7c7f6e806e4ece4b119"),
    ("stage2_indexed", "source_map_stage2_indexed_v1.hepta",
     "d29e597996879dba2992122b1227240f8be1953f52ad7137b4d76aa39d9751b7",
     "b35f210840c1dc4d9fdce6e1d6c2012b2464faf9a22023f0cf94893e932d3be7"),
]


def check(path, digest):
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"unexpected identity for {path.name}")


def main():
    if not (__debug__ and sys.flags.isolated and sys.dont_write_bytecode):
        raise ValueError("use -I -B")
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    hepta, compiler, out = [x.resolve() for x in (args.hepta, args.compiler, args.output)]
    if out.exists() or out.is_relative_to(SOURCE):
        raise ValueError("choose a fresh output outside this package")
    check(compiler, B3)
    env = dict(os.environ, MALLOC_ARENA_MAX="2", MALLOC_MMAP_THRESHOLD_="65536",
               MALLOC_TRIM_THRESHOLD_="65536")

    def run(script, *arguments):
        subprocess.run([sys.executable, "-I", "-B", script, *arguments], check=True, env=env)

    run(HERE / "rewrite.py", hepta, SOURCE, out, "wcar")
    for i, (directory, name, src_hash, image_hash) in enumerate(PHASES, 1):
        check(out / name, src_hash)
        build = out / f"native{i}"
        run(SOURCE / directory / f"build_stage{i}.py", "--hepta", hepta, "--compiler", compiler,
            "--source", out / name, "--output", build)
        meta = json.loads((build / "BUILD.json").read_bytes())
        check(Path(meta["image_path"]), image_hash)
    first, second = (out / p[1] for p in PHASES)
    run(HERE / "prove_guards.py", first, out / "guards")
    run(HERE / "qualify_stage1.py", hepta, SOURCE / "stage1", first, out / "native1/BUILD.json",
        out / "qualification1")
    run(HERE / "fixtures.py", "--report-indexed-package", SOURCE / "report_indexed",
        "--output", out / "reference")
    stage = SOURCE / "stage2_indexed"
    run(stage / "qualify_stage2.py", "--hepta", hepta, "--source", second, "--build",
        out / "native2/BUILD.json", "--fixtures", out / "reference/fixtures",
        "--output", out / "qualification2", "--private-controls")
    run(stage / "qualify_ownership.py", "--hepta", hepta, "--source", second,
        "--qualification", out / "qualification2", "--output", out / "ownership2")
    if args.benchmark:
        run(HERE / "compare.py", out, out / "pairs.json")
    check(compiler, B3)
    print(json.dumps({"status": "PASS", "timings": args.benchmark, "compiler": B3,
                      "production": False, "original_rust_executed": False}))


if __name__ == "__main__":
    main()
