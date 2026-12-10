#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read the fixed F/D through the real admission entry point without staging."""
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import time
import traceback


SOURCE = "17cd3de53a8da933cbe3425a3e5e11c2469c747e"
DISTRIBUTION = "017242f1b0464149237165772a1d83fb01fbe3ca"
READERS = ("hia_native_bootstrap_distribution.py", "hia_source_derived_distribution.py",
           "hia_native_helper_mcp_integration.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--distribution", type=Path, required=True)
    parser.add_argument("--reader-directory", type=Path,
                        default=Path(__file__).resolve().parents[3] / "tests")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        parser.error("run this data-only reader with Python -I -B")
    directory = args.reader_directory.resolve(strict=True)
    report = {"source": SOURCE, "distribution": DISTRIBUTION,
        "native_execution": False, "construction_reference_files_read": False,
        "python": sys.version,
        "reader_sources": {name: sha256((directory / name).read_bytes()).hexdigest()
                           for name in READERS}}
    # A fresh private prefix also prevents reads of an old timestamp-valid pyc.
    with tempfile.TemporaryDirectory(prefix="hia-owner-reader-cache-") as cache:
        sys.pycache_prefix = cache
        path = directory / READERS[0]
        spec = importlib.util.spec_from_file_location("fixed_owner_transport_reader", path)
        reader = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), reader.__dict__)
        started = time.monotonic()
        try:
            binding, sources = reader.admit_distribution(
                args.hepta.resolve(strict=True), args.distribution.resolve(strict=True),
                SOURCE, DISTRIBUTION)
            report.update(status="BOOTSTRAP_DISTRIBUTION_ADMITTED", binding=binding,
                          native_source_count=len(sources))
        except Exception as exc:
            report.update(status="HOLD", error={"type": type(exc).__name__, "message": str(exc)},
                          traceback=traceback.format_exc())
        report["elapsed_seconds"] = time.monotonic() - started
    # Preserve every previous attempt; callers must choose a fresh report path.
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(report["status"])
    return 0 if report["status"] == "BOOTSTRAP_DISTRIBUTION_ADMITTED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
