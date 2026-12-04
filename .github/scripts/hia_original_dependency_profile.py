"""Finite read-only profile of the unchanged native compiler dependency reader."""
from __future__ import annotations
import cProfile
import hashlib
import json
import os
from pathlib import Path
import platform
import pstats
import sys
import time
import types

RUNTIME = "0a7727ea05da105dc13269b87c437d8f38c682f3"
HEPTA = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
HEPTA_TREE = "8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49"
READER_BLOB = "104126933484122272d72ce916c2a00c6c1ab085"
READER_BYTES = 16538


def require(condition, message):
    if not condition:
        raise ValueError(message)


def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def main():
    runtime, hepta, output = map(lambda value: Path(value).resolve(strict=True), sys.argv[1:4])
    require(sys.flags.isolated and sys.dont_write_bytecode and platform.system() == "Linux",
            "isolated ordinary Linux observer required")
    path = runtime / "scripts/hia_native_build.py"
    raw = path.read_bytes()
    require(len(raw) == READER_BYTES and blob(raw) == READER_BLOB,
            "original full reader bytes differ")
    module = types.ModuleType("unchanged_native_dependency_reader")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    require(module._git(runtime, "rev-parse", "HEAD").strip().decode() == RUNTIME
            and module._git(hepta, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
                == [HEPTA, HEPTA_TREE],
            "original source tuples differ")
    samples = []
    initial = None
    for number in range(3):
        profiler = cProfile.Profile() if number == 2 else None
        start, cpu = time.monotonic_ns(), time.process_time_ns()
        if profiler:
            result = profiler.runcall(module.check_dependency, hepta)
        else:
            result = module.check_dependency(hepta)
        row = {"sample": number, "profiled": profiler is not None,
               "wall_ns": time.monotonic_ns() - start,
               "process_cpu_ns": time.process_time_ns() - cpu,
               "selected_source_files": len(result["files"])}
        require(result["commit"] == HEPTA and result["tree"] == HEPTA_TREE,
                "original function admitted another compiler")
        if initial is None:
            initial = result
        require(result == initial, "complete original reader results changed")
        if profiler:
            stats = pstats.Stats(profiler)
            full = []
            for (filename, lineno, function), (primitive, calls, own, cumulative, callers) in stats.stats.items():
                full.append({"file": filename, "line": lineno, "function": function,
                             "primitive_calls": primitive, "total_calls": calls,
                             "own_seconds": own, "cumulative_seconds": cumulative,
                             "callers": [{"file": key[0], "line": key[1], "function": key[2],
                                          "values": list(value) if isinstance(value, tuple) else value}
                                         for key, value in sorted(callers.items())]})
            row["all_profile_rows"] = sorted(full, key=lambda r: (-r["cumulative_seconds"], r["file"], r["line"]))
        samples.append(row)
    require(path.read_bytes() == raw and blob(path.read_bytes()) == READER_BLOB,
            "executed reader changed")
    require(module._git(runtime, "rev-parse", "HEAD").strip().decode() == RUNTIME
            and module._git(hepta, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
                == [HEPTA, HEPTA_TREE], "source tuple changed at terminal")
    report = {"schema": "hepta.runtime.original-dependency-readonly-profile.v1",
              "passed": True, "native_product_calls": 0, "model_calls": 0,
              "performance_improvement_qualified": False, "full_native_gate_qualified": False,
              "original_cancelled_job_reclassified": False,
              "reader": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                         "git_blob": READER_BLOB},
              "runtime_source": RUNTIME, "compiler_source": HEPTA,
              "actual_python": {"version": sys.version, "executable": sys.executable},
              "machine": {"system": platform.system(), "machine": platform.machine(),
                          "cpu_count": os.cpu_count()},
              "samples": samples, "original_complete_dependency_result": initial,
              "scope": "three original read-only checks; final sample is profiled and its elapsed time is not an uninstrumented benchmark"}
    out = output / "READBACK.json"
    with out.open("xb") as stream:
        stream.write(json.dumps(report, sort_keys=True, indent=2).encode() + b"\n")
    print(json.dumps({"passed": True, "native_product_calls": 0,
                      "sample_wall_ns": [r["wall_ns"] for r in samples],
                      "source_files": len(initial["files"]),
                      "report_bytes": out.stat().st_size,
                      "report_sha256": hashlib.sha256(out.read_bytes()).hexdigest()}, sort_keys=True))


if __name__ == "__main__":
    main()
