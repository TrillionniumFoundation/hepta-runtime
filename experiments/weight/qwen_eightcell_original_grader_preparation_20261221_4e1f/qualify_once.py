"""Original primary/lenient grading in a main-thread CPU subprocess."""
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time
import traceback
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grader_io import (check_manifest, cpu_only, js, limits, pin, runtime_check,
                       target_check, tree_size, write_json)
from exact_author import load

def loaded_identity(maximum):
    paths, origins = set(), {}
    for name, module in list(sys.modules.items()):
        file = getattr(module, "__file__", None)
        if file and Path(file).is_file():
            resolved = str(Path(file).resolve())
            paths.add(resolved)
            origins[name] = resolved
    maps = Path("/proc/self/maps").read_bytes()
    if len(maps) > 1 << 20:
        raise RuntimeError("MAPS_SIZE")
    for line in maps.decode().splitlines():
        bits = line.split(maxsplit=5)
        if len(bits) == 6 and bits[5].startswith("/"):
            if bits[5].endswith(" (deleted)"):
                raise RuntimeError("DELETED_MAPPING")
            f = Path(bits[5]).resolve()
            if f.is_file():
                paths.add(str(f))
    if len(paths) > 4096:
        raise RuntimeError("LOADED_FILE_COUNT")
    records, total = [], 0
    for file in sorted(paths):
        total += Path(file).stat().st_size
        if total > maximum:
            raise RuntimeError("LOADED_HASH_BYTES")
        records.append(pin(file, maximum))
    return {"status": "OBSERVED_LOADED_GRADER_IDENTITY", "module_origins": origins,
            "file_pins": records, "total_bytes_hashed": total,
            "historical_author_environment_claim": False}

def main():
    p = json.loads(Path(sys.argv[1]).read_bytes())
    out, budget = Path(p["output"]), p["budget"]
    limits(budget)
    start, cpu = time.monotonic(), time.process_time()
    r = {"status": "FAILED", "stage": "fixtures", "fixture_rows_attempted": 0,
         "fixture_rows_completed": 0, "primary_is_correct_invocations": 0,
         "lenient_predicate_invocations": 0, "underlying_verify_invocations": None,
         "underlying_verify_count_reason": "original bodies not instrumented or rewritten",
         "model_calls": 0, "gpu_calls": 0}
    try:
        r["source_before"] = check_manifest(p["source_manifest_pin"])
        r["inputs_before"] = check_manifest(p["input_manifest_pin"])
        r["runtime_before"] = runtime_check(p["python_profile_pin"])
        r["cpu_before"] = cpu_only()
        r["target_before"] = target_check(p["installed_target_manifest_pin"], p["private_target"])
        if threading.current_thread() is not threading.main_thread():
            raise RuntimeError("MAIN_THREAD_REQUIRED")
        if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
            raise RuntimeError("NO_TOTAL_ALARM_IN_GRADER")
        if any(importlib.util.find_spec(n) is not None for n in ("math_verify", "latex2sympy2_extended", "antlr4")):
            raise RuntimeError("PRIVATE_ADDITIONS_ALREADY_VISIBLE")
        if any(importlib.util.find_spec(n) is not None for n in ("gmpy2", "flint")):
            raise RuntimeError("UNDECLARED_OPTIONAL_SYMPY_BACKEND")
        before_path = list(sys.path)
        q, evaluator, projected = load(p)
        write_json(out / "AUTHOR_PROJECTION.json", projected)
        q.mv()
        if sys.path[:len(before_path)] != before_path or sys.path[len(before_path):] != [p["private_target"]]:
            raise RuntimeError("AUTHOR_END_APPEND_REQUIRED")
        if q._timeouts() != 5:
            raise RuntimeError("ORIGINAL_FIVE_SECOND_TIMEOUT")
        r["versions"] = {name: importlib.metadata.version(name) for name in p["expected_versions"]}
        if r["versions"] != p["expected_versions"]:
            raise RuntimeError("DEPENDENCY_VERSION")
        for name in ("math_verify", "latex2sympy2_extended", "antlr4"):
            if not Path(sys.modules[name].__file__).resolve().is_relative_to(Path(p["private_target"]).resolve()):
                raise RuntimeError("PRIVATE_MODULE_ORIGIN: " + name)
        for name in ("sympy", "mpmath"):
            if str(Path(sys.modules[name].__file__).resolve().parent) != p["existing_package_roots"][name]:
                raise RuntimeError("EXISTING_MODULE_SHADOWED: " + name)
        r["loaded_before_pin"] = write_json(out / "LOADED_BEFORE.private.json", loaded_identity(budget["loaded_hash_bytes"]))
        fixtures = js(p["rows_pin"])
        if fixtures["fixture_count"] != 24 or len(fixtures["rows"]) != 24:
            raise RuntimeError("FIXTURE_COUNT")
        returned = []
        with (out / "ROWS_RETURNED.jsonl").open("xb") as f:
            for row in fixtures["rows"]:
                r["fixture_rows_attempted"] += 1
                item = {"id": row["id"], "status": "FAILED", "expected": row["expected"]}
                rw, rc = time.monotonic(), time.process_time()
                try:
                    pred, boxes = q.extract(row["text"])
                    r["primary_is_correct_invocations"] += 1
                    good = q.is_correct(pred, row["answer"])
                    r["lenient_predicate_invocations"] += 1
                    loose = evaluator.lenient_correct(row["text"], pred, good, row["answer"])
                    observed = {"pred": pred, "boxes": boxes, "correct": bool(good),
                                "lenient_correct": bool(loose),
                                "no_answer_finished": pred is None and row["finish_reason"] != "length",
                                "cut": row["finish_reason"] == "length"}
                    item["observed"] = observed
                    item["status"] = "PASS" if observed == row["expected"] else "MISMATCH"
                    r["fixture_rows_completed"] += 1
                except Exception as exc:
                    item["error"] = {"type": type(exc).__name__, "message": str(exc),
                                     "traceback": traceback.format_exc()}
                item["wall_seconds"] = time.monotonic() - rw
                item["cpu_seconds"] = time.process_time() - rc
                f.write((json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n").encode())
                f.flush()
                os.fsync(f.fileno())
                returned.append(item)
        r["fixture_passed"] = sum(x["status"] == "PASS" for x in returned)
        r["fixture_failed"] = sum(x["status"] != "PASS" for x in returned)
        r["original_parse_cache"] = q._parsed.cache_info()._asdict()
        r["loaded_after_pin"] = write_json(out / "LOADED_AFTER.private.json", loaded_identity(budget["loaded_hash_bytes"]))
        r["source_after"] = check_manifest(p["source_manifest_pin"])
        r["inputs_after"] = check_manifest(p["input_manifest_pin"])
        r["runtime_after"] = runtime_check(p["python_profile_pin"])
        r["target_after"] = target_check(p["installed_target_manifest_pin"], p["private_target"])
        r["cpu_after"] = cpu_only()
        if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
            raise RuntimeError("LIBRARY_LEFT_ALARM")
        if tree_size(out) > budget["output_bytes"]:
            raise RuntimeError("OUTPUT_LIMIT")
        if r["fixture_passed"] != 24:
            raise RuntimeError("FIXTURE_MISMATCH_NO_POSTHOC_REPAIR")
        r["status"] = "FIXTURE_QUALIFICATION_COMPLETE"
    except BaseException as exc:
        r["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    r["worker_wall_sample_seconds"] = time.monotonic() - start
    r["worker_cpu_sample_seconds"] = time.process_time() - cpu
    r["sample_precedes_result_write"] = True
    write_json(out / "RESULT.json", r)
    return 0 if r["status"] == "FIXTURE_QUALIFICATION_COMPLETE" else 1

if __name__ == "__main__":
    raise SystemExit(main())

