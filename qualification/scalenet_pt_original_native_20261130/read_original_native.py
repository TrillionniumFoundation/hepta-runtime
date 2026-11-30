# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One read-only native admission of each of the two already pinned original PTs."""
import hashlib
import json
from pathlib import Path
import platform
import resource
import subprocess
import sys
import time


def bounded_pin(path, length):
    with Path(path).open("rb") as source:
        raw = source.read(length + 1)
    assert len(raw) == length, "fixed byte length"
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main(binary, full, noprice, output):
    started, wall = time.process_time(), time.monotonic()
    initial = resource.getrusage(resource.RUSAGE_CHILDREN)
    root = Path(output).resolve()
    root.mkdir(mode=0o700)
    protocol_path = Path(__file__).with_name("NATIVE_READONLY_PROTOCOL.json")
    protocol = json.loads(protocol_path.read_bytes())
    record = dict(schema="hepta.scalenet.original-native-layout.readonly.v1", complete=False,
        runtime_owner_trial_qualified=False, quality=False, promotion=False,
        model_forwards=0, torch_loads=0, pickle_executed=False, candidate_created=False,
        source_modified=False, native_processes_attempted=0, native_processes_completed=0,
        original_files_hash_verified=0, results={}, cleanup_certain=True)
    try:
        assert platform.system() == "Linux" and platform.machine() == "x86_64"
        assert bounded_pin(__file__, protocol["driver"]["bytes"]) == protocol["driver"]
        assert bounded_pin(binary, protocol["worker"]["bytes"]) == protocol["worker"]
        record["worker"] = protocol["worker"]
        record["driver"] = protocol["driver"]
        for name, path in [("full", full), ("noprice", noprice)]:
            expected = protocol["inputs"][name]
            assert bounded_pin(path, expected["bytes"]) == expected
            record["original_files_hash_verified"] += 1
            remaining = 15 - (time.monotonic() - wall)
            assert remaining > 2, "no native start after read-only budget reserve"
            record["native_processes_attempted"] += 1
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            call_wall = time.monotonic()
            try:
                child = subprocess.run([str(binary), str(path)], check=False,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=min(5, remaining - 1),
                    env={}, cwd=root)
            except BaseException as error:
                # No subsequent original is inspected when terminal ownership was not returned.
                record["cleanup_certain"] = False
                row = dict(exit_code=None, complete_waited_child_cpu_seconds=None,
                    wall_seconds=time.monotonic()-call_wall, failure_type=type(error).__name__)
                record["results"][name] = row
                for field, stream in [("output", "stdout"), ("stderr", "stderr")]:
                    prefix = getattr(error, field, None)
                    row[stream + "_returned_prefix_observed"] = prefix is not None
                    if prefix is not None:
                        if isinstance(prefix, str):
                            prefix = prefix.encode()
                        if not isinstance(prefix, bytes):
                            raise TypeError("returned native prefix bytes required") from error
                        (root/(name+"."+stream)).write_bytes(prefix)
                raise
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            record["native_processes_completed"] += 1
            row = dict(exit_code=child.returncode,
                complete_waited_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
                wall_seconds=time.monotonic()-call_wall)
            record["results"][name] = row
            (root/(name+".stdout")).write_bytes(child.stdout)
            (root/(name+".stderr")).write_bytes(child.stderr)
            assert child.returncode == 0 and len(child.stdout) <= 4096 and len(child.stderr) <= 4096
            receipt = json.loads(child.stdout)
            assert receipt["schema"] == "hepta.scalenet.native-original-layout.readonly.v1"
            assert receipt["checkpoint_bytes"] == expected["bytes"]
            assert receipt["checkpoint_sha256"] == expected["sha256"]
            assert receipt["compiled_layout_sha256"] == protocol["compiled_layout"]["sha256"]
            for key in ["whole_original_and_all36_member_pins_verified",
                    "selected_four_storage_alias_shape_dtype_and_finite_words_verified"]:
                assert receipt[key] is True
            for key in ["pickle_executed", "candidate_created", "parameter_values_output",
                    "source_modified", "runtime_owner_admitted", "mutation_authority_granted",
                    "quality_verified", "promotion"]:
                assert receipt[key] is False
            assert receipt["torch_loads"] == receipt["model_forwards"] == 0
            row["receipt"] = receipt
        record["complete"] = True
    except BaseException as error:
        record["error"] = dict(type=type(error).__name__, message_sha256=hashlib.sha256(str(error).encode()).hexdigest())
    finally:
        record["artifacts"] = {p.name:dict(bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in root.iterdir() if p.is_file()}
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        record["observed_waited_child_cpu_prefix_seconds"] = after.ru_utime+after.ru_stime-initial.ru_utime-initial.ru_stime
        record["complete_waited_child_cpu_seconds"] = record["observed_waited_child_cpu_prefix_seconds"] if record["cleanup_certain"] else None
        record["body_process_cpu_seconds"] = time.process_time()-started
        record["body_wall_seconds"] = time.monotonic()-wall
        record["body_total_cpu_seconds"] = None if record["complete_waited_child_cpu_seconds"] is None else record["body_process_cpu_seconds"]+record["complete_waited_child_cpu_seconds"]
        record["complete"] = record["complete"] and record["body_total_cpu_seconds"] is not None and record["body_total_cpu_seconds"] <= 10 and record["body_wall_seconds"] <= 15
        record["budget_scope"] = "cooperative10CPU/15wall body with per-child at-most5s wait; final summary/imports excluded, no hard whole-process preemption claim; unknown child stops pair"
        (root/"RESULT.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
        print(json.dumps(record,sort_keys=True))
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
