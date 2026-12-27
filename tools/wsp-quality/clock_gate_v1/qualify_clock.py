"""Execute every frozen clock-selector case through the pinned HIA ELF."""
import argparse
import hashlib
import json
from pathlib import Path
import time
from native_clock import NativeClock

CORE_SHA256 = "20df0e44d4331a748d0a5a5e134bf42d447ff2ec4675188a7f9f6720c7fddf42"
WORKLOAD_SHA256 = "6e43947b4fe6af5b4e130bd8e714cc2fd52393ce722460c8ae3cf6cb096f93ea"

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--expected-native-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    assert sha(root / "CLOCK_GATE.core.json") == CORE_SHA256
    assert sha(root / "WORKLOAD.json") == WORKLOAD_SHA256
    workload = json.loads((root / "WORKLOAD.json").read_bytes())
    cases = workload["cases"]
    assert len(cases) == 255
    observed = []
    start, cpu = time.monotonic(), time.process_time()
    with NativeClock(args.native, args.expected_native_sha256) as gate:
        for index, case in enumerate(cases):
            parent, candidate, tick, target = case["arguments"]
            # This expression is only the oracle. The measured value comes from the HIA ELF.
            oracle = candidate if tick <= 6 and target <= 6 and tick == target else parent
            assert case["expected"]["values"] == [oracle]
            value = gate.select(parent, candidate, tick, target)
            assert value == oracle, ("word mismatch", index)
            observed.append({"index": index, "argument_hex": [f"{x:016x}" for x in case["arguments"]],
                             "expected_hex": f"{oracle:016x}", "native_hex": f"{value:016x}"})
        calls = gate.calls
    assert calls == len(cases)
    assert {(row["arguments"][2], row["arguments"][3]) for row in cases[:49]} == {
        (a, b) for a in range(7) for b in range(7)}
    assert sha(args.native) == args.expected_native_sha256
    result = {
        "schema": "hepta.wsp.native-clock-qualification.v1", "passed": True,
        "native_execution": True, "native_calls": calls,
        "native_artifact_sha256": args.expected_native_sha256,
        "symbol": "wsp_clock_select", "abi": "u64 parent,u64 candidate,u64 actual_tick,u64 target_tick -> u64",
        "core_file_sha256": CORE_SHA256, "workload_sha256": WORKLOAD_SHA256,
        "source_pins": {name: sha(root / name) for name in ("native_clock.py", "qualify_clock.py")},
        "all_7_by_7_clock_pairs": True, "payload_families_per_full_clock_grid": 3,
        "invalid_clock_cases": 72, "additional_payload_cases": 36,
        "f64_payloads_interpreted_or_modified": False,
        "nan_payloads_and_signed_zeros_preserved": True,
        "native_condition_fallback_to_python": False,
        "caller": "ctypes SysV AMD64; sealed immutable ELF bytes",
        "observations": observed,
        "model_quality_claim": False, "statistics_authority_granted": False,
        "checkpoint_writes": 0, "production_adoption": False,
        "cpu_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - start}
    raw = json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    args.output.write_bytes(raw)
    print(json.dumps({"path": str(args.output), "sha256": hashlib.sha256(raw).hexdigest(),
                      "bytes": len(raw), "native_calls": calls, "passed": True,
                      "source_pins": result["source_pins"]}, sort_keys=True))

if __name__ == "__main__":
    main()
