"""One sealed synthetic native qualification; never builds or evaluates a model."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from integrity import sha, verify_build, verify_sources


def write_new(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")


def append_record(path, value):
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(value, sort_keys=True, allow_nan=False) + "\n")
        f.flush()
        os.fsync(f.fileno())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("target", type=Path)
    p.add_argument("--source-protocol", required=True, type=Path)
    p.add_argument("--protocol-sha256", required=True)
    p.add_argument("--build-binding", required=True, type=Path)
    p.add_argument("--binding-sha256", required=True)
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args()
    protocol = verify_sources(args.source_protocol, args.protocol_sha256)
    args.out.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    native = None
    intents = completed = 0
    results = []
    refusals = []
    try:
        write_new(args.out/"ATTEMPT.json", {
            "schema": "wsp-ndu-q32-qualification-attempt-v1",
            "source_protocol_sha256": args.protocol_sha256,
            "build_binding_sha256": args.binding_sha256,
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "no_retry": True, "maximum_native_call_intents": 86,
            "model_calls": 0, "solver_calls": 0, "compiler_calls": 0})
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
        resource.setrlimit(resource.RLIMIT_AS, (256*1024**2, 256*1024**2))
        resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
        binding, build = verify_build(args.target, args.build_binding,
            args.binding_sha256, args.protocol_sha256, protocol)
        collisions = {"contract", "api", "cases", "reference"}.intersection(sys.modules)
        if collisions:
            raise ValueError("qualification module-name collision")
        import contract as c
        import api
        import cases
        import reference
        expected = {"valid_native": 62, "invalid_native": 22,
            "alias_native": 2, "host_refusals": 8, "maximum_native_calls": 86}
        if (protocol["qualification_cases"] != expected
                or protocol["support_sha256"] != c.SUPPORT_PINS
                or protocol["integer_contract"] != c.HIA_CONSTANTS
                or cases.MAX_NATIVE_CALLS != 86
                or cases.SEED != protocol["synthetic_seed"]):
            raise ValueError("fixed qualification contract differs")
        valid = cases.valid_cases()
        invalid = cases.invalid_native_cases()
        host = cases.host_refusals()
        if (len(valid), len(invalid), len(host)) != (62, 22, 8):
            raise ValueError("fixed case cardinality differs")
        for name, path in host:
            before = native.attempted_calls if native is not None else 0
            refused = False
            try:
                api.encode_path(path)
            except (ValueError, TypeError) as exc:
                refused = True
                refusals.append({"case": name, "error_type": type(exc).__name__})
            if not refused or before != 0:
                raise AssertionError("host invalid input accepted or native already called")
        write_new(args.out/"HOST_REFUSALS.json", {"count": len(refusals),
            "results": refusals, "native_image_loaded": False, "native_calls": 0})
        native = api.NativeQ32Path(args.target, binding)
        ledger = args.out/"CALL_LEDGER.jsonl"

        def call(name, kind, input_sha256, operation):
            nonlocal intents, completed
            if time.monotonic() - started > 30:
                raise TimeoutError("qualification cooperative result deadline exceeded")
            if intents >= 86 or native.attempted_calls != completed:
                raise ValueError("native call budget or accounting differs")
            intents += 1
            append_record(ledger, {"phase": "intent", "index": intents,
                "case": name, "kind": kind, "input_sha256": input_sha256,
                "possible_calls_after_intent": intents})
            answer = operation()
            if native.attempted_calls != intents:
                raise AssertionError("wrapper attempted-call counter differs")
            completed += 1
            append_record(ledger, {"phase": "returned", "index": intents,
                "case": name, "completed_native_calls": completed})
            return answer

        transcripts = args.out/"TRANSCRIPTS.jsonl"
        for name, path in valid:
            expected_value = reference.evaluate(path)
            packet = api.encode_path(path)
            observed, returned_packet, raw = call(name, "valid", sha(packet),
                lambda path=path: native.evaluate(path))
            if returned_packet != packet or observed != expected_value:
                raise AssertionError("Fraction oracle and native output differ: " + name)
            expected_raw = struct.pack("<QQ", len(path.events),
                expected_value["projection_count"]) + struct.pack(
                "<" + "q"*(len(path.events)+1), *expected_value["values_raw"])
            if raw != expected_raw:
                raise AssertionError("native output bytes differ from Fraction oracle")
            bound = reference.check_accumulated_error(path, observed["values_raw"])
            append_record(transcripts, {"case": name, "kind": "valid",
                "input_hex": packet.hex(), "output_hex": raw.hex(),
                "reference_output_sha256": sha(expected_raw)})
            results.append({"case": name, "kind": "valid", "events": len(path.events),
                "input_sha256": sha(packet), "output_sha256": sha(raw),
                "fraction_oracle_equal": True,
                "projection_count": observed["projection_count"], **bound})
        for name, packet, output_size, expected_status in invalid:
            status, raw, unchanged = call(name, "invalid", sha(packet),
                lambda packet=packet, output_size=output_size:
                    native.raw(packet, output_size))
            if status != expected_status or not unchanged:
                raise AssertionError("invalid input status/output mutation differs: " + name)
            append_record(transcripts, {"case": name, "kind": "invalid",
                "input_hex": packet.hex(), "output_size": output_size,
                "status": status, "output_sha256": sha(raw), "sentinel_unchanged": True})
            results.append({"case": name, "kind": "invalid", "status": status,
                "expected_status": expected_status, "sentinel_unchanged": True,
                "input_sha256": sha(packet), "output_sha256": sha(raw)})
        alias_packet = api.encode_path(api.NumericPath(0, -1, 1, ((0, c.SCALE),)))
        for offset in (0, 8):
            name = "alias_offset_" + str(offset)
            status = call(name, "alias", sha(alias_packet),
                lambda offset=offset: native.aliased(alias_packet, offset, 32))
            if status != c.ABI_ALIAS:
                raise AssertionError("foreign ABI alias status differs")
            append_record(transcripts, {"case": name, "kind": "alias",
                "input_hex": alias_packet.hex(), "output_offset": offset,
                "output_size": 32, "status": status, "source_unchanged": True})
            results.append({"case": name, "kind": "alias", "status": status,
                "expected_status": c.ABI_ALIAS, "source_unchanged": True})
        elapsed = time.monotonic() - started
        if elapsed > 30:
            raise TimeoutError("qualification cooperative result deadline exceeded")
        if (intents, completed, native.attempted_calls, len(results), len(refusals)) != (86, 86, 86, 86, 8):
            raise AssertionError("final qualification counters differ")
        files = {}
        for name in ("ATTEMPT.json", "HOST_REFUSALS.json", "CALL_LEDGER.jsonl", "TRANSCRIPTS.jsonl"):
            raw = (args.out/name).read_bytes()
            files[name] = {"bytes": len(raw), "sha256": sha(raw)}
        result = {"schema": "wsp-ndu-q32-qualification-v1",
            "status": "PASS", "source_protocol_sha256": args.protocol_sha256,
            "build_binding_sha256": args.binding_sha256,
            "native_image_sha256": binding["native_image_sha256"],
            "compiler_commit": build["compiler_commit"], "seed": cases.SEED,
            "case_counts": expected, "native_call_intents": intents,
            "native_calls_returned": completed,
            "native_wrapper_attempted_calls": native.attempted_calls,
            "host_refusals": refusals, "cases": results, "files": files,
            "python": platform.python_version(), "platform": platform.platform(),
            "cpu_affinity": sorted(os.sched_getaffinity(0)),
            "cpu_limit_seconds": 30, "address_space_limit_bytes": 256*1024**2,
            "cooperative_result_deadline_seconds": 30,
            "external_operator_timeout_is_separate": True,
            "wall_seconds": elapsed, "compiler_calls": 0, "model_calls": 0,
            "solver_calls": 0, "checkpoint_reads": 0, "parameter_writes": 0,
            "scope": "synthetic numeric-path qualification, not a model, FBSDE, policy or global NDU gain"}
        write_new(args.out/"RESULT.json", result)
        print(json.dumps({"status": "PASS", "native_calls": completed,
            "host_refusals": len(refusals), "result_sha256": sha((args.out/"RESULT.json").read_bytes()),
            "wall_seconds": elapsed}, sort_keys=True))
    except BaseException as exc:
        failure = {"schema": "wsp-ndu-q32-qualification-failure-v1",
            "source_protocol_sha256": args.protocol_sha256,
            "build_binding_sha256": args.binding_sha256,
            "error_type": type(exc).__name__, "error": str(exc)[:4096],
            "native_call_intent_upper_bound": intents,
            "native_calls_returned": completed,
            "native_wrapper_attempted_calls": native.attempted_calls if native else 0,
            "validated_results": len(results), "host_refusals": len(refusals),
            "wall_seconds": time.monotonic() - started,
            "compiler_calls": 0, "model_calls": 0, "solver_calls": 0,
            "no_retry": True}
        try:
            write_new(args.out/"FAILURE.json", failure)
        except BaseException:
            pass
        raise


if __name__ == "__main__":
    main()
