import argparse
import ctypes
from fractions import Fraction
import json
import math
import os
from pathlib import Path
import resource
import signal
import struct
import sys
import time
from codec import INPUT_SIZE, OUTPUT_SIZE, LABELS, PARAMETER_PINS, TARGET, TransportRefused, canonical, decode, integer_word, pack, pin

ROOT = Path(__file__).resolve().parent

def save(path, value):
    raw = value if isinstance(value, bytes) else canonical(value)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)

def exact(parameters, features, parents, mask):
    weights = list(map(Fraction.from_float, struct.unpack("<159d", parameters)))
    vector = list(map(Fraction.from_float, struct.unpack("<53d", features)))
    scores = list(map(Fraction.from_float, struct.unpack("<6d", parents)))
    for action in range(3):
        scores[action + 1] += sum((weights[action * 53 + column] * vector[column] for column in range(53)), Fraction())
    legal = [action for action in range(6) if mask & (1 << action)]
    maximum = max(scores[action] for action in legal)
    return min(action for action in legal if scores[action] == maximum), sum(1 << action for action in legal if scores[action] == maximum), scores

def f64(values):
    return struct.pack("<%dd" % len(values), *values)

def synthetic():
    cases = [("zeros_%d_%d" % (tick, mask), bytes(1272), bytes(424), bytes(48), tick, mask)
             for tick in range(7) for mask in ((49,) if tick == 6 else (51, 55, 59))]
    for label, weights, features, parents in (
        ("positive_bound", [32.0] * 159, [32.0] * 53, [32.0] * 6),
        ("negative_bound", [-32.0] * 159, [32.0] * 53, [-32.0] * 6),
        ("double_negative", [-32.0] * 159, [-32.0] * 53, [-32.0] * 6),
        ("cancellation", [32.0 if index % 2 else -32.0 for index in range(159)], [32.0] * 53, [0.0] * 6),
        ("one_product_2neg192", [2.0 ** -96] + [0.0] * 158, [2.0 ** -96] + [0.0] * 52, [0.0] * 6),
        ("negative_product_2neg192", [-2.0 ** -96] + [0.0] * 158, [2.0 ** -96] + [0.0] * 52, [0.0] * 6),
        ("signed_zero", [-0.0] * 159, [-0.0] * 53, [-0.0] * 6),
        ("first_index_tie", [1.0] + [0.0] * 52 + [1.0] + [0.0] * 105, [1.0] + [0.0] * 52, [0.0] * 6),
        ("formal_signed", [1.0] + [0.0] * 52 + [-1.0] + [0.0] * 52 + [2.0] + [0.0] * 52,
         [0.5] + [0.0] * 52, [0.0, -0.25, 0.25, -1.0, -0.5, -1.0])):
        cases.append((label, f64(weights), f64(features), f64(parents), 0, 55))
    return cases

class Native:
    def __init__(self, path):
        self.library = ctypes.CDLL(str(path))
        self.function = getattr(self.library, TARGET)
        self.function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        self.function.restype = ctypes.c_uint64
        self.calls = 0
    def __call__(self, raw, extent=OUTPUT_SIZE):
        before = b"\xcc" * 32 + raw + b"\xcc" * 32
        initial = b"\xcc" * 32 + b"\xa5" * extent + b"\xcc" * 32
        source, output = ctypes.create_string_buffer(before), ctypes.create_string_buffer(initial)
        status = self.function(ctypes.addressof(source) + 32, len(raw), ctypes.addressof(output) + 32, extent)
        self.calls += 1
        assert source.raw == before + b"\0" and output.raw[:32] + output.raw[32 + extent:] == b"\xcc" * 64 + b"\0"
        body = output.raw[32:32 + extent]
        if status: assert body == b"\xa5" * extent
        return status, body

def main(options):
    os.umask(0o077)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    started = time.monotonic()
    ledger = ROOT / "private_evidence/ATTEMPTS.private.jsonl"
    previous = [json.loads(line) for line in ledger.read_bytes().splitlines()] if ledger.exists() else []
    input_manifest = json.loads((options.inputs / "INPUTS.private.json").read_bytes())
    prior_cpu = sum(attempt["CPU_seconds"] for attempt in previous) + input_manifest["CPU_seconds"]
    remaining = 120 - prior_cpu
    resource.setrlimit(resource.RLIMIT_CPU, (max(1, int(remaining - 2)), max(2, int(remaining))))
    def timeout(signum, frame): raise TimeoutError("CPU_ENVELOPE")
    signal.signal(signal.SIGXCPU, timeout)
    options.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    inputs = options.output / "inputs"
    inputs.mkdir()
    record = dict(schema="hepta.wsp.affine159.q96.qualification.v1", completed=False, execution_finished=False,
        production_adoption=False, rows=396, candidate_count=3, actual_native_calls=0, transport_refusals=0,
        exact_oracle_mismatches=0, exact_oracle_vs_saved_F64_mismatches=0, native_vs_saved_F64_mismatches=0,
        ctypes_calls=0, formal_admission_native_calls=0, service_calls=0, new_worlds=0, new_PMFs=0,
        new_encoder_calls=0, new_candidate_F64_forwards=0, full_encoder_or_planner_claim=False)
    details, service, lease, worker, native = dict(rows=[], codec_tests=[], native_tests=[], domain_refusals=[]), None, None, None, None
    save(options.output / "COMMAND.private.json", dict(argv=sys.argv))
    try:
        assert remaining >= 20, "CPU_ENVELOPE_REMAINING"
        freeze = json.loads(options.freeze.read_bytes())
        for name, expected in freeze["source_pins"].items(): assert pin((ROOT / name).read_bytes()) == expected, name
        assert pin((options.inputs / "INPUTS.private.json").read_bytes()) == freeze["input_manifest"]
        assert input_manifest["labels"] == list(LABELS) and input_manifest["rows"] == 396
        data = {name: (options.inputs / name).read_bytes() for name in input_manifest["files"]}
        assert all(pin(raw) == input_manifest["files"][name] for name, raw in data.items())
        record["domain_scalar_refusals"] = {}
        for name, raw in data.items():
            if not name.endswith(".f64le"): continue
            rejected = 0
            for index, word in enumerate(struct.unpack("<%dQ" % (len(raw) // 8), raw)):
                try: integer_word(word, index)
                except TransportRefused as error:
                    rejected += 1
                    details["domain_refusals"].append(dict(input_name=name, scalar_index=index, word_hex="%016x" % word, code=error.code))
            record["domain_scalar_refusals"][name] = rejected
        compiler = options.runtime / "compiler_62649"
        identity_raw = (options.runtime / "COMPILER_62649_OWNER_IDENTITY.json").read_bytes()
        assert pin(identity_raw)["sha256"] == "5e64a355013d655fb050c4d5f8baa42bb2a96fbec06364e88f58a2ab401d1370"
        identity = json.loads(identity_raw)
        for name, expected in identity["files"].items(): assert pin((compiler / name).read_bytes()) == {key: expected[key] for key in ("bytes", "sha256")}
        owner = options.runtime / "revision2/owner"
        assert pin((owner / "service_worker.py").read_bytes())["sha256"] == "595e29c1a90da7ec5ac999087202faf7cffbdb9a2fcee7ad18d17944830e0c8c"
        sys.path[:0] = [str(compiler), str(owner)]
        from service_worker import Worker
        from hepta.hia_agent_contract import installation_manifest
        from hepta.hia_agent_service import HIAAgentService
        from tools.hia_agent_native_qualification import Session, ToolClient
        cases = synthetic()
        formal_valid = pack(*cases[-1][1:])
        formal_zero = pack(*cases[0][1:])
        malformed = bytearray(formal_zero)
        malformed[8:24] = ((1 << 101) + 1).to_bytes(16, "little", signed=True)
        formal_cases = [(formal_valid, 0), (formal_zero, 0), (bytes(malformed), 12)]
        worker = Worker(compiler, options.output, inputs, installation_manifest())
        session = Session(ToolClient(worker.call), prefix="affine159-q96-v1")
        session.freeze(dict(schema="hepta.hia.agent.workload.v2", foreign_buffer_exports=[dict(function=TARGET, max_buffer_bytes=4096)],
            cases=[dict(function=TARGET, arguments=[dict(bytes_hex=raw.hex()), dict(byte_length=OUTPUT_SIZE, fill_byte=165)],
                        expected=dict(status="returned", values=[status])) for raw, status in formal_cases], warmup_iterations=0, repetitions=1),
            budget=dict(max_candidates=2, max_total_wall_ms=min(60000, int((remaining - 10) * 1000)), max_native_wall_ms=5000))
        source = (ROOT / "affine159.hia").read_text()
        baseline, candidate = session.import_program(source, format="hia-asm.v1"), session.import_program(source, format="hia-asm.v1")
        verified = session.verify(candidate)
        base_build, build = session.emit(baseline), session.emit(candidate, receipts=[verified["verification_receipt"]])
        encoded = session.encoding(candidate, build)
        assert encoded["checks"][0]["status"] == "proved"
        receipts = [verified["verification_receipt"], encoded["verification_receipt"]]
        evaluated = session.evaluate(base_build, build, receipts=receipts)
        details["evaluation"] = evaluated
        assert evaluated["outcome"] == "unchanged" and evaluated["planned_workload_complete"], evaluated["outcome"]
        record["formal_admission_native_calls"] = 6
        slot = "affine159-q96-v1/isolated"
        details["adoption"] = session.client.result("hia_adopt", session.arguments(target_slot=slot, expected_current=dict(generation="0", epoch="0"),
            candidate_artifact=build["native_artifact"], evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
        service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
        lease = service.acquire_slot(slot)
        for raw, expected_status in formal_cases:
            result = service.invoke_lease(lease, TARGET, [dict(bytes_hex=raw.hex()), dict(byte_length=OUTPUT_SIZE, fill_byte=165)])
            record["service_calls"] += 1
            assert result["termination_confirmed"] is True and result["status"] == "returned" and result["values"] == [expected_status]
            assert result["artifact"] == lease["artifact"] and result["generation"] == lease["generation"]
            buffers = result["buffers"]
            assert [(entry["argument"], entry["kind"]) for entry in buffers] == [(0, "readbuf"), (1, "mutbuf")]
            observed = [service.store.get(entry["artifact"])[0] for entry in buffers]
            assert observed[0] == raw and len(observed[1]) == OUTPUT_SIZE
            if expected_status: assert observed[1] == b"\xa5" * OUTPUT_SIZE
            details["native_tests"].append(dict(kind="official_service", status=expected_status, input=pin(raw), output=pin(observed[1])))
        image = service.store.get(lease["artifact"])[0]
        save(options.output / "affine159.so", image)
        record.update(native_image=pin(image), hia_source=pin(source.encode()), compiler_files_verified=len(identity["files"]), formal_generation=lease["generation"])
        native = Native(options.output / "affine159.so")
        for label, parameters, features, parents, tick, mask in cases:
            status, output = native(pack(parameters, features, parents, tick, mask))
            selected, ties, numerators = decode(output)
            expected, expected_ties, scores = exact(parameters, features, parents, mask)
            assert status == 0 and (selected, ties) == (expected, expected_ties)
            assert [Fraction(value, 1 << 192) for value in numerators] == scores, label
            details["native_tests"].append(dict(kind="ctypes_synthetic", case=label, passed=True))
        for value, code in ((2.0 ** -97, "Q96_UNREPRESENTABLE"), (-2.0 ** -97, "Q96_UNREPRESENTABLE"),
            (float.fromhex("0x0.0000000000001p-1022"), "Q96_UNREPRESENTABLE"),
            (math.nextafter(32.0, math.inf), "ABS_VALUE_OVER_32"), (-math.inf, "NONFINITE"), (math.nan, "NONFINITE")):
            before = native.calls
            try:
                pack(f64([value] + [0.0] * 158), bytes(424), bytes(48), 0, 55)
            except TransportRefused as error:
                assert error.code == code and error.index == 0
            else: raise AssertionError("transport silently rounded or admitted invalid F64")
            assert native.calls == before
            details["codec_tests"].append(dict(value_hex=value.hex(), refusal=code, native_calls=0))
        malformed_cases = [(formal_zero[:length], OUTPUT_SIZE, 10) for length in (0, 1, 8, INPUT_SIZE - 1)]
        malformed_cases += [(formal_zero + b"\0", OUTPUT_SIZE, 10)] + [(formal_zero, extent, 10) for extent in (0, 1, OUTPUT_SIZE - 1, OUTPUT_SIZE + 1)]
        for offset in (0, 1, 4, 7):
            changed = bytearray(formal_zero); changed[offset] ^= 1
            malformed_cases.append((bytes(changed), OUTPUT_SIZE, 10))
        for tick in range(8):
            for mask in range(256):
                if not (tick < 6 and mask in (51, 55, 59) or tick == 6 and mask == 49):
                    malformed_cases.append((formal_zero[:2] + bytes((tick, mask)) + formal_zero[4:], OUTPUT_SIZE, 11))
        for index in (0, 158, 159, 211, 217):
            for numerator in ((1 << 101) + 1, -(1 << 101) - 1):
                changed = bytearray(formal_zero); changed[8 + index * 16:24 + index * 16] = numerator.to_bytes(16, "little", signed=True)
                malformed_cases.append((bytes(changed), OUTPUT_SIZE, 12))
        for raw, extent, expected_status in malformed_cases: assert native(raw, extent)[0] == expected_status
        record.update(synthetic_cases=len(cases), malformed_atomic_refusals=len(malformed_cases), codec_refusal_tests=len(details["codec_tests"]), kernel_selftests_passed=True)
        for ordinal, label in enumerate(LABELS):
            parameters = data["candidate_%d.f64le" % ordinal]
            assert pin(parameters)["sha256"] == PARAMETER_PINS[label]
            for index in range(396):
                features, parents = data["features.f64le"][index * 424:(index + 1) * 424], data["parents.f64le"][index * 48:(index + 1) * 48]
                tick, mask = data["shapes.bin"][index * 2:index * 2 + 2]
                wanted, wanted_ties, scores = exact(parameters, features, parents, mask)
                original = data["actions_%d.bin" % ordinal][index]
                record["exact_oracle_vs_saved_F64_mismatches"] += wanted != original
                row = dict(label=label, index=index, oracle_action=wanted, oracle_ties=wanted_ties, saved_F64_action=original,
                           oracle_score_sha256=pin(canonical(list(map(str, scores))))["sha256"])
                try:
                    raw = pack(parameters, features, parents, tick, mask)
                except TransportRefused as error:
                    record["transport_refusals"] += 1
                    row.update(transport_refusal=error.code, scalar_index=error.index)
                else:
                    status, output = native(raw)
                    selected, ties, numerators = decode(output)
                    matches = status == 0 and (selected, ties) == (wanted, wanted_ties) and [Fraction(value, 1 << 192) for value in numerators] == scores
                    record["actual_native_calls"] += 1
                    record["exact_oracle_mismatches"] += not matches
                    record["native_vs_saved_F64_mismatches"] += selected != original
                    row.update(native_status=status, native_action=selected, native_ties=ties, exact_match=matches, input=pin(raw), output=pin(output))
                details["rows"].append(row)
        record.update(ctypes_calls=native.calls, execution_finished=True, qualified_exact_native=record["transport_refusals"] == 0 and record["exact_oracle_mismatches"] == 0,
                      source_pins=freeze["source_pins"], contract=freeze["source_pins"]["CONTRACT.json"], input_manifest=freeze["input_manifest"])
        record["completed"] = record["qualified_exact_native"]
        if not record["completed"]: record["error_code"] = "Q96_ACTUAL_DOMAIN_INCOMPLETE" if record["transport_refusals"] else "EXACT_NATIVE_MISMATCH"
    except Exception as error:
        details["failure"] = dict(type=type(error).__name__, message=str(error))
        record.update(error_type=type(error).__name__, error_code=getattr(error, "code", "QUALIFICATION_EXCEPTION"))
    finally:
        if native is not None: record["ctypes_calls"] = native.calls
        if lease is not None: record["official_lease_released"] = service.release_slot(lease)["released"]
        if service is not None: service.close()
        usage, children = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
        used = usage.ru_utime + usage.ru_stime + children.ru_utime + children.ru_stime
        record.update(CPU_seconds=used, cumulative_CPU_seconds=prior_cpu + used, wall_seconds=time.monotonic() - started, formal_worker_calls=0 if worker is None else worker.sequence)
        if prior_cpu + used > 120: record.update(completed=False, error_code="CPU_ENVELOPE_EXCEEDED")
        record["command_exit"] = 0 if record["completed"] else 1
        details["summary"] = record
        save(options.output / "RESULT.private.json", details)
        ledger.parent.mkdir(mode=0o700, exist_ok=True)
        with ledger.open("ab") as stream: stream.write(canonical(dict(exit=record["command_exit"], CPU_seconds=used, output=str(options.output), error=details.get("failure"))) + b"\n")
        save(options.output / "QUALIFICATION_SUMMARY.json", record)
        print(json.dumps({name: record[name] for name in ("completed", "execution_finished", "command_exit", "CPU_seconds", "cumulative_CPU_seconds", "actual_native_calls", "transport_refusals", "error_code") if name in record}))
    return record["command_exit"]

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for argument in ("runtime", "inputs", "freeze", "output"):
        parser.add_argument("--" + argument, type=Path, required=True)
    raise SystemExit(main(parser.parse_args()))
