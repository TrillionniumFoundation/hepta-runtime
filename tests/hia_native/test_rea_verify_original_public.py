"""Compare every original REA record against the actual original public Rust result.

The input corpus and oracle are read-only and pinned by their original SHA256.
Only actual native file/effect/UniqueJson/number/finish/verify owners execute.
"""
from pathlib import Path
import argparse
import ctypes
import hashlib
import json
import os
import struct
import time
from rea_verify_native_transport import Body

CASES_SHA = "85890a7cec16871f0da1a37bb93b2b03f94686ee22363e0adcc47860983139a2"
ORACLE_SHA = "2cd337881752fcbc6d9cb1087597510429ff21e98562b8ff21899032c9012882"
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    for name in ("source", "components", "cases", "oracle", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    raw_cases, raw_oracle = args.cases.read_bytes(), args.oracle.read_bytes()
    assert sha(raw_cases) == CASES_SHA and sha(raw_oracle) == ORACLE_SHA
    cases = [json.loads(line) for line in raw_cases.splitlines()]
    oracle = [json.loads(line) for line in raw_oracle.splitlines()]
    oracle = [row for row in oracle if row["kind"] == "record"]
    assert len(cases) == len(oracle) == 1583
    records = args.output / "casefiles"
    records.mkdir()
    body = Body(args.source, args.components)
    before_fds = set(os.listdir("/proc/self/fd"))
    before_tasks = set(os.listdir("/proc/self/task"))
    started = time.monotonic()
    success = errors = 0
    rows = []
    failure = None
    for ordinal, (case, expected) in enumerate(zip(cases, oracle, strict=True)):
        raw = case["record_json"].encode("utf-8")
        assert expected["ordinal"] == ordinal
        assert expected["input_bytes"] == len(raw) and expected["input_sha256"] == sha(raw)
        path = records / str(ordinal)
        path.write_bytes(raw)
        ctx = body.create(path, [records])
        assert ctx >= 0, (ordinal, ctx)
        try:
            terminal = body.run(ctx)
            state = body.state(ctx)
            assert terminal in (1, 2), (ordinal, terminal, state)
            actual, frame = body.result(ctx)
            target = expected["result"]
            equal = actual["status"] == target["status"] and actual["text_hex"] == target["text_hex"]
            row = dict(ordinal=ordinal, label=expected["label"], input_bytes=len(raw), input_sha256=sha(raw),
                       actual=actual, frame_sha256=sha(frame), state=state, matched=equal)
            rows.append(row)
            assert equal, (ordinal, expected["label"], actual, target)
            success += actual["status"] == 0
            errors += actual["status"] == 1
        except BaseException as error:
            failure = dict(ordinal=ordinal, error=repr(error), state=body.state(ctx),
                           context_hex=ctypes.string_at(ctx, 384).hex())
            raise
        finally:
            body.destroy(ctx)
            if failure is not None:
                (args.output / "failure.json").write_text(json.dumps(failure, sort_keys=True, indent=2) + "\n")
                (args.output / "partial.jsonl").write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
        assert set(os.listdir("/proc/self/fd")) == before_fds
        assert set(os.listdir("/proc/self/task")) == before_tasks
        assert path.read_bytes() == raw
        if ordinal % 100 == 0:
            print("PUBLIC_ORIGINAL_RECORD", ordinal, "PASS", flush=True)
    body.close()
    assert args.cases.read_bytes() == raw_cases and args.oracle.read_bytes() == raw_oracle
    assert (success, errors) == (582, 1001)
    output = "".join(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n" for row in rows).encode()
    (args.output / "native-output.jsonl").write_bytes(output)
    report = dict(schema="hepta.runtime.rea-public-original-native-recovery.v1", status="PASS",
                  original_cases_sha256=CASES_SHA, original_public_oracle_sha256=ORACLE_SHA,
                  cases=1583, success=success, errors=errors, matched=1583,
                  complete_status_and_utf8_bytes_equal=True, original_input_bytes_unmodified=True,
                  live_descriptors_restored_per_case=True, live_threads_restored_per_case=True,
                  native_output_bytes=len(output), native_output_sha256=sha(output),
                  components_sha256=sha(args.components.read_bytes()),
                  elapsed_seconds=time.monotonic()-started)
    (args.output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
