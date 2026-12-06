#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the fresh HIA completion chain with the exact retained Rust policy."""

import argparse
import base64
import ctypes
import json
from pathlib import Path
import subprocess
import tomllib
import types

from qualify_binding import exact_item, pack, sha, word


DRIVER = r'''
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::PathBuf;

struct PreparedAudit {
    path: PathBuf,
    line: Vec<u8>,
}
thread_local! {
    static CLOCK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
fn now_ms() -> u128 {
    CLOCK.get().into()
}
fn compare(input: Value) -> Result<Value> {
    let raw = input["raw"].as_str().unwrap();
    let result: Value = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(_) => return Ok(json!({"decode_failed":true})),
    };
    let action = match input["tool"].as_u64().unwrap() {
        1 => "process_read",
        2 => "process_status",
        _ => bail!("unrecognized fixture tool"),
    };
    CLOCK.set(input["time"].as_u64().unwrap());
    let path = PathBuf::from("/fixture/audit/events.jsonl");
    let audit = prepare_audit_at(path.clone(), action,
        input["requested_host"].as_str().unwrap(), input["requested_id"].as_str().unwrap(),
        &json!({"phase":"observation","ok":true}))?;
    assert_eq!(audit.path, path);
    let outcome: Result<()> = if input["recorded"] == true {
        Ok(())
    } else {
        Err(anyhow::anyhow!("private diagnostic must not escape"))
    };
    let canonical = serde_json::to_string(&result)?;
    let result = retain_observation_after_audit(result, outcome,
        input["stored_host"].as_str().unwrap(), input["stored_id"].as_str().unwrap());
    Ok(json!({"canonical":canonical, "event":String::from_utf8(audit.line)?,
        "compact":serde_json::to_string(&result)?, "pretty":serde_json::to_string_pretty(&result)?}))
}
fn main() {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let result = compare(serde_json::from_str(&line.unwrap()).unwrap()).unwrap();
        serde_json::to_writer(&mut out, &result).unwrap();
        out.write_all(b"\n").unwrap();
    }
}
'''


def build_oracle(runtime, output):
    jobs = (runtime / "src/mcp/runtime/jobs.rs").read_text()
    assert exact_item(jobs, "const MAX_LOG_READ_BYTES:", ";") == "const MAX_LOG_READ_BYTES: u64 = 16 * 1024;"
    items = ("fn prepare_audit_at(", "fn retain_observation_after_audit(")
    source = "\n".join((DRIVER, *(exact_item(jobs, item) for item in items))).encode()
    package = output / "oracle"
    (package / "src").mkdir(parents=True)
    (package / "src/main.rs").write_bytes(source)
    original_lock = (runtime / "Cargo.lock").read_text()
    pinned = {(p["name"], p["version"], p.get("checksum"))
              for p in tomllib.loads(original_lock)["package"]}
    anyhow, = (version for name, version, _ in pinned if name == "anyhow")
    serde_json, = (version for name, version, _ in pinned if name == "serde_json")
    original = tomllib.loads((runtime / "Cargo.toml").read_text())["dependencies"]["serde_json"]
    assert set(original["features"]) == {"float_roundtrip", "raw_value"}
    (package / "Cargo.toml").write_text(
        '[package]\nname = "original-process-observation-completion"\nversion = "0.0.0"\nedition = "2024"\n'
        '[dependencies]\n'
        f'anyhow = "={anyhow}"\n'
        f'serde_json = {{ version = "={serde_json}", features = ["float_roundtrip", "raw_value"] }}\n')
    (package / "Cargo.lock").write_text(original_lock)
    with (output / "oracle-build.log").open("xb") as log:
        subprocess.run(["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1"],
                       cwd=package, stdout=subprocess.DEVNULL, stderr=log, check=True)
        retained = tomllib.loads((package / "Cargo.lock").read_text())["package"]
        assert all((p["name"], p["version"], p.get("checksum")) in pinned
                   for p in retained if "source" in p)
        subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline"],
                       cwd=package, stdout=log, stderr=subprocess.STDOUT, check=True)
    return package / "target/debug/original-process-observation-completion", sha(source)


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def cases():
    read_limit = 16 * 1024
    data = base64.b64encode(bytes(range(256)) * (read_limit // 256)).decode()
    rows = [
        ("empty-object", "{}"),
        ("existing-flags", '{"audit_warning":{"arbitrary":[true,null]},"audit_recorded":null}'),
        ("nested-flags", '{"x":[{"audit_recorded":false,"audit_warning":5}],"outcome":"unknown"}'),
        ("duplicate-decoded-keys",
         r'{"audit\u005frecorded":false,"audit_recorded":0,"audit_w\u0061rning":"keep"}'),
        ("mixed-lexical-order", encode({
            "雪": 0, "audit": 1, "audit_": 2, "audit_recorded[": 3, "audit_warning_": 4,
            "audit_r\x00": 5, "audit_re\n": 6, "audit_r\\": 7, 'audit_r"': 8,
            "audit_recore": 9, "audit_recorder": 10, "audit_rec": 11, "audit_w": 12,
            "audit_warnings": 13, "audit\x1fwarning": 14, "audit_雪": 15, "": 16,
        })),
        ("brackets-in-string", r'{"a":"\\\"[},]:~","z":[1,{},[],{"b":"q"}]}'),
        ("preexisting-identities", '{"host":"remote","job_id":"different","automatic_retry":true}'),
        ("read-original-capacity", encode({
            "stdout_b64": data, "stderr_b64": data, "stdout_offset": 17, "stderr_offset": 31,
            "stdout_next_offset": 17 + read_limit, "stderr_next_offset": 31 + read_limit,
            "stdout_eof": False, "stderr_eof": True,
        })),
        ("terminal-like", '{"terminal_receipt":{"state":"exited","signal":9},"durability":"unknown"}'),
        ("status-like", '{"state":"running","pid_start_ticks":1902241,"alive":true}'),
        ("numbers", '{"n":[-0,-0.0,18446744073709551615,1e15,1e-300,1.7976931348623157e308]}'),
        ("value-raw", r'{"$serde_json::private::RawValue":"{\"raw\":3}"}'),
        ("later-raw-key", '{"a":0,"$serde_json::private::RawValue":"literal, not a wrapper"}'),
        ("nonobject-null", "null"),
        ("nonobject-number", "18446744073709551615"),
        ("nonobject-string", r'"{\"stdout_next_offset\":5}"'),
        ("nonobject-array", '[{"outcome":"completed","audit_recorded":true}]'),
        ("nonobject-bool", "true"),
        ("deep-valid", '{"tail":' + "[" * 124 + "0" + "]" * 124 + "}"),
        ("invalid-json", '{"torn":'),
        ("invalid-trailing", '[]{}'),
        ("invalid-surrogate", r'"\ud800"'),
        ("invalid-infinite", "1e9999"),
    ]
    times = (0, 9, 10, 1796390045123, (1 << 63) - 1, 1 << 63, (1 << 64) - 1)
    for i, (label, raw) in enumerate(rows):
        for tool in (1, 2):
            for recorded in (False, True):
                yield {"case": label, "raw": raw, "recorded": recorded, "tool": tool,
                       "time": times[(i + tool + recorded) % len(times)],
                       "requested_host": "call\x00\t\x1f/名", "requested_id": 'call-"id"\\\n',
                       "stored_host": "stored-🦀\r\x07", "stored_id": 'stored-"different"/\b\f'}


def frame(mode, host, job, flag, extent, body=b""):
    host = host.encode() if isinstance(host, str) else host
    job = job.encode() if isinstance(job, str) else job
    return b"PJOCP001" + pack(mode, len(host), len(job), flag, extent) + host + job + body


def reply(raw):
    assert raw[:8] == b"HRCFGM01" and word(raw, 8) == 0 and word(raw, 16) == 0
    return raw[32:32 + word(raw, 24)]


def compare(args, carrier, images, executable):
    rows = list(cases())
    original = subprocess.run([executable], input="".join(encode(row) + "\n" for row in rows).encode(),
                              capture_output=True, check=True)
    (args.output / "rust-oracle-output.ndjson").write_bytes(original.stdout)
    expected = [json.loads(line) for line in original.stdout.splitlines()]
    out = carrier.Guarded(512 * 1024)
    work = {name: carrier.Guarded(image.metadata["workspace_capacity"]) for name, image in images.items()}
    report = []
    for row, want in zip(rows, expected, strict=True):
        raw = row["raw"].encode()
        request = b"HJSVS002" + pack(1, len(raw)) + raw
        code = images["value"].call(request, out, work["value"])
        header = ctypes.string_at(out.address, 32)
        assert code == 32 and header[:8] == b"HJSVR002", (row["case"], code, header)
        if want.get("decode_failed"):
            assert word(header, 8) != 0, row
            report.append({"case": row["case"], "decode_failed": True, "completion_entered": False})
            continue
        assert word(header, 8) == 0 and word(header, 24) == 0, row["case"]
        canonical = ctypes.string_at(out.address + 32, word(header, 16))
        assert canonical == want["canonical"].encode(), row["case"]
        event_request = frame(1, row["requested_host"], row["requested_id"], row["tool"], row["time"])
        code = images["completion"].call(event_request, out, work["completion"])
        assert 32 <= code <= out.size
        event = reply(ctypes.string_at(out.address, code))
        assert event == want["event"].encode(), (row["case"], event, want["event"])
        result_request = frame(2, row["stored_host"], row["stored_id"], row["recorded"],
                               len(canonical), canonical)
        code = images["completion"].call(result_request, out, work["completion"])
        assert 32 <= code <= out.size, (row["case"], code)
        compact = reply(ctypes.string_at(out.address, code))
        assert compact == want["compact"].encode(), (row["case"], compact[:100], want["compact"][:100])
        code = images["pretty"].call(b"SVCPJ001" + pack(1, len(compact)) + compact, out, work["pretty"])
        assert code == 32
        pretty_header = ctypes.string_at(out.address, 32)
        pretty = reply(pretty_header + ctypes.string_at(out.address + 32, word(pretty_header, 24)))
        assert pretty == want["pretty"].encode(), row["case"]
        report.append({"case": row["case"], "tool": row["tool"], "audit_recorded": row["recorded"],
                       "event_sha256": sha(event), "pretty_sha256": sha(pretty), "pretty_bytes": len(pretty)})
    return report


def controls(carrier, image):
    valid_event = frame(1, "host", "job", 1, 1796390045123)
    valid_result = frame(2, "host", "job", 0, 2, b"{}")
    invalid, short = 0xffffffff, 0xfffffffe
    bad = [
        ("truncated-header", valid_event[:47], 2048, invalid),
        ("trailing-event-byte", valid_event + b"x", 2048, invalid),
        ("bad-tool", frame(1, "", "", 3, 1), 2048, invalid),
        ("bad-mode", frame(0, "", "", 0, 1), 2048, invalid),
        ("bad-verdict", frame(2, "", "", 2, 2, b"{}"), 2048, invalid),
        ("bad-event-utf8", frame(1, b"\xc0\x80", "", 1, 0), 2048, invalid),
        ("bad-result-utf8", frame(2, "", b"\xed\xa0\x80", 1, 2, b"{}"), 2048, invalid),
        ("bad-body-size", frame(2, "", "", 1, 1, b"{}"), 2048, invalid),
        ("host-length-overflow", b"PJOCP001" + pack(1, (1 << 64) - 1, 0, 1, 0), 2048, invalid),
        ("job-length-overflow", b"PJOCP001" + pack(1, 0, (1 << 64) - 1, 1, 0), 2048, invalid),
        ("wrong-magic", b"XXXXXXXX" + valid_event[8:], 2048, invalid),
        ("short-event", valid_event, 32, short),
        ("short-object", valid_result, 33, short),
        ("short-nonobject", frame(2, "", "", 1, 4, b"null"), 32, short),
    ]
    report = []
    workspace = carrier.Guarded(0)
    for label, wire, capacity, expected in bad:
        output = carrier.Guarded(capacity)
        ctypes.memset(output.address, 0xa4, capacity)
        code = image.call(wire, output, workspace)
        assert code == expected and ctypes.string_at(output.address, capacity) == b"\xa4" * capacity, label
        report.append({"case": label, "returned": code, "output_untouched": True})
    for label, wire in (("event", valid_event), ("object", valid_result),
                        ("nonobject", frame(2, "", "", 1, 4, b"null"))):
        large = carrier.Guarded(4096)
        used = image.call(wire, large, workspace)
        assert 32 <= used <= large.size
        exact = carrier.Guarded(used)
        assert image.call(wire, exact, workspace) == used
        assert ctypes.string_at(exact.address, used) == ctypes.string_at(large.address, used)
        small = carrier.Guarded(used - 1)
        assert image.call(wire, small, workspace) == short
        assert ctypes.string_at(small.address, used - 1) == bytes(used - 1)
        report.append({"case": "exact-size-" + label, "bytes": used, "one_short_untouched": True})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    raw = args.carrier.read_bytes()
    assert sha(raw) == "5db613471326925e6936e766acb14b39efb10dde623c6012562b61947379798d"
    carrier = types.ModuleType("observation_completion_qualification_carrier")
    exec(compile(raw, str(args.carrier), "exec"), carrier.__dict__)
    construction = json.loads((args.native / "CONSTRUCTION.json").read_bytes())
    assert construction["status"] == "PASS" and not construction["public_route_qualified"]
    admission = args.native / "COMPILER_ADMISSION.json"
    images = {}
    try:
        for name, row in construction["components"].items():
            images[name] = carrier.CurrentImage(
                args.native / row["manifest"], manifest_sha256=row["manifest_identity"]["sha256"],
                admission=admission, admission_sha256=construction["compiler_admission"]["sha256"])
        executable, source_sha = build_oracle(args.runtime, args.output)
        compared = compare(args, carrier, images, executable)
        controlled = controls(carrier, images["completion"])
    finally:
        for image in images.values():
            image.close()
    report = {"status": "PASS", "cases": compared, "private_frame_controls": controlled,
              "rust_oracle_source_sha256": source_sha,
              "rust_oracle_binary_sha256": sha(executable.read_bytes()),
              "fresh_native_construction": construction["components"],
              "audit_append_qualified": False, "public_route_qualified": False}
    (args.output / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    accepted = sum(not row.get("decode_failed") for row in compared)
    print(f"PASS: {accepted} exact audit/compact/pretty Rust comparisons, "
          f"{len(compared)-accepted} decode refusals, {len(controlled)} frame controls")


if __name__ == "__main__":
    main()
