#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare exact legacy observation wire bytes and errors against original Rust."""

import argparse
import json
from pathlib import Path
import subprocess

from qualify_binding import exact_item, pack, sha, word
from qualify_terminal import Native, build_rust_oracle, exchange


SYSTEM_COMMAND = b"sudo -n /usr/local/libexec/hepta-runtime-jobctl"
FACTS = ("hia_status_snapshot", "hia_status_terminal_facts", "hia_status_terminal_witness",
         "hia_status_native_receipt", "hia_status_lifecycle_facts", "hia_status_lifecycle_owner")
RUST = r'''
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::{io::Write, time::Duration};

thread_local! {
    static ROW: std::cell::RefCell<Value> = const { std::cell::RefCell::new(Value::Null) };
    static COMMAND: std::cell::Cell<&'static str> = const { std::cell::Cell::new("") };
}

fn flag(bit: u64) -> bool {
    ROW.with_borrow(|row| row["facts"].as_u64().unwrap() & bit != 0)
}
fn job_observation_command(_script: ObservationScript) -> Result<&'static str> {
    Ok(COMMAND.get())
}
mod mcp {
    pub mod hia_request_prepare {
        pub(crate) fn job_terminal_receipt_selected() -> bool { crate::flag(8) }
    }
    pub mod hia_controller_release {
        pub(crate) fn lifecycle_owner_selected() -> bool { crate::flag(32) }
    }
}
struct JobRecord {
    id: String, remote_job_dir: String, request_digest: Option<String>, unit: String,
}
struct ReadParams {
    stdout_offset: Option<u64>, stderr_offset: Option<u64>, limit: Option<u64>,
}

fn direct(record: &JobRecord, params: ReadParams, system: bool, read: bool, wait: u64) -> Result<(Vec<u8>, u64)> {
    let (request, timeout) = if read {
        if system {
            (DIRECT_SYSTEM_READ, 20)
        } else {
            DIRECT_OPERATOR_READ
            (request, 15)
        }
    } else if system {
        (DIRECT_SYSTEM_STATUS, 20)
    } else {
        (operator_status_request(record, wait, flag(1), flag(2), flag(16), flag(4)),
         if flag(1) {10} else {wait.min(30)+10})
    };
    let mut bytes = serde_json::to_vec(&request)?;
    if system {bytes.push(b'\n');}
    Ok((bytes, timeout))
}

fn original(row: &Value) -> Result<(Vec<u8>, u64)> {
    let record = JobRecord {
        id: row["job"].as_str().unwrap().to_owned(), remote_job_dir: row["dir"].as_str().unwrap().to_owned(),
        unit: row["unit"].as_str().unwrap().to_owned(),
        request_digest: row["digest"].as_str().map(|v| v.to_owned()),
    };
    let params = ReadParams {
        stdout_offset: row["stdout"].as_u64(), stderr_offset: row["stderr"].as_u64(),
        limit: row["limit"].as_u64(),
    };
    let wait = row["wait"].as_u64().unwrap();
    let system = row["route"] == 4;
    let read = row["kind"] == 1;
    if row["pooled"] == false {
        return direct(&record, params, system, read, wait);
    }
    let job_id = &record.id;
    let job_dir = &record.remote_job_dir;
    let unit = &record.unit;
    let digest = || record.request_digest.as_deref().context("legacy job has no full observation binding");
    let stdout_offset = params.stdout_offset.unwrap_or(0);
    let stderr_offset = params.stderr_offset.unwrap_or(0);
    let query = match (system, read) {
        (true, true) => JobObservation::SystemRead {
            job_id, stdout_offset, stderr_offset, limit: params.limit.unwrap_or(16384)
        },
        (true, false) => JobObservation::SystemStatus {job_id},
        (false, true) => JobObservation::PythonRead {
            job_id, job_dir, request_digest:digest()?, unit, stdout_offset, stderr_offset,
            limit: params.limit.unwrap_or(65_536).min(MAX_LOG_READ_BYTES)
        },
        (false, false) => JobObservation::PythonStatus {
            job_id, job_dir, request_digest:digest()?, unit, wait_seconds:wait, snapshot_only:flag(1),
            terminal_facts:flag(2), witness_facts:flag(4), lifecycle_facts:flag(16),
        },
    };
    let (_, bytes, timeout, _) = prepare_observation(query)?;
    Ok((bytes, timeout.as_secs()))
}

fn main() {
    loop {
        let mut raw = String::new();
        assert!(std::io::stdin().read_line(&mut raw).unwrap() > 0);
        let row: Value = serde_json::from_str(&raw).unwrap();
        if row.is_null() {break;}
        COMMAND.set("x".repeat(row["command"].as_u64().unwrap() as usize).leak());
        ROW.set(row.clone());
        let response = match original(&row) {
            Ok((wire, timeout)) => json!({"wire":String::from_utf8(wire).unwrap(),"timeout":timeout}),
            Err(error) => json!({"error":format!("{error:#}")}),
        };
        let mut stream = std::io::stdout().lock();
        serde_json::to_writer(&mut stream, &response).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.flush().unwrap();
    }
}
'''


def unique_line(source, label):
    hits = [line.strip() for line in source.splitlines() if line.strip().startswith(label)]
    if len(hits) != 1:
        raise ValueError("Original source anchor differs: " + label)
    return hits[0]


def oracle(runtime, output):
    jobs = (runtime / "src/mcp/runtime/jobs.rs").read_text()
    ssh = (runtime / "src/mcp/runtime/ssh.rs").read_text()
    original = exact_item(jobs, "pub async fn read_job(")
    start = original.index("let request = json!({")
    statement = original[start:original.index("});", start) + 3]
    start = original.index('json!({"op":"read","job_id":record.id')
    system = original[start:original.index("}))", start) + 2]
    status = exact_item(jobs, "async fn status_record(")
    start = status.index('json!({"op":"status","job_id":record.id')
    system_status = status[start:status.index("});", start) + 2]
    functions = [exact_item(jobs, "fn operator_status_request(")]
    functions += [exact_item(ssh, name).replace("pub(super) ", "") for name in (
        "pub(super) enum ObservationScript {", "pub(super) enum JobObservation<'a> {",
        "fn observation_request(", "fn prepare_observation(", "fn validate_observation_bytes(")]
    functions.extend((unique_line(jobs, "const MAX_LOG_READ_BYTES:"), unique_line(ssh, "const MAX_OBSERVATION_BYTES:")))
    glue = RUST.replace("DIRECT_OPERATOR_READ", statement).replace("DIRECT_SYSTEM_READ", system)
    glue = glue.replace("DIRECT_SYSTEM_STATUS", system_status)
    source = "\n".join((glue, *functions)).encode()
    return build_rust_oracle(runtime, output, source, "original-process-observation-legacy-wire")


def fixtures():
    maximum = (1 << 64)-1

    def row(label, route=5, kind=1, pooled=True, **changes):
        base = {"case":label, "route":route, "kind":kind, "pooled":pooled, "job":"persisted-01",
                "dir":"/state/jobs/persisted-01" if route==5 else "",
                "unit":"hepta-runtime-job-persisted-01" if route==5 else "",
                "digest":"a"*64 if route==5 else None, "stdout":None, "stderr":None, "limit":None,
                "wait":0, "facts":0, "command":(len(SYSTEM_COMMAND) if route==4 else 40) if pooled else 0}
        return {**base, **changes}

    for route in (4, 5):
        for pooled in (False, True):
            for i, limit in enumerate((None, 0, 1, 16383, 16384, 16385, 65536, maximum)):
                yield row(f"read-{route}-{pooled}-{limit}", route, pooled=pooled, limit=limit,
                          stdout=maximum if i%2 else 0, stderr=47 if i%2 else None)
            yield row(f"status-{route}-{pooled}", route, kind=2, pooled=pooled)
            if route == 5:
                for caps in range(64):
                    # Original release receipt and lifecycle subflags are
                    # emitted only when the corresponding fact is selected.
                    effective = caps
                    if not caps & 4:
                        effective &= ~8
                    if not caps & 16:
                        effective &= ~32
                    yield row(f"operator-status-{pooled}-{caps}", route, kind=2, pooled=pooled,
                              wait=0 if effective&1 else 30, facts=effective)
                for kind in (1, 2):
                    for i, value in enumerate((None, "", '"\x00\x1f\r\b\n\t\\🇺🇸', "☕"*25)):
                        yield row(f"digest-{pooled}-{kind}-{i}", route, kind=kind, pooled=pooled,
                                  digest=value, dir='/state/é"\n', unit='u☕\x00"')
    # The first pooled barrier uses raw field bytes, not JSON or command
    # extents; the second uses the exact serialized bytes and command.
    for route in (4, 5):
        for kind in (1, 2):
            base = row(f"bounds-{route}-{kind}", route, kind=kind, job="")
            others = sum(len((base[name] or "").encode()) for name in ("dir", "unit", "digest"))
            for n in (65535, 65536, 65537):
                yield {**base, "case":f"raw-pooled-{route}-{kind}-{n}", "job":"a"*(n-others)}
            # Both exact JSON/command boundary points are framed without
            # relying on a different convenient payload length.
            valid = row(f"operator-boundary-{kind}", route, kind=kind, job="")
            if route==4:
                # The jobctl command is fixed length; vary quoted field size.
                # job_id JSON string at length zero keeps accounting simple.
                plain = '{"job_id":"","op":"status"}\n' if kind==2 else (
                    '{"job_id":"","limit":16384,"op":"read","stderr_offset":0,"stdout_offset":0}\n')
                for n in (65535, 65536, 65537):
                    yield {**valid, "case":f"jobctl-queue-{kind}-{n}",
                           "job":"a"*(n-len(plain.encode())-len(SYSTEM_COMMAND))}
            else:
                for n in (65535, 65536, 65537):
                    plain = {"job_dir":valid["dir"],"job_id":"","request_digest":valid["digest"],"unit":valid["unit"]}
                    plain.update({"wait_seconds":0} if kind==2 else {"limit":16384,"stderr_offset":0,"stdout_offset":0})
                    length = len(json.dumps(plain, ensure_ascii=False, separators=(",", ":")).encode())
                    yield {**valid, "case":f"operator-queue-{kind}-{n}", "command":n-length}
    yield row("post-escape-queue-overflow", job='"'*32500)
    yield row("direct-no-pooled-bound", job="a"*65537, pooled=False)


def request(row):
    fields = [row[name].encode() for name in ("job", "dir", "unit")] + [(row["digest"] or "").encode()]
    return b"PJLWQ001" + pack(row["route"], row["kind"], row["pooled"], row["wait"], row["facts"],
                              row["stdout"] or 0, row["stderr"] or 0, row["limit"] is not None,
                              row["limit"] or 0, row["digest"] is not None,
                              *map(len, fields), row["command"], 0) + b"".join(fields)


def compare(candidate, binary, output):
    result = []
    with (output / "oracle.stderr").open("x") as errors:
        with subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=errors, encoding="utf-8") as original:
            try:
                for row in fixtures():
                    exchange(original.stdin, row)
                    expected = json.loads(original.stdout.readline())
                    wire = request(row)
                    code, response = candidate.call("legacy", wire)
                    assert code == len(response) >= 48 and response[:8] == b"PJLWR001", (row["case"], code)
                    status, length, timeout, route, diagnostic = (word(response, i) for i in range(8, 48, 8))
                    assert length == code-48
                    if status == 0:
                        assert route == row["route"] and diagnostic == 0
                        actual = {"wire":response[48:].decode(), "timeout":timeout}
                    else:
                        assert status == 1 and timeout == route == 0 and 1 <= diagnostic <= 3
                        actual = {"error":response[48:].decode()}
                    assert actual == expected, (row["case"], str(actual)[:200], str(expected)[:200])
                    result.append({"case":row["case"],"input_sha256":sha(wire),
                                   "output_sha256":sha(response[48:]),"output_size":length,
                                   "timeout":timeout,"diagnostic":diagnostic})
                exchange(original.stdin, None)
                assert original.wait(timeout=10) == 0
            finally:
                if original.poll() is None:
                    original.terminate()
                    original.wait(timeout=10)
    return result


def private_controls(candidate):
    row = next(iter(fixtures()))
    ordinary = request(row)
    cases = (
        ("wrong-magic", b"X"*8+ordinary[8:]),
        ("native-route", ordinary[:8] + pack(3) + ordinary[16:]),
        ("unconsumed", ordinary + b"x"),
        ("truncated", ordinary[:120]),
        ("non-semantic-pooled-selector", ordinary[:24]+pack(2)+ordinary[32:]),
        ("bad-UTF8", ordinary[:136]+b"\xff"+ordinary[137:]),
        ("reused-reserved-word", ordinary[:128]+pack(1)+ordinary[136:]),
        ("unexpected-wait-in-read", ordinary[:32]+pack(1)+ordinary[40:]),
    )
    for name, raw in cases:
        code, _ = candidate.call("legacy", raw)
        assert code == 0xffffffff, (name, code)
    short = candidate.carrier.Guarded(48)
    code, _ = candidate.call("legacy", ordinary, short)
    assert code == 0xfffffffe
    short.check()
    return len(cases)+1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    candidate = Native(args)
    try:
        binary, source = oracle(args.runtime, args.output)
        cases = compare(candidate, binary, args.output)
        controls = private_controls(candidate)
    finally:
        candidate.close()
    report = {"status":"PASS", "cases":cases, "private_frame_controls":controls,
              "rust_oracle_source_sha256":source, "rust_oracle_binary_sha256":sha(binary.read_bytes()),
              "fresh_native_construction":candidate.manifests, "public_route_qualified":False}
    (args.output / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(cases)} exact Rust/native legacy requests; {controls} private frame controls")


if __name__ == "__main__":
    main()
