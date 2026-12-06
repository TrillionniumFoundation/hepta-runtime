#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the HIA status scheduler against the locked original Rust loop.

Time, status snapshots, and image admission failures are controlled at the
host boundary. Both schedulers call the same fresh original HIA poll image.
No remote command is submitted.
"""

import argparse
import json
from pathlib import Path
import subprocess

from qualify_binding import exact_item, pack, sha, word
from qualify_terminal import Native, build_rust_oracle, encode, exchange


POLL_ERROR = "HIA job observation unavailable"
NATIVE_ERROR = "native status requires all six HIA facts; unsupported legacy profile, no fallback"
RUST = r'''
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{future::Future, io::Write, time::Duration};

type AdmittedNativeJobs = ();
struct JobRecord {
    id: String, remote_job_dir: String, request_digest: Option<String>,
    unit: String, idempotency_key: Option<String>,
}

thread_local! {
    static INPUT: std::cell::RefCell<Value> = const { std::cell::RefCell::new(Value::Null) };
    static INDEX: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static AGE: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
}

fn selection(flag: u64) -> bool {
    INPUT.with_borrow(|input| input["caps"].as_u64().unwrap() & flag != 0)
}

mod tokio {
    pub mod time {
        use std::time::Duration;
        use serde_json::json;
        pub struct Instant;
        impl Instant {
            pub fn now() -> Self {
                crate::send(json!({"clock":true}));
                Self
            }
            pub fn elapsed(&self) -> Duration {
                crate::AGE.get()
            }
        }
        pub async fn sleep(duration: Duration) {
            crate::send(json!({"sleep":duration.as_millis()}));
        }
    }
}

fn receive() -> Value {
    let mut raw = String::new();
    assert!(std::io::stdin().read_line(&mut raw).unwrap() > 0);
    serde_json::from_str(&raw).unwrap()
}
fn send(value: Value) {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, &value).unwrap();
    out.write_all(b"\n").unwrap();
    out.flush().unwrap();
}
fn ready<T>(future: impl Future<Output=T>) -> T {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    let std::task::Poll::Ready(result) = future.as_mut().poll(&mut context) else {
        panic!("controlled clock/transport must not actually suspend");
    };
    result
}
fn snapshot() -> Result<Value> {
    let index = INDEX.get();
    let observation = INPUT.with_borrow(|input| input["samples"][index].clone());
    INDEX.set(index + 1);
    if let Some(error) = observation["error"].as_str() {
        anyhow::bail!("{error}");
    }
    let ns: u128 = observation["age"].as_str().unwrap().parse().unwrap();
    AGE.set(Duration::new((ns / 1_000_000_000).try_into().unwrap(), (ns % 1_000_000_000) as u32));
    Ok(serde_json::from_str(observation["raw"].as_str().unwrap())?)
}
async fn project_terminal_status_with_witness(value: Value, _job: &str, required: bool) -> Result<Value> {
    // The inputs here are already-projected snapshots. Actual projection is
    // qualified separately; track when the original invokes its owners.
    send(json!({"projection":"terminal","witness":required}));
    Ok(value)
}
async fn project_lifecycle_status(value: Value, _job: &str) -> Result<Value> {
    send(json!({"projection":"lifecycle"}));
    Ok(value)
}

fn main() {
    for row in std::iter::from_fn(|| {
        let value = receive();
        if value.is_null() { None } else { Some(value) }
    }) {
        INDEX.set(0);
        AGE.set(Duration::ZERO);
        INPUT.set(row.clone());
        let record = JobRecord {
            id: "original-job".into(), remote_job_dir: "/state/jobs/original-job".into(),
            request_digest: Some("0123456789abcde0".repeat(4)), unit: "managed-unit".into(),
            idempotency_key: row["key"].as_str().map(|key| key.to_owned()),
        };
        let wait = row["wait"].as_u64().unwrap();
        let route = row["route"].as_u64().unwrap();
        let result = if route == 4 {
            ready(poll_job_status(&record, wait, false, None, || async {
                send(json!({"observe": {"wait":0,"flags":0,"deadline":20}}));
                snapshot()
            }))
        } else {
            ready(observe_operator_status(&record, wait, (route == 3).then_some(()),
                  |snapshot_only, terminal_facts, lifecycle_facts, witness_facts| {
                let record = &record;
                async move {
                    let request = operator_status_request(record, wait, snapshot_only, terminal_facts,
                                                          lifecycle_facts, witness_facts);
                    if route == 3 {
                        let wire = observation_payload(&request, true)?;
                        assert!(wire.starts_with(b"HIAJOBQ1"));
                        assert_eq!(&wire[72..80], &63_u64.to_le_bytes());
                    }
                    let fields = ["hia_status_snapshot", "hia_status_terminal_facts",
                                  "hia_status_terminal_witness", "hia_status_native_receipt",
                                  "hia_status_lifecycle_facts", "hia_status_lifecycle_owner"];
                    let flags = fields.iter().enumerate().fold(0_u64, |flags, (i, name)| {
                        flags | (u64::from(request[*name] == true) << i)
                    });
                    let remote_wait = request["wait_seconds"].as_u64().unwrap();
                    send(json!({"observe":{"wait":remote_wait,"flags":flags,"deadline":remote_wait+10}}));
                    snapshot()
                }
            }))
        };
        send(match result {
            Ok(value) => json!({"value": serde_json::to_string(&value).unwrap()}),
            Err(error) => json!({"error": format!("{error:#}")}),
        });
    }
}
mod mcp {
    pub mod hia_controller_release {
        pub(crate) fn selected(_name: &str) -> bool { crate::selection(16) }
        pub(crate) fn lifecycle_owner_selected() -> bool { crate::selection(32) }
    }
    pub mod hia_request_prepare {
        use anyhow::{ensure, Context, Result};
        use serde_json::json;
        use std::{fs::File, os::unix::process::ExitStatusExt, process::ExitStatus,
                  sync::OnceLock, time::Duration};
        const JOB_POLL_PATH: &str = "poll";
        const JOB_POLL_SHA: &str = "";
        const JOB_TERMINAL_PATH: &str = "terminal";
        const JOB_TERMINAL_SHA: &str = "";
        const JOB_LIFECYCLE_PATH: &str = "lifecycle";
        const JOB_LIFECYCLE_SHA: &str = "";
        const JOB_WITNESS_PATH: &str = "witness";
        const JOB_WITNESS_SHA: &str = "";
        const JOB_TERMINAL_RECEIPT_PATH: &str = "raw-receipt";
        fn admit_executable(_path: &str, _sha: &str) -> Result<File> {
            Ok(File::open("/dev/null")?)
        }
        fn image_selected(path: &str, _sha: &str) -> bool {
            let capability = match path {
                "terminal"=>1, "lifecycle"=>2, "witness"=>4, "poll"=>8, _=>unreachable!(),
            };
            crate::selection(capability)
        }
        fn preflight(name: &str, error: JobStatusUnavailable) -> Result<()> {
            crate::send(json!({"preflight":name}));
            let fails = crate::INPUT.with_borrow(|row| row["preflight_failure"] == name);
            ensure!(!fails, error);
            Ok(())
        }
        pub(crate) fn job_witness_image() -> Result<()> {
            preflight("witness", JobStatusUnavailable::Terminal)
        }
        pub(crate) fn job_terminal_image() -> Result<()> {
            preflight("terminal", JobStatusUnavailable::Terminal)
        }
        pub(crate) fn job_lifecycle_image() -> Result<()> {
            preflight("lifecycle", JobStatusUnavailable::Lifecycle)
        }
        async fn run_filter(_file: &File, frame: &[u8], capacity: usize)
            -> Result<(ExitStatus, Vec<u8>)> {
            crate::send(json!({"child":"worker","request":frame,"capacity":capacity}));
            let reply = crate::receive();
            let code = i32::try_from(reply["exit"].as_u64().unwrap()).unwrap();
            let output = serde_json::from_value(reply["output"].clone()).unwrap();
            Ok((ExitStatus::from_raw(code << 8), output))
        }
        CHILD_METHODS
    }
}
'''


def oracle(runtime, output):
    jobs = (runtime / "src/mcp/runtime/jobs.rs").read_text()
    adapter = (runtime / "src/mcp/hia_request_prepare.rs").read_text()
    native = (runtime / "src/mcp/runtime/native_jobs.rs").read_text()
    control = [exact_item(jobs, anchor) for anchor in (
        "async fn poll_job_status<", "fn operator_status_request(", "async fn observe_operator_status<")]
    request = [exact_item(native, anchor) for anchor in (
        "fn string<'a>(", "fn integer(", "fn binding(", "fn words(", "fn observation_payload(")]
    methods = [exact_item(adapter, anchor).replace("pub(super)", "pub(crate)") for anchor in (
        "pub(super) fn hia_job_key(", "fn valid_digest(", "pub(super) fn job_poll_selected(",
        "pub(super) fn job_terminal_selected(", "pub(super) fn job_lifecycle_selected(",
        "pub(super) fn job_witness_selected(", "pub(super) fn job_terminal_receipt_selected(",
        "pub(super) async fn job_poll_window(", "pub(super) enum JobPollDecision {",
        "pub(super) async fn job_poll_decision(", "async fn job_poll(",
        "#[derive(Debug)]\npub(super) enum JobStatusUnavailable",
        "impl std::fmt::Display for JobStatusUnavailable")]
    methods.append("impl std::error::Error for JobStatusUnavailable {}")
    source = "\n".join((RUST.replace("CHILD_METHODS", "\n".join(methods)), *control, *request)).encode()
    return build_rust_oracle(runtime, output, source, "original-process-observation-schedule")


def fixtures(physical):
    key = "hia-agent-" + "0123456789abcdef" * 4

    def sample(value, age=0):
        return {"age": str(age), "raw": encode(value)}

    def row(label, route=5, caps=0, stored=key, wait=0, samples=None, **other):
        return {"case": label, "key": stored, "route": route, "caps": caps, "wait": wait,
                "samples": samples or [sample({"state":"succeeded"})], **other}

    # Qualification checks full event order and both legacy and native poll.
    for caps in range(64):
        yield row(f"operator-capability-mask-{caps}", caps=caps)
    for label, invalid in (("none", None), ("empty", ""), ("upper", key.upper()),
                           ("upper-digest", key[:10]+key[10:].upper()), ("short", key[:-1]),
                           ("bad-prefix", "x"+key), ("non-hex", key[:-1]+"g"),
                           ("extra", key+"0"), ("space", key+" "), ("unicode", key[:-1]+"☕")):
        yield row(f"key-{label}", caps=63, stored=invalid, wait=31)
    for caps in (0, 15, 16, 32, 48, 63):
        yield row(f"force-native-{caps}", route=3, caps=caps, stored=None, wait=31)
    for selector in (0, 1, 2, 4, 8, 16, 32, 63):
        yield row(f"system-selection-{selector}", route=4, caps=selector, wait=31)
    for lost in (None, False, True, 0, [], "false"):
        for state in ("finalizing", "completed_unknown", "running", "activating", "failed"):
            value = {"state":state,"audit_warning":{"state":"systemd"},"rea":"before","ren":"after",
                     'reas"':1,"reason":"old","reasons":2,"sz":1,"term":"done"}
            if lost is not None:
                value["terminal_publication_confirmed"] = lost
            for caps in (1, 8):
                yield row(f"expiry-{state}-{lost!s}-{caps}", caps=caps, wait=30,
                          samples=[sample(value, 30_000_000_000)])
    for n, state in enumerate((None, 0, ["running"], {}, "RUNNING", "running\0", "running " * 3,
                               "0"*23+"☕", "☕"*9, "x"*24, "x"*25, "activating\n", "résumé")):
        for cap in (1, 8):
            yield row(f"opaque-state-{n}-{cap}", caps=cap, wait=30, samples=[sample({"state":state})])
    for state_without_object in (None, True, 4, ["running"], "running"):
        yield row(f"value-{state_without_object!s}", caps=8, wait=30, samples=[sample(state_without_object)])
    for route, caps in ((5, 1), (5, 8), (4, 0), (4, 8), (3, 48)):
        yield row(f"fixed-delay-and-sample-again-{route}-{caps}", route=route, caps=caps, wait=1,
                  samples=[sample({"state":"running"}, 999_999_999),
                           sample({"state":"running"}, 1_001_000_000)])
        yield row(f"expired-u64-overflow-{route}-{caps}", route=route, caps=caps, wait=(1<<64)-1,
                  samples=[sample({"state":"finalizing","result":"preserved"}, (1<<65)+5)])
        yield row(f"observer-error-no-retry-{route}-{caps}", route=route, caps=caps, wait=30,
                  samples=[{"error":"original observer unavailable"}])
    for tool in ("witness", "terminal", "lifecycle"):
        yield row(f"admission-stop-{tool}", route=3, caps=48, preflight_failure=tool)
    for fault in ("bad-magic", "wrong-stage", "unknown-decision", "short-reply", "child-failed"):
        for stage in (0, 1, 2):
            yield row(f"reject-{fault}-{stage}", route=4 if stage==1 else 5, caps=8,
                      fault=fault, fault_stage=stage)
    yield row("reject-system-mark-lost", route=4, caps=8, fault="mark-lost", fault_stage=1)
    for name in ("running-owner", "terminal-before-witness", "terminal-witness-next-process"):
        raw = (physical / (name + ".native.stdout")).read_text()
        yield row("real-retained-operator-" + name, caps=8, samples=[{"age":"0","raw":raw}])


def frame(phase, route, flags, wait=0, age=0, body=b"", extra=b""):
    return b"PJSOQ001" + pack(phase, route, flags, wait, age, len(body), len(extra), 0) + body + extra


def filter_reply(native, row, raw, capacity=24):
    result = native.classify("worker", raw, capacity)
    stage = word(raw, 8)
    if row.get("fault_stage") == stage:
        original = bytes(result["output"])
        assert len(original) == 24
        fault = row["fault"]
        if fault == "bad-magic":
            result["output"] = list(b"WRONG___" + original[8:])
        elif fault == "wrong-stage":
            result["output"] = list(original[:8] + pack(stage ^ 1) + original[16:])
        elif fault == "unknown-decision":
            result["output"] = list(original[:16] + pack(99))
        elif fault == "short-reply":
            result["output"] = list(original[:-1])
        elif fault == "child-failed":
            result["exit"] = 65
        elif fault == "mark-lost":
            result["output"] = list(original[:16] + pack(101))
        else:
            raise AssertionError(fault)
    return result


class Schedule(Native):
    def schedule(self, phase, row, flags, wait=0, age=0, body=b"", extra=b""):
        wire = frame(phase, row["route"], flags, wait, age, body, extra)
        code, raw = self.call("schedule", wire)
        assert 48 <= code == len(raw) and raw[:8] == b"PJSOR001", (row["case"], phase, code)
        action, value, size, flags, reserved = (word(raw, i) for i in range(8, 48, 8))
        assert size == code-48 and reserved == 0
        return action, value, flags, raw[48:]

    def child(self, row, events, wire, stage):
        assert wire[:8] == b"HIAJPL01" and len(wire) == 72 and word(wire, 8) == stage
        events.append({"child":"worker", "request_sha256":sha(wire), "capacity":24})
        reply = filter_reply(self, row, wire)
        return bytes(reply["output"]) if reply["exit"] == 0 else b""

    def run(self, row):
        events = []
        key = (row["key"] or "").encode()
        action, remote_wait, flags, plan = self.schedule(0, row, row["caps"], row["wait"], body=key)
        assert action == 0 and len(plan) == 24
        deadline, remote_flags, preflight = (word(plan, i) for i in (0, 8, 16))
        for bit, owner, error in ((16, "witness", "terminal job"), (4, "terminal", "terminal job"),
                                  (8, "lifecycle", "systemd lifecycle")):
            if preflight & bit:
                events.append({"preflight":owner})
                if row.get("preflight_failure") == owner:
                    return events, {"error":f"HIA {error} state unavailable"}
        window = 0
        if flags & 2:
            action, argument, _, child = self.schedule(1, row, flags, row["wait"])
            if action == 1:
                assert argument == 0
                reply = self.child(row, events, child, 0)
                action, argument, _, child = self.schedule(2, row, flags, row["wait"], extra=reply)
            assert not child
            if action == 5:
                assert argument == 1
                return events, {"error":POLL_ERROR}
            assert action == 2
            window = argument
            events.append({"clock":True})
        for record in row["samples"]:
            if row["route"] == 3:
                action, argument, _, body = self.schedule(5, row, flags)
                assert not body
                if action == 5:
                    assert argument == 2
                    return events, {"error":NATIVE_ERROR}
                assert (action, argument) == (6, 63)
            events.append({"observe":{"wait":remote_wait, "flags":remote_flags, "deadline":deadline}})
            if "error" in record:
                return events, {"error":record["error"]}
            canonical = self.canonical(record["raw"].encode())
            if flags & 4:
                events.append({"projection":"terminal", "witness":bool(flags & 16)})
            if flags & 8:
                events.append({"projection":"lifecycle"})
            if not flags & 2:
                return events, {"value":canonical.decode()}
            age = min(int(record["age"]), (1 << 64)-1)
            action, value, _, body = self.schedule(3, row, flags, window, age, canonical)
            if action == 1:
                reply = self.child(row, events, body, 1 if row["route"] == 4 else 2)
                action, value, _, body = self.schedule(4, row, flags, window, age, canonical, reply)
            if action == 3:
                return events, {"value":body.decode()}
            if action == 5:
                assert value == 1 and not body
                return events, {"error":POLL_ERROR}
            assert action == 4 and value == 100 and not body
            events.append({"sleep":value})
        raise AssertionError(("fixture exhausted without terminal action", row["case"]))


def compare(args, candidate, executable):
    cases = []
    with (args.output / "oracle.stderr").open("x") as errors:
        with subprocess.Popen([executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=errors, encoding="utf-8") as original:
            try:
                for row in fixtures(args.physical):
                    exchange(original.stdin, row)
                    events = []
                    while True:
                        message = json.loads(original.stdout.readline())
                        if "value" in message or "error" in message:
                            break
                        if "child" in message:
                            raw = bytes(message.pop("request"))
                            message["request_sha256"] = sha(raw)
                            exchange(original.stdin, filter_reply(candidate, row, raw, message["capacity"]))
                        events.append(message)
                    actual_events, value = candidate.run(row)
                    if "error" in message and message["error"].startswith(POLL_ERROR):
                        message["error"] = POLL_ERROR
                    assert actual_events == events, (row["case"], actual_events, events)
                    assert value == message, (row["case"], value, message)
                    cases.append({"case": row["case"], "event_trace": events, "public_value": value})
                exchange(original.stdin, None)
                assert original.wait(timeout=10) == 0
            finally:
                if original.poll() is None:
                    original.terminate()
                    original.wait(timeout=10)
    return cases


def controls(candidate):
    row = {"route":3}
    valid = frame(0, row["route"], 48, 30)
    too_short = candidate.carrier.Guarded(47)
    for name, request in (
        ("truncated", valid[:-1]), ("magic", b"X"*8+valid[8:]),
        ("reserve", valid[:64]+pack(1)), ("unknown-route", frame(0, 6, 0)),
        ("unknown-phase", frame(6, 3, 0)), ("flags", frame(0, 3, 64)),
        ("forged-body-size", valid[:48]+pack(1)+valid[56:]),
        ("extra-in-first-phase", frame(0, 3, 48, extra=b"unexpected")),
        ("native-without-controller", frame(1, 3, 0)),
        ("native-without-projections", frame(5, 3, 3)),
        ("system-with-projection", frame(1, 4, 15)),
        ("direct-not-pollable", frame(1, 5, 0)),
        ("expired-window-malformed", frame(3, 5, 3, 31, body=b"{}")),
    ):
        code, _ = candidate.call("schedule", request)
        assert code == 0xffffffff, (name, code)
    code, _ = candidate.call("schedule", valid, too_short)
    assert code == 0xfffffffe
    too_short.check()
    return 14


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "physical", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    candidate = Schedule(args)
    try:
        executable, source = oracle(args.runtime, args.output)
        cases = compare(args, candidate, executable)
        count = controls(candidate)
    finally:
        candidate.close()
    report = {"status": "PASS", "cases": cases, "private_frame_controls": count,
              "rust_oracle_source_sha256": source, "rust_oracle_binary_sha256": sha(executable.read_bytes()),
              "fresh_native_construction": candidate.manifests, "public_route_qualified": False}
    (args.output / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(cases)} original/native status schedules and {count} frame controls")


if __name__ == "__main__":
    main()
