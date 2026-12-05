#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare HIA lifecycle planning and projection with the original Rust owner."""

import argparse
import json
from pathlib import Path

from qualify_binding import exact_item, pack, sha, word
from qualify_terminal import Native, build_rust_oracle, compare, encode


ERROR = "HIA systemd lifecycle state unavailable"
RUST = r'''
use anyhow::Result;
use serde_json::{json, Value};
use std::io::Write;

struct Exchange;
impl Exchange {
    fn recv() -> Value {
        let mut line = String::new();
        assert!(std::io::stdin().read_line(&mut line).unwrap() > 0);
        serde_json::from_str(&line).unwrap()
    }
    fn send(value: Value) {
        let mut out = std::io::stdout().lock();
        serde_json::to_writer(&mut out, &value).unwrap();
        out.write_all(b"\n").unwrap();
        out.flush().unwrap();
    }
}

thread_local! {
    static SELECTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn main() {
    use std::future::Future;
    for input in std::iter::from_fn(|| {
        let value = Exchange::recv();
        if value.is_null() { None } else { Some(value) }
    }) {
        let value: Value = serde_json::from_str(input["raw"].as_str().unwrap()).unwrap();
        Exchange::send(json!({"canonical": serde_json::to_string(&value).unwrap()}));
        SELECTED.set(input["flags"].as_u64().unwrap() == 1);
        let future = project_lifecycle_status(value, input["job"].as_str().unwrap());
        let mut future = std::pin::pin!(future);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let std::task::Poll::Ready(result) = future.as_mut().poll(&mut context) else {
            panic!("original lifecycle policy unexpectedly suspended");
        };
        match result {
            Ok(value) => Exchange::send(json!({"value": serde_json::to_string(&value).unwrap()})),
            Err(error) => Exchange::send(json!({"error": format!("{error:#}")})),
        }
    }
}

mod mcp {
    pub mod hia_controller_release {
        pub(crate) fn lifecycle_owner_selected() -> bool {
            crate::SELECTED.get()
        }
    }
    pub mod hia_request_prepare {
        use anyhow::{ensure, Context, Result};
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;
        fn job_lifecycle_image() -> Result<&'static str> {
            Ok("worker")
        }
        async fn run_filter(image: &str, frame: &[u8], capacity: usize)
            -> Result<(ExitStatus, Vec<u8>)> {
            crate::Exchange::send(serde_json::json!({
                "child": image, "request": frame, "capacity": capacity,
            }));
            let reply = crate::Exchange::recv();
            let code = i32::try_from(reply["exit"].as_u64().unwrap()).unwrap();
            let output = serde_json::from_value(reply["output"].clone()).unwrap();
            Ok((ExitStatus::from_raw(code << 8), output))
        }
        CHILD_METHODS
    }
}
'''


def oracle(runtime, output):
    source = (runtime / "src/mcp/runtime/jobs.rs").read_text()
    original = exact_item(source, "async fn project_lifecycle_status(")
    adapter = (runtime / "src/mcp/hia_request_prepare.rs").read_text()
    methods = [exact_item(adapter, start).replace("pub(super)", "pub(crate)") for start in (
        "pub(super) async fn job_lifecycle_owner(", "pub(super) async fn job_lifecycle(",
        "pub(super) enum JobLifecycle {", "#[derive(Debug)]\npub(super) enum JobStatusUnavailable",
        "impl std::fmt::Display for JobStatusUnavailable")]
    methods.append("impl std::error::Error for JobStatusUnavailable {}")
    source = (RUST.replace("CHILD_METHODS", "\n".join(methods)) + "\n" + original).encode()
    return build_rust_oracle(runtime, output, source, "original-process-observation-lifecycle")


def fixtures(physical):
    job = "observation-01"
    nonce = "a" * 32
    invocation = "b" * 32
    systemd = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running",
               "InvocationID": invocation, "Description": f"Hepta Runtime job {job} {nonce}",
               "ExecMainCode": "1", "ExecMainStatus": "0"}
    observations = {"request_job": job, "starter_job": job, "request_nonce": nonce,
                    "starter_nonce": nonce, "expected_kind": "proc_start_ticks",
                    "starter_kind": "proc_start_ticks", "starter_identity": "boot:130",
                    "starter_invocation": invocation, "observed_kind": "proc_start_ticks",
                    "observed_identity": "boot:130", "starter_uid": 1000, "effective_uid": 1000,
                    "starter_pid": 4567, "observed_uid": 1000, "request_witness": True}

    def row(label, value, selected=1, stored=job):
        return {"case": label, "raw": encode(value), "job": stored, "flags": selected}

    def wrap(fields, props):
        return {"job_id": job, "_hia_lifecycle": {**fields, "systemd": props}}

    def old(label, facts, exit_code=0, **props):
        return row(label, wrap({"facts": facts, "exit_code": exit_code}, {**systemd, **props}), 0)

    def new(label, obs=None, **props):
        return row(label, wrap({"observations": {**observations, **(obs or {})}}, {**systemd, **props}))

    actual = json.loads((physical / "running-owner.native.stdout").read_bytes())
    yield {**row("physical-detached-passthrough", actual), "state": "running"}
    yield row("scalar", None)
    yield row("array", [1, {}])
    yield row("malformed-envelope", {"_hia_lifecycle": None, "job_id": job})
    yield row("bad-systemd", wrap({"observations": observations}, ["loaded"]))
    yield row("identity-mismatch", wrap({"observations": observations}, systemd), stored="other")
    yield row("extra-envelope-key", wrap({"observations": observations, "exit_code": 0}, systemd))
    yield row("wrong-configured-classifier", wrap({"observations": observations}, systemd), selected=0)
    for code, facts in enumerate(([0, 1, 1, 1, 1, 1], [1, 0, 1, 1, 1, 1], [1, 1, 1, 2, 1, 1],
                                  [1, 1, 0, 1, 1, 1], [1, 1, 1, 1, 1, 1], [1, 1, 1, 1, 0, 1])):
        for active, sub, load in (("active", "running", "loaded"), ("failed", "failed", "loaded"),
                                  ("inactive", "dead", "loaded"), ("", "", "not-found"),
                                  ("deactivating", "stop-sigterm", "loaded"), ("custom☕", "", "loaded")):
            yield old(f"facts-{code}-{active}", facts, ActiveState=active, SubState=sub, LoadState=load,
                      Unused={"nested": ["retained", None], "number": -1.0})
    for code in (-9223372036854775808, 9223372036854775807, 9223372036854775808, -1, 0.0, None):
        yield old(f"legacy-exit-{code}", [1, 1, 0, 1, 1, 0], code, ActiveState="active", SubState="exited")
    yield old("legacy-status-128", [1, 1, 1, 1, 1, 1], ActiveState="☕" * 42 + "ab")
    yield old("legacy-status-129", [1, 1, 1, 1, 1, 1], ActiveState="☕" * 43)
    yield old("legacy-inconsistent-success", [1, 1, 1, 1, 1, 0])
    yield old("legacy-unsigned-max-fact", [2**64-1, 1, 1, 1, 1, 1])
    yield old("legacy-float-fact", [1.0, 1, 1, 1, 1, 1])
    yield {**old("legacy-completed-unknown", [1, 1, 0, 0, 0, 0], -1,
                 ActiveState="active", SubState="exited"), "state": "completed_unknown"}
    yield {**old("legacy-empty-activity", [1, 1, 0, 0, 0, 0], -1,
                 ActiveState="", SubState=""), "state": "unknown"}
    yield {**new("bound-supervisor"), "state": "running"}
    yield {**new("exit-without-witness", None, ActiveState="active", SubState="exited"), "state": "finalizing"}
    for key, value in (("request_witness", None), ("request_witness", False),
                       ("starter_uid", -1), ("effective_uid", 1.0), ("starter_pid", 0),
                       ("observed_uid", "1000"), ("starter_job", {"invalid": True}),
                       ("request_nonce", "x"), ("starter_invocation", "c" * 32),
                       ("starter_identity", "☕" * 85 + "a"), ("starter_identity", "☕" * 85 + "ab"),
                       ("observed_identity", "changed")):
        yield new(f"native-observation-{key}-{value!s:.8}", {key: value})
    for i, status in enumerate(("  +0\t", "\u3000-1\u0085", "\u001a0", "\u0020+1  ", "\u202f-0\u205f",
                                "-9223372036854775808", "9223372036854775807",
                                "9223372036854775808", "00" * 150 + "0", "1.0", None, True)):
        result = new(f"native-exit-{i}", {"request_witness": False}, ExecMainStatus=status,
                     ActiveState="active", SubState="exited")
        if isinstance(status, str):
            result["state"] = "succeeded" if i in (0, 4, 8) else "failed"
        yield result
    for field in ("InvocationID", "Description", "ActiveState", "SubState", "LoadState", "ExecMainCode"):
        yield new("invalid-nonstring-" + field, **{field: 1})


class Lifecycle(Native):
    def project(self, row, canonical):
        extra = b""
        job = row["job"].encode()
        children, journal = [], []
        phase = 0
        for _ in range(3):
            wire = b"PJLOQ001" + pack(phase, row["flags"], len(job), len(canonical), len(extra), 0)
            code, result = self.call("lifecycle", wire + job + canonical + extra)
            assert code >= 32 and len(result) == code and result[:8] == b"PJLOR001", (row["case"], code)
            action, size = word(result, 8), word(result, 16)
            assert size == code-32 and word(result, 24) == 0
            body = result[32:]
            journal.append({"action": action, "bytes": size, "sha256": sha(body)})
            if action == 0:
                return {"value": body.decode()}, children, journal
            if action == 3:
                assert not body
                return {"error": ERROR}, children, journal
            assert action in (1, 2), action
            phase = action
            capacity = 32 if action == 1 else 16
            children.append(("worker", sha(body), capacity))
            child = self.classify("worker", body, capacity)
            extra = bytes(child["output"])
        raise AssertionError(("unexpected lifecycle continuation", row["case"], journal))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "physical", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    native = Lifecycle(args)
    try:
        executable, source = oracle(args.runtime, args.output)
        results = compare(args, native, executable, fixtures(args.physical), ERROR)
    finally:
        native.close()
    report = {"status": "PASS", "cases": results, "rust_oracle_source_sha256": source,
              "rust_oracle_binary_sha256": sha(executable.read_bytes()),
              "fresh_native_construction": native.manifests, "public_route_qualified": False}
    (args.output / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(results)} exact native lifecycle and Rust policy paths")


if __name__ == "__main__":
    main()
