#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the HIA terminal planner and original Rust with the same native classifiers."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib
import types

from qualify_binding import exact_item, pack, sha, word


ORACLE = r'''
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::io::Write;

struct Exchange;
impl Exchange {
    fn recv() -> Value {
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
}

thread_local! {
    static RAW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn main() {
    use std::future::Future;
    for input in std::iter::from_fn(|| {
        let value = Exchange::recv();
        if value.is_null() { None } else { Some(value) }
    }) {
        let value: Value = serde_json::from_str(input["raw"].as_str().unwrap()).unwrap();
        Exchange::send(json!({"canonical": serde_json::to_string(&value).unwrap()}));
        RAW.set(input["flags"].as_u64().unwrap() & 2 != 0);
        let future = project_terminal_status_with_witness(
            value, input["job"].as_str().unwrap(), input["flags"].as_u64().unwrap() & 1 != 0);
        let mut future = std::pin::pin!(future);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let std::task::Poll::Ready(result) = future.as_mut().poll(&mut context) else {
            panic!("original policy unexpectedly suspended in synchronous classifier transport");
        };
        let result: Result<Value> = result;
        match result {
            Ok(value) => Exchange::send(json!({"value":serde_json::to_string(&value).unwrap()})),
            Err(error) => Exchange::send(json!({"error":format!("{error:#}")})),
        }
    }
}
'''


ORACLE_ADAPTER = r'''
mod mcp {
    pub mod hia_controller_release {
        pub(super) fn image(_name: &str) -> Option<anyhow::Result<&'static str>> {
            Some(Ok("receipt"))
        }
    }
    pub mod hia_request_prepare {
        use anyhow::{ensure, Context, Result};
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;
        const JOB_TERMINAL_RECEIPT_PATH: &str = "receipt";
        fn job_terminal_image() -> Result<&'static str> {
            Ok("worker")
        }
        fn job_witness_image() -> Result<&'static str> {
            Ok("worker")
        }
        pub(crate) fn job_terminal_receipt_selected() -> bool {
            crate::RAW.get()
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
        ORACLE_CHILD_METHODS
    }
}
'''


def build_oracle(runtime, output):
    jobs = (runtime / "src/mcp/runtime/jobs.rs").read_text()
    adapter = (runtime / "src/mcp/hia_request_prepare.rs").read_text()
    fragments = [exact_item(jobs, anchor) for anchor in (
        "async fn project_terminal_status_with_witness(", "fn terminal_publication_pending(",
        "enum WitnessedReceipt {", "async fn project_job_witness(")]
    methods = [exact_item(adapter, anchor) for anchor in (
        "pub(super) async fn job_terminal_witness(", "pub(super) async fn job_terminal_state(",
        "pub(super) async fn job_terminal_state_from_receipt(", "fn decode_job_terminal_state(",
        "#[derive(Debug)]\npub(super) enum JobStatusUnavailable", "impl std::fmt::Display for JobStatusUnavailable")]
    # In the installed crate mcp is itself under the crate root; expose the
    # original pub(super) items to the extracted function at the fixture root.
    methods = [item.replace("pub(super)", "pub(crate)") for item in methods]
    methods.append("impl std::error::Error for JobStatusUnavailable {}")
    source = "\n".join((ORACLE, ORACLE_ADAPTER.replace("ORACLE_CHILD_METHODS", "\n".join(methods)),
                        *fragments)).encode()
    return build_rust_oracle(runtime, output, source, "original-process-observation-terminal")


def build_rust_oracle(runtime, output, source, name):
    root = output / "oracle"
    (root / "src").mkdir(parents=True)
    (root / "src/main.rs").write_bytes(source)
    original_lock = (runtime / "Cargo.lock").read_text()
    pins = {(p["name"], p["version"], p.get("checksum"))
            for p in tomllib.loads(original_lock)["package"]}
    versions = {name: version for name, version, _ in pins if name in ("anyhow", "serde_json", "tracing")}
    original = tomllib.loads((runtime / "Cargo.toml").read_text())["dependencies"]["serde_json"]
    assert set(original["features"]) == {"float_roundtrip", "raw_value"}
    (root / "Cargo.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.0.0"\nedition = "2024"\n'
        '[dependencies]\n'
        f'anyhow = "={versions["anyhow"]}"\ntracing = "={versions["tracing"]}"\n'
        f'serde_json = {{ version = "={versions["serde_json"]}", features = ["float_roundtrip", "raw_value"] }}\n')
    (root / "Cargo.lock").write_text(original_lock)
    with (output / "oracle-build.log").open("xb") as log:
        subprocess.run(["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1"],
                       cwd=root, stdout=subprocess.DEVNULL, stderr=log, check=True)
        reduced = tomllib.loads((root / "Cargo.lock").read_text())["package"]
        assert all((p["name"], p["version"], p.get("checksum")) in pins
                   for p in reduced if "source" in p)
        subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline"],
                       cwd=root, stdout=log, stderr=subprocess.STDOUT, check=True)
    return root / "target/debug" / name, sha(source)


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def fixtures(physical):
    job = "observation-01"
    nonce = "a" * 32
    receipt = {"job_id": job, "launch_nonce": nonce, "terminal_publication_protocol": 1,
               "exit_code": 0, "output_complete": True, "output_durable": True}
    facts = [0, 0, 0, 1, 1, 1]

    def envelope(value, **fields):
        return {"job_id": job, "_hia_terminal": {"receipt": value, **fields}}

    def witness(value, raw_bytes=None, **overrides):
        raw = encode(value).encode() if raw_bytes is None else raw_bytes
        return {"job": job, "nonce": nonce, "request_nonce": nonce, "protocol": [1, 1, 1],
                "raw": raw.hex(), "digest": hashlib.sha256(raw).hexdigest(), **overrides}

    def row(label, value, flags=3, stored=job):
        return {"case": label, "raw": value if isinstance(value, str) else encode(value),
                "flags": flags, "job": stored}

    for label in ("running-owner", "terminal-before-witness", "terminal-witness-next-process"):
        observed = (physical / (label + ".native.stdout")).read_text()
        expected = {"running-owner":"running", "terminal-before-witness":"finalizing",
                    "terminal-witness-next-process":"succeeded"}
        yield {**row("physical-" + label, observed), "state": expected[label]}
    legacy = {k: v for k, v in receipt.items() if k != "terminal_publication_protocol"}
    for label, value, flag in (
        ("scalar", "null", 3), ("array", [1, {"exit": None}], 3),
        ("bare-confirmed", {"terminal_publication_confirmed": True}, 3),
        ("bare-false", {"terminal_publication_confirmed": False}, 3),
        ("bare-confirmed-with-witness-disabled", {"terminal_publication_confirmed": True}, 2),
        ("bad-envelope", {"_hia_terminal": None, "job_id": job}, 3),
        ("wrong-job", {**envelope(receipt, confirmed=False, witness=witness(receipt)), "job_id": "wrong"}, 3),
        ("extra-key", {**envelope(receipt, confirmed=False, witness=witness(receipt)), "other": 1}, 3),
        ("raw-must-not-carry-facts", envelope(receipt, confirmed=False, witness=witness(receipt), facts=facts), 3),
        ("old-peer-facts-with-witness", envelope(receipt, confirmed=False, witness=witness(receipt), facts=facts), 1),
        ("old-peer-missing-facts", envelope(receipt, confirmed=False, witness=witness(receipt)), 1),
        ("witness-disabled-legacy-confirmed", envelope(legacy, confirmed=True, facts=facts), 0),
        ("witness-required-no-self-assertion", envelope(legacy, confirmed=True, facts=facts), 3),
        ("legacy-omission", envelope(legacy, confirmed=False, facts=facts), 3),
        ("modern-omission", envelope(receipt, confirmed=False, facts=facts), 3),
        ("protocol-null-is-present", envelope({**legacy, "terminal_publication_protocol": None},
                                              confirmed=False, facts=facts), 3),
        ("non-object-receipt", envelope([], confirmed=False, facts=facts), 3),
        ("invalid-facts-type", envelope(legacy, confirmed=False, facts=[0, 0, 0, 1, 1, False]), 3),
        ("full-u64-fact-reaches-classifier",
         envelope(legacy, confirmed=False, facts=[0, 0, 0, 1, 1, (1 << 64) - 1]), 3),
    ):
        yield row(label, value, flag)
    for i, result in enumerate((
        [0, 0, 0, 0, 0, 0], [1, 1, 1, 1, 1, 1], [0, 1, 1, 1, 1, 1],
        [0, 0, 1, 1, 1, 1], [0, 0, 0, 2, 1, 1], facts,
    )):
        payload = {**legacy, "state": "conflicting", "automatic_retry": True, "job_id": "obsolete",
                   "terminal_publication_confirmed": False, "audit_warning": ["nested", {"state": 4}],
                   "s\x00": "control", 'sta"': "quote", "sta\\": "backslash", "st作": "utf8"}
        yield row("facts-decision-" + str(i), envelope(payload, confirmed=bool(i % 2), facts=result), 0)
    for label, changes in (
        ("protocol", {"protocol": [1, 2, 1]}), ("unknown-version", {"protocol": [1, 1, 3]}),
        ("protocol-over-limit", {"protocol": [1, 1, 4]}), ("protocol-float", {"protocol": [1, 1, 1.0]}),
        ("protocol-extra", {"protocol": [1, 1, 1, 1]}), ("binding-id", {"job": "other"}),
        ("binding-missing-nonce", {"nonce": None}), ("wrong-digest", {"digest": "0" * 64}),
        ("wrong-digest-length", {"digest": "a" * 129}), ("odd-hex", {"raw": "0"}),
        ("uppercase-hex", {"raw": "1A"}), ("bad-hex", {"raw": "gg"}), ("bad-raw-json", {"raw": "5b"}),
        ("escaped-field", {"nonce": "☕\\\u0015\n"}), ("host-field-extra", {"host": "wrong"}),
    ):
        yield row("witness-" + label, envelope(receipt, confirmed=False, witness=witness(receipt, **changes)))
    for label, displayed, raw_value in (
        ("signed-float-zero-equal", {"n": 0.0}, {"n": -0.0}),
        ("typed-zero-distinct", {"n": 0}, {"n": -0.0}),
        ("quoted-zero-distinct", {"n": "0.0"}, {"n": "-0.0"}),
        ("different-raw-receipt", {"made_up": False}, {"made_up": True}),
    ):
        yield row(label, envelope({**receipt, **displayed}, confirmed=False,
                                  witness=witness({**receipt, **raw_value})))
    for size in ((1 << 20), (1 << 20) + 1):
        prefix = encode(receipt).encode()
        raw = prefix + b" " * (size-len(prefix))
        yield row("exact-raw-witness-" + str(size), envelope(receipt, confirmed=False,
                                                           witness=witness(receipt, raw)))


class Native:
    def __init__(self, args):
        build = json.loads((args.native / "CONSTRUCTION.json").read_bytes())
        assert build["status"] == "PASS" and not build["public_route_qualified"]
        raw = args.carrier.read_bytes()
        assert sha(raw) == "5db613471326925e6936e766acb14b39efb10dde623c6012562b61947379798d"
        carrier = types.ModuleType("observation_terminal_qualification_carrier")
        exec(compile(raw, str(args.carrier), "exec"), carrier.__dict__)
        self.manifests = build["components"]
        self.images = {name: carrier.CurrentImage(
            args.native / row["manifest"], manifest_sha256=row["manifest_identity"]["sha256"],
            admission=args.native / "COMPILER_ADMISSION.json",
            admission_sha256=build["compiler_admission"]["sha256"])
            for name, row in self.manifests.items()}
        self.carrier = carrier
        self.work = {name: carrier.Guarded(image.metadata["workspace_capacity"])
                     for name, image in self.images.items()}
        self.large = carrier.Guarded(3 * 1024 * 1024)

    def call(self, role, frame, output=None):
        if output is None:
            output = self.large
        code = self.images[role].call(frame, output, self.work[role])
        used = code if code < 0xffff0000 else 0
        assert used <= output.size, (role, code)
        return code, ctypes.string_at(output.address, used)

    def canonical(self, raw):
        # serde_json_span returns header size (32), not total output size.
        code, head = self.call("value", b"HJSVS002" + pack(1, len(raw)) + raw)
        assert code == 32 and head[:8] == b"HJSVR002", (code, head)
        if word(head, 8):
            return b""
        assert word(head, 24) == 0
        return ctypes.string_at(self.large.address + 32, word(head, 16))

    def classify(self, role, frame, capacity):
        # run_filter limits stdout, not the native image's output arena.
        # The original witness uses that arena to hash the raw receipt.
        code, raw = self.call(role, frame)
        if role == "receipt":
            reply = pack(code) + raw
            assert len(reply) <= capacity
            return {"exit": 0, "output": list(reply)}
        if code >= 0xffff0000:
            return {"exit": 65, "output": []}
        assert len(raw) <= capacity
        return {"exit": 0, "output": list(raw)}

    def project(self, row, canonical):
        phase = 0
        extra = b""
        journal = []
        children = []
        job = row["job"].encode()
        for _ in range(4):
            wire = b"PJTOQ001" + pack(phase, row["flags"], len(job), len(canonical), len(extra), 0)
            code, result = self.call("terminal", wire + job + canonical + extra)
            assert code >= 32 and len(result) == code and result[:8] == b"PJTOR001", (row["case"], code)
            action, size = word(result, 8), word(result, 16)
            assert size == code-32 and word(result, 24) == 0
            body = result[32:]
            journal.append({"action": action, "bytes": size, "sha256": sha(body)})
            if action == 0:
                return {"value": body.decode()}, children, journal
            if action == 5:
                assert not body
                return {"error": "HIA terminal job state unavailable"}, children, journal
            if action == 1:
                phase = 1
                extra = self.canonical(body)
                continue
            assert action in (2, 3, 4), action
            role, capacity = ("receipt", 24) if action == 4 else ("worker", 16)
            children.append((role, sha(body), capacity))
            native = self.classify(role, body, capacity)
            phase = 2 if action == 2 else 3
            extra = bytes(native["output"])
            if action == 4 and len(extra) == 24:
                assert word(extra, 0) == 16
                extra = extra[8:]
        raise AssertionError(("unexpected terminal continuation", row["case"], journal))

    def close(self):
        for image in self.images.values():
            image.close()


def exchange(stdin, value):
    stdin.write(encode(value) + "\n")
    stdin.flush()


def compare(args, native, oracle, cases, error_label):
    records = []
    with (args.output / "oracle.stderr").open("x") as stderr:
        with subprocess.Popen([oracle], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=stderr, encoding="utf-8") as original:
            try:
                for row in cases:
                    exchange(original.stdin, row)
                    canonical = native.canonical(row["raw"].encode())
                    assert canonical == json.loads(original.stdout.readline())["canonical"].encode(), row["case"]
                    seen = []
                    while True:
                        expected = json.loads(original.stdout.readline())
                        if "child" not in expected:
                            break
                        role, request, capacity = expected["child"], bytes(expected["request"]), expected["capacity"]
                        seen.append((role, sha(request), capacity))
                        exchange(original.stdin, native.classify(role, request, capacity))
                    actual, calls, journal = native.project(row, canonical)
                    if "error" in expected:
                        assert expected["error"].startswith(error_label), expected
                        assert actual == {"error": error_label}, (row["case"], actual)
                    else:
                        assert actual == expected, (row["case"], actual, expected)
                    assert calls == seen, (row["case"], calls, seen)
                    if "state" in row:
                        assert json.loads(actual["value"])["state"] == row["state"], row["case"]
                    records.append({"case": row["case"], "source_sha256": sha(row["raw"].encode()),
                                    "public_value": actual, "child_frames": calls, "native_phases": journal})
                exchange(original.stdin, None)
                assert original.wait(timeout=10) == 0
            finally:
                if original.poll() is None:
                    original.terminate()
                    original.wait(timeout=10)
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "physical", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    native = Native(args)
    try:
        executable, source = build_oracle(args.runtime, args.output)
        results = compare(args, native, executable, fixtures(args.physical),
                          "HIA terminal job state unavailable")
    finally:
        native.close()
    report = {"status": "PASS", "cases": results, "rust_oracle_source_sha256": source,
              "rust_oracle_binary_sha256": sha(executable.read_bytes()),
              "fresh_native_construction": native.manifests,
              "public_route_qualified": False, "lifecycle_projection_qualified": False}
    (args.output / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(results)} exact native terminal and Rust policy paths")


if __name__ == "__main__":
    main()
