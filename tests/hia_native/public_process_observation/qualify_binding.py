#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare fresh HIA params, record and binding images with retained Rust slices.

The Rust oracle intercepts only job record loading and host map selection.
SSH, file races, audit publication and real public registration are not tested
by this component fixture.
"""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tomllib
import types


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def pack(*words):
    return struct.pack("<" + "Q" * len(words), *words)


def word(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact_item(text, first, last="\n}"):
    if text.count(first) != 1:
        raise ValueError("original Rust item anchor differs: " + first)
    start = text.index(first)
    return text[start:text.index(last, start) + len(last)]


ORACLE_DRIVER = r'''
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

struct RuntimeConfig { hosts: std::collections::BTreeMap<String, HostConfig> }
#[derive(Deserialize)]
struct HostConfig {
    name: String, ssh_target: String, remote_state_dir: String,
    execution_mode: ExecutionMode, native: bool,
}
thread_local! {
    static INPUT: std::cell::RefCell<Value> = const { std::cell::RefCell::new(Value::Null) };
}
fn runtime_config() -> Result<&'static RuntimeConfig> {
    let host: Option<HostConfig> = INPUT.with_borrow(|input| serde_json::from_value(input["profile"].clone()))?;
    let hosts = host.into_iter().map(|host| (host.name.clone(), host)).collect();
    Ok(Box::leak(Box::new(RuntimeConfig { hosts })))
}
fn jobs_dir() -> Result<std::path::PathBuf> {
    Ok(std::path::PathBuf::from("/fixture/jobs"))
}
fn load_record(id: &str) -> Result<JobRecord> {
    record_path(id)?;
    INPUT.with_borrow(|input| Ok(serde_json::from_value(input["record"].clone())?))
}

fn original() -> Result<Value> {
    let row = INPUT.with_borrow(Clone::clone);
    let tool = row["kind"].as_u64().unwrap();
    let params = &row["params"];
    let reference = ProcessRefParams {
        host: params["host"].as_str().unwrap().to_owned(),
        job_id: params["job_id"].as_str().unwrap().to_owned(),
    };
    if row["stage"] == "filename" {
        let path = record_path(&reference.job_id)?;
        return Ok(json!({"plan":1,"body":path.file_name().unwrap().to_str().unwrap(),"seconds":0}));
    }
    if row["stage"] == "lookup" {
        let record = load_record(&reference.job_id)?;
        return Ok(json!({"plan":2,"body":record.host,"seconds":0}));
    }
    let record = check_ref(&reference)?;
    let config = runtime_config()?;
    let host = config.host(&record.host)?;
    let pooled = row["pooled"].as_bool().unwrap();
    // Call the unchanged original predicates and native payload encoder. The
    // following branches stand in for the transport calls, rather than opening
    // a fake connection or claiming to exercise the public async route.
    if record.system_jobctl {
        if host.native {
            if tool == 1 {
                bail!("native-only job profile does not admit legacy system jobctl reads; no fallback");
            }
            if pooled {
                bail!("native-only job profile does not admit legacy system jobctl observations; no fallback");
            }
            bail!("native-only job profile does not admit legacy system jobctl status; no fallback");
        }
        return Ok(json!({"plan":4,"body":"","seconds":20}));
    }
    if pooled {
        let digest = record.request_digest.as_deref()
            .context("legacy job has no full observation binding")?;
        let fields = [&record.id, &record.remote_job_dir, &record.unit, digest];
        if fields.iter().map(|s| s.len()).sum::<usize>() > 65_536 {
            bail!("observation_pool_payload_unsupported: original observation fields exceed64KiB; no fallback");
        }
    }
    let seconds = if tool == 1 { 15 } else { 10 };
    if !host.native {
        return Ok(json!({"plan":5,"body":"","seconds":seconds}));
    }
    let mut request = if tool == 2 {
        operator_status_request(&record, 0, true, true, true, true)
    } else {
        json!({"job_id":record.id, "job_dir":record.remote_job_dir,
            "request_digest":record.request_digest, "unit":record.unit,
            "stdout_offset":params["stdout_offset"].as_u64().unwrap_or(0),
            "stderr_offset":params["stderr_offset"].as_u64().unwrap_or(0),
            "limit":params["limit"].as_u64().unwrap_or(65_536).min(MAX_LOG_READ_BYTES)})
    };
    // Fixed facts for an admitted v26 owner. No trusted configuration is
    // inferred from the caller, and no artifact admission is claimed here.
    if tool == 2 {
        request["hia_status_native_receipt"] = json!(true);
        request["hia_status_lifecycle_owner"] = json!(true);
    }
    let bytes = observation_payload(&request, tool == 2)?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(json!({"plan":3,"hex":hex,"seconds":seconds}))
}
fn main() {
    for line in std::io::stdin().lock().lines() {
        INPUT.with_borrow_mut(|input| *input = serde_json::from_str(&line.unwrap()).unwrap());
        let result = original().unwrap_or_else(|error| json!({"error":error.to_string()}));
        let mut out = std::io::stdout().lock();
        serde_json::to_writer(&mut out, &result).unwrap();
        out.write_all(b"\n").unwrap();
    }
}
'''


def oracle(runtime, output):
    sys.path.insert(0, str(runtime / "authoring/public_process_v1"))
    from author_observation_binding import REFERENCES
    original = {}
    for name, sha256 in REFERENCES.items():
        data = (runtime / name).read_bytes()
        if sha(data) != sha256:
            raise ValueError("original oracle reference differs: " + name)
        original[name] = data.decode()
    jobs = original["src/mcp/runtime/jobs.rs"]
    config = original["src/mcp/runtime/config.rs"]
    native = original["src/mcp/runtime/native_jobs.rs"]
    pieces = [
        exact_item(jobs, "const MAX_LOG_READ_BYTES:", ";"),
        exact_item(jobs, "macro_rules! job_record_schema {", "job_record_schema!(JobRecord, String);"),
        exact_item(jobs, "fn default_launch_state()"),
        exact_item(config, "#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]\n"
                   "#[serde(rename_all = \"snake_case\")]\npub enum ExecutionMode {"),
        exact_item(config, "pub fn valid_name("),
        "impl RuntimeConfig {\n" + exact_item(config, "pub fn host(&self,", "\n\t}") + "\n}",
        exact_item(jobs, "fn record_path("),
        exact_item(jobs, "fn check_ref("),
        exact_item(jobs, "fn check_binding("),
        exact_item(jobs, "fn verify_host_binding("),
        exact_item(jobs, "fn operator_status_request("),
    ]
    pieces += [exact_item(native, start) for start in (
        "fn string<", "fn integer(", "fn binding(", "fn words(", "fn observation_payload(")]
    # The two existing release-flag queries inside operator_status_request are
    # only release admission inputs. Production remains in that release owner.
    stubs = """
mod mcp {
    pub mod hia_request_prepare { pub fn job_terminal_receipt_selected() -> bool { true } }
    pub mod hia_controller_release { pub fn lifecycle_owner_selected() -> bool { true } }
}
struct ProcessRefParams { host: String, job_id: String }
use std::path::PathBuf;
"""
    source = "\n".join((ORACLE_DRIVER, stubs, *pieces)).encode()
    package = output / "oracle"
    (package / "src").mkdir(parents=True)
    (package / "src/main.rs").write_bytes(source)
    original_lock = (runtime / "Cargo.lock").read_text()
    lock = tomllib.loads(original_lock)
    # Preserve the production dependency feature graph as well as its lock.
    # In particular float_roundtrip/raw_value are not optional oracle choices.
    declared = tomllib.loads((runtime / "Cargo.toml").read_text())["dependencies"]
    dependencies = []
    for name in ("anyhow", "serde", "serde_json"):
        version, = (p["version"] for p in lock["package"] if p["name"] == name)
        attrs = f'version = "={version}"'
        spec = declared[name]
        if isinstance(spec, dict):
            attrs += ", features = " + json.dumps(spec.get("features", []))
            if not spec.get("default-features", True):
                attrs += ", default-features = false"
        dependencies.append(f"{name} = {{ {attrs} }}")
    (package / "Cargo.toml").write_text(
        '[package]\nname = "original-process-observation-binding"\nversion = "0.0.0"\nedition = "2024"\n'
        '[dependencies]\n' + "\n".join(dependencies) + "\n")
    (package / "Cargo.lock").write_text(original_lock)
    with (output / "oracle-build.log").open("xb") as log:
        subprocess.run(["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1"], cwd=package,
                       stdout=subprocess.DEVNULL, stderr=log, check=True)
        # The isolated oracle may omit Runtime dependencies, but must not
        # substitute different versions or checksums for the retained graph.
        reduced = tomllib.loads((package / "Cargo.lock").read_text())
        expected = {(p["name"], p["version"], p.get("checksum")) for p in lock["package"]}
        for p in reduced["package"]:
            if "source" in p and (p["name"], p["version"], p.get("checksum")) not in expected:
                raise ValueError("dependency differs from Runtime lock: " + repr(p))
        subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline"], cwd=package,
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    return package / "target/debug/original-process-observation-binding", sha(source)


RECORD = {"id": "job-01", "host": "rog", "ssh_target": "rog-ts", "unit": "unit",
          "remote_job_dir": "/private/jobs/job-01", "executable": "/bin/true", "args": [],
          "env_keys": [], "created_unix_ms": 1796390000000, "request_fingerprint": 0,
          "request_digest": "a" * 64}
PROFILE = {"name": "rog", "ssh_target": "rog-ts", "remote_state_dir": "/private",
           "execution_mode": "isolated", "native": True}
PARAMS = {"host": "rog", "job_id": "job-01"}


def cases():
    for operation in (1, 2):
        def row(name, *, params=None, record=None, profile=None, pooled=False, stage="plan", missing=False):
            return {"case": f"{operation}-{name}", "kind": operation, "stage": stage,
                    "params": PARAMS | (params or {}), "record": RECORD | (record or {}),
                    "profile": None if missing else PROFILE | (profile or {}), "pooled": pooled}
        yield row("valid-filename", stage="filename")
        yield row("allowed-punctuation", params={"job_id": "Az09.@_-"}, stage="filename")
        yield row("max-filename", params={"job_id": "a" * 128}, stage="filename")
        for i, name in enumerate(("", "../job-01", "snow雪", "a" * 129, "a\0b", "a\nb")):
            yield row(f"invalid-filename-{i}", params={"job_id": name}, stage="filename")
        yield row("lookup-stored-host-first", params={"host": "foreign"}, stage="lookup")
        yield row("direct-native")
        yield row("pooled-native", pooled=True)
        yield row("config-trailing-slashes", profile={"remote_state_dir": "/private///"})
        yield row("config-root", profile={"remote_state_dir": "///"}, record={"remote_job_dir": "/jobs/job-01"})
        yield row("unknown-stored-host-before-request-mismatch", params={"host": "foreign"}, missing=True)
        yield row("target-before-mode-and-request-mismatch", params={"host": "foreign"},
                  profile={"ssh_target": "unbound", "execution_mode": "operator"})
        yield row("path-before-mode-and-request-mismatch", params={"host": "foreign"},
                  record={"remote_job_dir": "/elsewhere/jobs/job-01"}, profile={"execution_mode": "operator"})
        yield row("mode-before-request-mismatch", params={"host": "foreign"},
                  profile={"execution_mode": "operator"})
        yield row("foreign-request-host", params={"host": "foreign雪"})
        yield row("legacy-no-digest", record={"request_digest": None}, profile={"native": False})
        yield row("legacy-pooled-no-digest", record={"request_digest": None},
                  profile={"native": False}, pooled=True)
        yield row("native-no-digest", record={"request_digest": None})
        yield row("native-pooled-no-digest", record={"request_digest": None}, pooled=True)
        yield row("native-tombstone-unknown-not-retried", record={"launch_state": "pending"})
        yield row("native-empty-unit", record={"unit": ""})
        yield row("native-nul-digest", record={"request_digest": "a\0b"})
        yield row("system-native-direct-refusal", record={"system_jobctl": True})
        yield row("system-native-pooled-refusal", record={"system_jobctl": True}, pooled=True)
        yield row("system-legacy", record={"system_jobctl": True}, profile={"native": False})
        yield row("legacy-operator", record={"execution_mode": "operator"},
                  profile={"native": False, "execution_mode": "operator"})
        fixed = len("/private/jobs/job-01") + len("job-01") + 64
        for bound in (65_536 - 80, 65_536 - 79, 65_536, 65_537):
            yield row(f"pool-and-control-bounds-{bound}", record={"unit": "s" * (bound - fixed)}, pooled=True)
        if operation == 1:
            for value in (0, 1, 16384, 16385, 2**64 - 1):
                yield row(f"offsets-and-limit-{value}", params={
                    "stdout_offset": value, "stderr_offset": 2**64 - 1 - value, "limit": value})
            yield row("null-offsets", params={"stdout_offset": None, "stderr_offset": None, "limit": None})


def frame(row, params, record):
    if row["stage"] != "plan":
        return b"PJBOQ001" + pack(len(params), len(record), 0) + params + record
    profile = row["profile"]
    name = row["record"]["host"].encode()
    target = profile["ssh_target"].encode() if profile else b""
    root = profile["remote_state_dir"].encode() if profile else b""
    config = b"PJBOP001" + pack(bool(profile and profile["execution_mode"] == "operator"),
        bool(profile and profile["native"]), row["pooled"], len(name), len(target), len(root),
        profile is not None) + name + target + root
    return b"PJBOQ001" + pack(len(params), len(record), len(config)) + params + record + config


def compare(output, modules, original, *, params_magic=b"PJPRQ001"):
    inputs = list(cases())
    batch = b"".join(encode(case) + b"\n" for case in inputs)
    (output / "oracle-input.jsonl").write_bytes(batch)
    run = subprocess.run([original], input=batch, capture_output=True, timeout=30)
    (output / "oracle-output.jsonl").write_bytes(run.stdout)
    (output / "oracle.stderr").write_bytes(run.stderr)
    run.check_returncode()
    checked = []
    for row, reference_line in zip(inputs, run.stdout.splitlines(), strict=True):
        reference = json.loads(reference_line)
        raw = encode(row["params"])
        status, typed, _ = modules["params"].invoke_raw(
            params_magic + pack(len(raw), row["kind"]) + raw,
            output_capacity=4096, workspace_capacity=128 << 10)
        assert status == 256 and word(typed, 8) == 0, row["case"]
        typed = typed[:256 + word(typed, 56) + word(typed, 64)]
        record = b""
        if row["stage"] != "filename":
            raw = encode(row["record"])
            name = row["record"]["id"].encode()
            status, result, _ = modules["record"].invoke_raw(
                b"PJRCQ001" + pack(1, len(name), len(raw), 0, 0, 0, 0) + name + raw,
                output_capacity=256 << 10, workspace_capacity=256 << 10)
            assert status == 512 and word(result, 8) == 0, row["case"]
            record = result[:512 + word(result, 56)]
        wire = frame(row, typed, record)
        status, result, _ = modules["binding"].invoke_raw(wire, output_capacity=128 << 10,
                                                         workspace_capacity=4096)
        assert status == 64 and result[:8] == b"PJBOR001", row["case"]
        body = result[64:64 + word(result, 24)]
        reply = word(result, 8)
        if "error" in reference:
            expected = reference["error"].encode()
            assert reply == 1 and word(result, 16) == 0 and word(result, 32) != 0, row["case"]
        else:
            expected = bytes.fromhex(reference["hex"]) if "hex" in reference else reference["body"].encode()
            assert reply == 0 and word(result, 16) == reference["plan"] and word(result, 32) == 0, row["case"]
            assert word(result, 40) == reference["seconds"], row["case"]
        assert body == expected, (row["case"], body[:256], expected[:256])
        assert result[48:64] == bytes(16)
        checked.append({"case": row["case"], "input_sha256": sha(wire), "body_sha256": sha(body),
                        "original_body_sha256": sha(expected), "bytes": len(body), "status": reply})

        if body:
            status, short, _ = modules["binding"].invoke_raw(wire, output_capacity=64 + len(body) - 1,
                                                            workspace_capacity=4096)
            assert status == 64 and short == b"PJBOR001" + pack(2, 0, len(body), 0, 0, 0, 0) + bytes(len(body) - 1)
        if row["case"] == "1-direct-native":
            direct = wire
    return checked, malformed(modules["binding"], direct)


def malformed(module, direct):
    params_size, record_size, profile_size = struct.unpack_from("<3Q", direct, 8)
    profile_at = 32 + params_size + record_size
    record_at = 32 + params_size
    crossed = bytearray(direct)
    crossed[profile_at + 64:profile_at + 67] = b"mac"
    invalid_flags = bytearray(direct)
    struct.pack_into("<Q", invalid_flags, profile_at + 16, 2)
    invalid_record_span = bytearray(direct)
    struct.pack_into("<Q", invalid_record_span, record_at + 128, record_size + 1)
    cases = {
        "truncated-header": direct[:7],
        "truncated-profile": direct[:-1],
        "overstated-profile": direct[:24] + pack(profile_size + 1) + direct[32:],
        "crossed-config-identity": bytes(crossed),
        "invalid-profile-flag": bytes(invalid_flags),
        "record-span-outside-extent": bytes(invalid_record_span),
    }
    rows = []
    for label, wire in cases.items():
        status, output, _ = module.invoke_raw(wire, output_capacity=1024, workspace_capacity=4096)
        assert status == 0xffffffff and output == bytes(1024), label
        rows.append({"case": label, "input_sha256": sha(wire), "return": status})
    return rows


class Invocation:
    def __init__(self, carrier, image):
        self.carrier = carrier
        self.image = image

    def invoke_raw(self, wire, *, output_capacity, workspace_capacity):
        out = self.carrier.Guarded(output_capacity)
        work = self.carrier.Guarded(workspace_capacity)
        status = self.image.call(wire, out, work)
        return status, ctypes.string_at(out.address, out.size), ctypes.string_at(work.address, work.size)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    a.output.mkdir()
    raw = a.carrier.read_bytes()
    if sha(raw) != "5db613471326925e6936e766acb14b39efb10dde623c6012562b61947379798d":
        raise ValueError("reviewed F863 qualification-only carrier differs")
    carrier = types.ModuleType("process_observation_qualification_carrier")
    exec(compile(raw, str(a.carrier), "exec"), carrier.__dict__)
    construction = json.loads((a.native / "CONSTRUCTION.json").read_bytes())
    assert construction["status"] == "PASS" and not construction["public_route_qualified"]
    admission = a.native / "COMPILER_ADMISSION.json"
    admission_sha256 = construction["compiler_admission_sha256"]
    modules = {
        name: Invocation(carrier, carrier.CurrentImage(
            a.native / row["manifest"], manifest_sha256=row["manifest_identity"]["sha256"],
            admission=admission, admission_sha256=admission_sha256))
        for name, row in construction["components"].items()
    }
    try:
        executable, source_sha = oracle(a.runtime, a.output)
        rows, refusals = compare(a.output, modules, executable)
    finally:
        for module in modules.values():
            module.image.close()
    report = {"status": "PASS", "cases": rows, "private_frame_refusals": refusals,
              "rust_oracle_source_sha256": source_sha,
              "rust_oracle_binary_sha256": sha(executable.read_bytes()),
              "fresh_native_construction": construction["components"], "public_route_qualified": False}
    (a.output / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(rows)} native binding/Rust cases and {len(refusals)} private-frame refusals")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
