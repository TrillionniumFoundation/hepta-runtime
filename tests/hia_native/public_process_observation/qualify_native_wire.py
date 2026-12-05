#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the private HIA observation envelope against locked original Rust."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import subprocess
from types import ModuleType

from qualify_binding import exact_item, pack, sha, word
from qualify_terminal import build_rust_oracle, exchange


MAX = (1 << 64) - 1
INVALID, SHORT = 0xffffffff, 0xfffffffe
CARRIER_PIN = "cc5ee3cae25c8d9f8bc29be7293d70a2ff3a8edaafece98b50ba528a656b81c1"
STATUS_FACTS = (
    "hia_status_snapshot", "hia_status_terminal_facts", "hia_status_terminal_witness",
    "hia_status_native_receipt", "hia_status_lifecycle_facts", "hia_status_lifecycle_owner",
)
RUST = r'''
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{io::Write, sync::Arc};

struct NativeJobPin { executable: String, sha256: String }
struct Entries { entry: NativeJobPin, submit: NativeJobPin, observation: NativeJobPin, cancel: NativeJobPin }
impl Entries {
    fn roles(&self) -> [(&'static str, &NativeJobPin); 4] {
        [("entry", &self.entry), ("submit", &self.submit), ("hia-job-observation", &self.observation), ("cancel", &self.cancel)]
    }
}
struct HostConfig { native_jobs: Option<Entries> }
struct AdmittedNativeJobs;

// Local test boundary: this oracle borrows an admitted span. It does not
// certify the release loader, install a role, or start SSH.
thread_local! { static IMAGE: std::cell::RefCell<Arc<[u8]>> = std::cell::RefCell::new(Arc::from([])); }
fn artifact(_name: &str, _expected: &str) -> Result<Arc<[u8]>> {
    Ok(IMAGE.with_borrow(Clone::clone))
}
fn admit(_host: &HostConfig) -> Result<Option<AdmittedNativeJobs>> { Ok(Some(AdmittedNativeJobs)) }
fn submit_payload(_request: &Value, _entries: &Entries) -> Result<Vec<u8>> { unreachable!() }
fn cancel_payload(_request: &Value) -> Result<Vec<u8>> { unreachable!() }

fn original(row: &Value, image: &[u8], body: &[u8]) -> Result<Value> {
    let pin = || NativeJobPin {
        executable: row["entry"].as_str().unwrap().into(),
        sha256: row["pin"].as_str().unwrap().into(),
    };
    let host = HostConfig { native_jobs: Some(Entries {
        entry: pin(), submit: pin(), observation: pin(), cancel: pin(),
    }) };
    let operation = if row["status"] == true { NativeJobOperation::Status(&row["request"]) }
                    else { NativeJobOperation::Read(&row["request"]) };
    let prepared = prepare(&host, operation)?;
    if row["pooled"] == true { prepared.input.validate_observation(&prepared.command)?; }
    let wire = prepared.input.wire()?;
    assert_eq!(&wire[96..96+image.len()],image);
    assert_eq!(&wire[96+image.len()..],body);
    Ok(json!({"command":prepared.command,"header":hex(&wire[..96])}))
}

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b|format!("{b:02x}")).collect() }

fn main() {
    loop {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).unwrap() == 0 { break; }
        let row: Value = serde_json::from_str(&line).unwrap();
        if row.is_null() { break; }
        let body = observation_payload(&row["request"], row["status"] == true).unwrap();
        let bytes: Arc<[u8]> = vec![0xa5;row["image"].as_u64().unwrap() as usize].into();
        IMAGE.set(bytes.clone());
        let value = original(&row, &bytes, &body).unwrap_or_else(|err| json!({"error":err.to_string()}));
        let mut stdout = std::io::stdout().lock();
        serde_json::to_writer(&mut stdout, &json!({"body":hex(&body),"value":value})).unwrap();
        stdout.write_all(b"\n").unwrap();
        stdout.flush().unwrap();
    }
}
'''


def oracle(runtime, output):
    original = (runtime / "src/mcp/runtime/native_jobs.rs").read_text()
    ssh = (runtime / "src/mcp/runtime/ssh.rs").read_text()
    pieces = [exact_item(original, name).replace("pub(super) ", "").replace("super::ssh::", "")
              for name in ("pub(super) enum NativeJobOperation", "pub(super) struct PreparedNativeJob",
                           "pub(super) struct NativeJobInput", "pub(super) fn prepare(", "fn string<",
                           "fn integer(", "fn binding(", "fn words(", "fn observation_payload(")]
    methods = [exact_item(original, f"pub(super) fn {name}(", "\n\t}").replace("pub(super) ", "")
               for name in ("wire", "validate_observation")]
    source = "\n".join((RUST, *pieces, "impl NativeJobInput {", *methods, "}",
                        exact_item(ssh, "pub fn shell_quote("))).encode()
    return build_rust_oracle(runtime, output, source, "original-process-observation-native-wire")


def row(case, *, status=False, pooled=False, image=700349, entry="/installed/hia-job-entry", pin="ab" * 32,
        **fields):
    request = {"job_dir":"/state/jobs/owned-01", "job_id":"owned-01", "unit":"unit", "request_digest":"ab" * 32}
    if status:
        request.update(wait_seconds=0, **dict.fromkeys(STATUS_FACTS, True))
    else:
        request.update(stdout_offset=0, stderr_offset=0, limit=16384)
    return {"case":case,"request":request | fields,"status":status,"pooled":pooled,
            "image":image,"entry":entry,"pin":pin}


def fixtures():
    paths = ("/installed/hia-job-entry", "/with spaces/hia-job-entry", "/one'quote/hia-job-entry",
             "/☕/é'$d/hia-job-entry", "/" + "'"*4078 + "/hia-job-entry")
    for pooled in (False, True):
        for status in (False, True):
            for path_index, path in enumerate(paths):
                for extent in (63,64,65,700349,4194303,4194304,4194305):
                    yield row(f"prepared-{pooled}-{status}-{path_index}-{extent}", status=status,
                              pooled=pooled, entry=path, image=extent, unit="unit-é")
            for delta in (-2,-1,0,1,2):
                for path_index, path in enumerate(paths):
                    command = len(path.encode()) + path.count("'")*4 + 2
                    size = 65536 - 96 - command - (80 + 8 + 4 + 64)
                    yield row(f"pool-edge-{pooled}-{status}-{path_index}-{delta}", status=status,
                              pooled=pooled, entry=path, job_dir="/"+"a"*(size+delta-1))
        for limit in (0,1,16383,16384):
            for a, b in ((0,MAX),(MAX,MAX),(788,897),(MAX,0)):
                yield row(f"cursors-{pooled}-{limit}-{a}-{b}", pooled=pooled,
                          stdout_offset=a, stderr_offset=b, limit=limit)
    yield row("image-refusal-before-pool-limit", pooled=True, image=63, job_dir="/"+"a"*65375)


def frame(fixture, body):
    entry = fixture["entry"].encode()
    return (b"PJNEQ001" + pack(int(fixture["pooled"]),len(entry),fixture["image"],len(body),0,0,0)
            + fixture["pin"].encode() + entry + body)


def original_reply(proc, fixture):
    exchange(proc.stdin, fixture)
    return json.loads(proc.stdout.readline())


def compare(actual, expected, body):
    assert actual[:8] == b"PJNER001"
    status, command, head, extent, diagnostic = (word(actual,i) for i in (8,16,24,32,40))
    if "error" in expected:
        assert (status,command,head,extent) == (1,0,0,len(actual)-48)
        assert diagnostic in (1,2)
        assert actual[48:].decode() == expected["error"]
        return None
    assert (status,head,extent,diagnostic) == (0,96,len(body),0)
    assert 144 + command == len(actual)
    assert actual[48:144] == bytes.fromhex(expected["header"])
    assert actual[144:].decode() == expected["command"]
    return actual[48:144]


class Native:
    def __init__(self, path, carrier_path):
        build = json.loads((path / "CONSTRUCTION.json").read_bytes())
        assert build["status"] == "PASS" and not build["public_route_qualified"]
        raw = carrier_path.read_bytes()
        assert sha(raw) == CARRIER_PIN
        carrier = ModuleType("declared_compiler_private_wire_qualification")
        exec(compile(raw,str(carrier_path),"exec"),carrier.__dict__)
        self.carrier = carrier
        self.image = carrier.CurrentImage(path / build["manifest"], manifest_sha256=build["manifest_identity"]["sha256"],
            admission=path / "COMPILER_ADMISSION.json", admission_sha256=build["compiler_admission"]["sha256"])
        self.work = carrier.Guarded(1)

    def call(self, wire, capacity=21000):
        output = self.carrier.Guarded(capacity)
        ctypes.memset(output.address,0xa5,capacity)
        code = self.image.call(wire,output,self.work)
        count = code if code < 0xffff0000 else 0
        assert count <= capacity
        assert ctypes.string_at(output.address+count,capacity-count) == b"\xa5"*(capacity-count)
        return code, ctypes.string_at(output.address,count)


def physical(peers, output, proc, native):
    build = json.loads((peers / "CONSTRUCTION.json").read_bytes())
    assert build["status"] == "PASS" and build["actual_original_native_packers"]
    assert build["compiler"]["commit"] == "6056b159a3a9201017976f9f2d6b37910c72ac51"
    entry, image = (peers / name for name in ("hia-job-entry", "hia-job-observation"))
    raw = image.read_bytes()
    for binary in (entry,image):
        assert sha(binary.read_bytes()) == build["products"][binary.name]["sha256"]
    installed = output / "fixture's entry"
    installed.mkdir()
    quoted_entry = installed / entry.name
    os.link(entry, quoted_entry)
    private = output / "state" / "jobs" / "owned-01"
    private.mkdir(parents=True)
    (private / "request.json").write_text(json.dumps({"job_id":"owned-01","job_dir":str(private),"unit":"unit",
        "request_digest":"ab"*32,"launch_nonce":"1"*32,"terminal_publication_protocol":1}))
    (private / "launch.json").write_text('{"backend":"detached","unit":"unit"}')
    (private / "stdout.log").write_bytes(b"abcd\nefgh\n")
    (private / "stderr.log").write_bytes(b"01234567")
    cases = []
    for status in (False, True):
        fixture = row(f"physical-{status}", status=status, pooled=True, image=len(raw), pin=sha(raw),
                      entry=str(quoted_entry), job_dir=str(private))
        if not status:
            fixture["request"].update(stdout_offset=5, stderr_offset=2, limit=4)
        expected = original_reply(proc,fixture)
        body = bytes.fromhex(expected["body"])
        _, planned = native.call(frame(fixture,body))
        header = compare(planned,expected["value"],body)
        wire = header + raw + body
        deadline = 10 if status else 15
        environ = {"PATH":"", "LC_ALL":"C"}
        command = planned[144:].decode()
        child = subprocess.run(["/bin/sh", "-c", "exec " + command],input=wire,capture_output=True,
                               env=environ,timeout=deadline)
        direct = subprocess.run([image],input=body,capture_output=True,env=environ,timeout=deadline)
        for kind, result in (("entry", child), ("direct", direct)):
            (output / f"physical-{status}-{kind}.stdout").write_bytes(result.stdout)
            (output / f"physical-{status}-{kind}.stderr").write_bytes(result.stderr)
            (output / f"physical-{status}-{kind}.exit").write_text(str(result.returncode)+"\n")
        assert (child.returncode,child.stdout,child.stderr) == (0,direct.stdout,b""), status
        assert direct.returncode == 0 and not direct.stderr, status
        response = json.loads(child.stdout)
        assert response["job_id"] == "owned-01"
        if status:
            assert response["state"] == "owner_unknown"
            assert response["status_authoritative"] is False and response["automatic_retry"] is False
        else:
            for stream, offset, data in (("stdout",5,b"efgh"),("stderr",2,b"2345")):
                result = response[stream]
                assert (result["offset"],result["next_offset"],result["eof"],result["bytes_hex"]) == (
                    offset,offset+len(data),False,data.hex())
        cases.append({"status_snapshot":status,"wire_bytes":len(wire),"wire_sha256":sha(wire),
                      "stdout_sha256":sha(child.stdout),"deadline_seconds":deadline,"exit":child.returncode})
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "physical-peers", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    executable, source_sha = oracle(args.runtime,args.output)
    native = Native(args.native,args.carrier)
    cases = []
    try:
        with subprocess.Popen([executable],stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            for fixture in fixtures():
                expected = original_reply(proc,fixture)
                body = bytes.fromhex(expected["body"])
                source = frame(fixture,body)
                _, actual = native.call(source)
                compare(actual,expected["value"],body)
                cases.append({"case":fixture["case"],"request_sha256":sha(source),"result_sha256":sha(actual),
                              "error":expected["value"].get("error")})
            fixture = row("private-controls")
            expected = original_reply(proc,fixture)
            source = frame(fixture,bytes.fromhex(expected["body"]))
            _, valid = native.call(source)
            assert native.call(source,len(valid)-1)[0] == SHORT
            assert native.call(source,len(valid)) == (len(valid),valid)
            at = 128 + len(fixture["entry"].encode())
            controls = []
            for offset, raw in ((0,b"Q"),(8,pack(2)),(16,pack(MAX)),(32,pack(0)),(56,pack(1)),
                                (64,b"A"),(128,b"\x80"),(129,b"\0"),(at,b"Q"),(at+8,pack(2)),
                                (at+32,pack(16385)),(at+40,pack(MAX)),(at+72,pack(4)),(at+80,b"\0")):
                corrupt = source[:offset]+raw+source[offset+len(raw):]
                assert native.call(corrupt)[0] == INVALID
                controls.append(offset)
            for corrupt in (source[:-1],source+b"\0"):
                assert native.call(corrupt)[0] == INVALID
            probes = physical(args.physical_peers,args.output,proc,native)
            proc.stdin.write("null\n")
            proc.stdin.flush()
            assert proc.wait(timeout=10) == 0
    finally:
        native.image.close()
    report = {"status":"PASS","rust_cases":len(cases),"cases":cases,"native_frame_controls":len(controls)+4,
              "rust_source_sha256":source_sha,"physical_peers":probes,"public_route_qualified":False}
    (args.output / "RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(f"PASS: {len(cases)} Rust comparisons, {len(controls)+4} frame controls, {len(probes)} physical peers")


if __name__ == "__main__":
    os.umask(0o077)
    main()
