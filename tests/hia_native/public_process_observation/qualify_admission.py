#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare HIA admission and preparation order with pinned original Rust."""

import argparse
import copy
import fcntl
import json
import os
from pathlib import Path
import subprocess

from qualify_binding import exact_item, pack, sha, word
from qualify_native_wire import INVALID, SHORT, Native, original_reply
from qualify_terminal import build_rust_oracle


FIELDS = ("entry", "submit", "observation", "cancel", "launcher")
ROLES = ("hia-job-entry", "hia-job-submit", "hia-job-observation", "hia-job-cancel", "hia-job-launch")
MAX = (1 << 64) - 1
RUST = r'''
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{cell::RefCell, io::Write, path::Path, sync::Arc};

struct NativeJobPin { executable: String, sha256: String }
struct NativeJobEntries {
    entry: NativeJobPin, submit: NativeJobPin, observation: NativeJobPin,
    cancel: NativeJobPin, launcher: NativeJobPin,
}
#[derive(PartialEq, Eq)]
enum Platform { Linux, Macos }
struct HostConfig { platform: Platform, native_jobs: Option<NativeJobEntries> }
struct AdmittedNativeJobs { _private: () }
thread_local! {
    static FIXTURE: RefCell<Value> = const { RefCell::new(Value::Null) };
    static EVENTS: RefCell<Vec<Value>> = const { RefCell::new(Vec::new()) };
}

fn log(action: &str, role: &str) {
    EVENTS.with_borrow_mut(|events| events.push(json!([action,role])));
}

// Only the configured and installed inputs and the physical capture outcome
// are supplied by fixtures. The original consumer decides order, not these
// test boundary functions.
mod mcp {
    pub(crate) mod hia_controller_release {
        pub(crate) fn has_native_job_transport() -> bool {
            crate::log("release", "");
            crate::FIXTURE.with_borrow(|row| row["v26"] == true)
        }
        pub(crate) fn native_job_artifact_sha256(role: &str) -> anyhow::Result<String> {
            crate::log("pin", role);
            crate::FIXTURE.with_borrow(|row| match row["installed"][role].as_str() {
                Some(pin) => Ok(pin.into()),
                None => anyhow::bail!("unlisted native job artifact role"),
            })
        }
        pub(crate) fn native_job_artifact(role: &str, expected: &str) -> anyhow::Result<std::sync::Arc<[u8]>> {
            crate::log("capture", role);
            crate::FIXTURE.with_borrow(|row| {
                assert_eq!(row["installed"][role].as_str().unwrap(), expected);
                if let Some(error) = row["capture_errors"][role].as_str() {
                    anyhow::bail!("{error}");
                }
                Ok(std::sync::Arc::from([1,2,3]))
            })
        }
    }
}

fn original(row: &Value) -> Result<bool> {
    let make = |name| {
        let pin = &row["configured"][name];
        NativeJobPin { executable: pin["path"].as_str().unwrap().into(),
                       sha256: pin["pin"].as_str().unwrap().into() }
    };
    let host = HostConfig {
        platform: if row["linux"] == true { Platform::Linux } else { Platform::Macos },
        native_jobs: (!row["configured"].is_null()).then(|| NativeJobEntries {
            entry: make("entry"), submit: make("submit"), observation: make("observation"),
            cancel: make("cancel"), launcher: make("launcher"),
        }),
    };
    if row["prepare"] == true {
        prepare_prefix(&host)?;
        return Ok(true);
    }
    Ok(admit(&host)?.is_some())
}

fn main() {
    loop {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).unwrap() == 0 { break; }
        let input: Value = serde_json::from_str(&line).unwrap();
        if input.is_null() { break; }
        FIXTURE.set(input.clone());
        let outcome = original(&input).map(|admitted| json!({"admitted":admitted}))
            .unwrap_or_else(|error| json!({"error":error.to_string()}));
        let events = EVENTS.take();
        let mut output = std::io::stdout().lock();
        serde_json::to_writer(&mut output, &json!({"outcome":outcome,"events":events})).unwrap();
        output.write_all(b"\n").unwrap();
        output.flush().unwrap();
    }
}
'''


def oracle(runtime, output):
    jobs = (runtime / "src/mcp/runtime/native_jobs.rs").read_text()
    config = (runtime / "src/mcp/runtime/config.rs").read_text()
    parts = [exact_item(jobs, key).replace("pub(super) ", "") for key in (
        "pub(super) fn admit(", "fn require_native_transport() -> Result<()> {\n\tensure!(",
        "fn artifact_pin(name: &str)", "fn artifact(name: &str, expected: &str)")]
    start = exact_item(jobs, "pub(super) fn prepare(")
    _, block = start.split("-> Result<PreparedNativeJob> {", 1)
    capture_prefix, suffix = block.split("\n\tlet (kind, role, pin, payload) =", 1)
    assert '"hia-job-observation"' in suffix
    before_payload = "fn prepare_prefix(host: &HostConfig) -> Result<()> {" + capture_prefix + "\n\tOk(())\n}"
    entries = exact_item(config, "impl NativeJobEntries {").replace("pub(super) ", "")
    return build_rust_oracle(runtime, output, "\n".join((RUST, entries,
                             *parts, before_payload)).encode(), "original-process-observation-release-admission")


def fixture(case, *, prepare=False, linux=True, v26=True):
    configured = {field:{"path":f"/private/É '{index}/{role}","pin":f"{index:02x}"*32}
                  for index,(field,role) in enumerate(zip(FIELDS,ROLES,strict=True),1)}
    return {"case":case,"linux":linux,"v26":v26,"prepare":prepare,"configured":configured,
            "installed":dict(zip(ROLES,(item["pin"] for item in configured.values()),strict=True)),"capture_errors":{}}


def cases():
    for prepare in (False,True):
        for linux in (False,True):
            for v26 in (False,True):
                row = fixture(f"platform-and-release-{prepare}-{linux}-{v26}",prepare=prepare,linux=linux,v26=v26)
                yield row
                yield {**row,"case":"legacy-"+row["case"],"configured":None}
        for field, role in zip(FIELDS,ROLES,strict=True):
            base = fixture(f"role-{field}-{prepare}",prepare=prepare)
            for kind, root in (("relative","foo"),("root",""),("empty-slash","/foo/"),
                               ("dot","/foo/."),("parent","/foo/.."),("c0","/a\x1f"),
                               ("del","/a\x7f"),("c1","/a\x9f"),("wide-ok","/a\xa0"),
                               ("size-exact","/"+"x"*(4094-len(role))),
                               ("size-plus","/"+"x"*(4095-len(role)))):
                row = copy.deepcopy(base)
                row["case"] += "-"+kind
                row["configured"][field]["path"] = "/" if kind=="root" else root+"/"+role
                yield row
            for kind, extra in (("basename",".bak"),("trailing","/")):
                row=copy.deepcopy(base)
                row["case"] += "-"+kind
                row["configured"][field]["path"] += extra
                yield row
            for field_digest in ("", "a"*63,"a"*65,"a"*63+"A","0"*63+"g"):
                row=copy.deepcopy(base)
                row["case"] += f"-configured-digest-{len(field_digest)}-{field_digest[-1:]}"
                row["configured"][field]["pin"] = field_digest
                yield row
            for value in (None,"d" * 64):
                row=copy.deepcopy(base)
                row["case"] += "-installed-missing" if value is None else "-installed-mismatch"
                row["installed"][role]=value
                yield row
            row=copy.deepcopy(base)
            row["case"] += "-capture-refusal"
            row["capture_errors"][role] = "native job image has not retained all immutability seals"
            yield row
        row=fixture(f"error-order-host-platform-{prepare}",prepare=prepare,linux=False,v26=False)
        row["configured"][FIELDS[-1]]["path"]="relative"
        yield row
        row=fixture(f"error-order-config-before-release-{prepare}",prepare=prepare,v26=False)
        row["configured"][FIELDS[2]]["pin"]="bad"
        yield row
        row=fixture(f"error-order-all-pins-before-capture-{prepare}",prepare=prepare)
        row["capture_errors"][ROLES[0]]="sealed native job image identity changed"
        row["installed"][ROLES[-1]]="f"*64
        yield row


def profile(row):
    configured = row["configured"]
    platform = int(not row["linux"])
    if configured is None:
        return b"PJBNP001" + pack(1,platform,0)
    fields = tuple(configured[field][kind].encode() for field in FIELDS for kind in ("path","pin"))
    return b"PJBNP001" + pack(2,platform,sum(map(len,fields)),*map(len,fields)) + b"".join(fields)


def request(row, capsule, phase=0, reply=b""):
    return b"PJNAQ001" + pack(row["prepare"],phase,len(capsule),len(reply),0) + capsule + reply


def child(action, role, data=b"", *, error=False):
    return b"PJNRR001" + pack(error,action,role,len(data)) + data


def drive(native, row, physical=None):
    capsule=profile(row)
    reply=b""
    events=[]
    raw_frames=[]
    for phase in range(12):
        wire=request(row,capsule,phase,reply)
        count,value=native.call(wire)
        assert 48 <= count < 0xffff0000 and value[:8] == b"PJNAR001", (row["case"],phase,count)
        action,role,size,diagnostic,reserved=(word(value,i) for i in (8,16,24,32,40))
        assert reserved==0 and size==count-48
        raw_frames.append({"input_sha256":sha(wire),"output_sha256":sha(value)})
        if action in (0,4):
            assert (role,size,diagnostic)==(0,0,0)
            return {"outcome":{"admitted":action==4},"events":events},raw_frames
        if action==5:
            assert role==0 and diagnostic!=0
            return {"outcome":{"error":value[48:].decode()},"events":events},raw_frames
        assert diagnostic==0 and role<len(ROLES)
        if action==1:
            assert role==0 and size==0
            events.append(["release",""])
            reply=child(action,role,pack(row["v26"]))
        elif action==2:
            assert size==0
            name=ROLES[role]
            events.append(["pin",name])
            pin=row["installed"][name]
            reply=child(action,role,pin.encode() if pin is not None else b"unlisted native job artifact role",
                        error=pin is None)
        else:
            assert action==3 and size==64
            name=ROLES[role]
            events.append(["capture",name])
            assert row["configured"][FIELDS[role]]["pin"].encode()==value[48:]
            if physical is not None:
                error=physical(role,value[48:].decode())
            else:
                error=row["capture_errors"].get(name)
            reply=child(action,role,error.encode() if error else b"",error=bool(error))
    raise AssertionError((row["case"],events))


def frame_controls(native):
    row=fixture("control",prepare=True)
    capsule=profile(row)
    valid=request(row,capsule)
    probes={
        "trailing":valid+b"x", "truncated":valid[:-1],
        "skip-release":request(row,capsule,2), "unowned-phases":request({**row,"prepare":False},capsule,7,child(3,0)),
        "probe-role":request(row,capsule,1,child(1,1,pack(1))),
        "pin-role":request(row,capsule,3,child(2,0,b"f"*64)),
        "pin-short":request(row,capsule,2,child(2,0,b"f"*63)),
        "pin-bad-hex":request(row,capsule,2,child(2,0,b"F"*64)),
        "capture-as-pin":request(row,capsule,5,child(3,3)),
        "capture-with-body":request(row,capsule,7,child(3,0,b"a")),
        "invalid-error-utf8":request(row,capsule,9,child(3,2,b"\xff",error=True)),
        "missing-host-is-not-legacy":request(row,b"PJBNP001"+pack(0,0,0)),
        "bad-role-length":request(row,capsule[:32]+pack(MAX)+capsule[40:]),
        "bad-platform":request(row,capsule[:16]+pack(2)+capsule[24:]),
    }
    results=[]
    for label,wire in probes.items():
        assert native.call(wire)[0]==INVALID,label
        results.append({"case":label,"code":INVALID})
    for label,wire,limit in (("header-short",valid,47),
                             ("capture-short",request(row,capsule,6,child(2,4,row["installed"][ROLES[4]].encode())),111),
                             ("error-short",request({**row,"linux":False},profile({**row,"linux":False})),48)):
        assert native.call(wire,capacity=limit)[0]==SHORT,label
        results.append({"case":label,"code":SHORT})
    return results


def physical_controls(native):
    seals=fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    before=set(os.listdir("/proc/self/fd"))
    rows=[]
    for fault in (None,4):
        row=fixture(f"fixture-sealed-{fault}",prepare=True)
        images=[]
        def capture(index,expected):
            fd=images[index]
            if fcntl.fcntl(fd,fcntl.F_GET_SEALS)&seals!=seals:
                return "native job image has not retained all immutability seals"
            assert sha(os.pread(fd,os.fstat(fd).st_size,0))==expected
            return None

        try:
            for index,name in enumerate(ROLES):
                fd=os.memfd_create(name,os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                images.append(fd)
                data=(name+"-qualification-fixture").encode()
                assert os.write(fd,data)==len(data)
                if index!=fault:
                    fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals)
                pin=sha(data)
                row["installed"][name]=pin
                row["configured"][FIELDS[index]]["pin"]=pin
            result,frames=drive(native,row,physical=capture)
        finally:
            for fd in images:
                os.close(fd)
        expected=({"admitted":True} if fault is None
                  else {"error":"native job image has not retained all immutability seals"})
        assert result["outcome"]==expected
        assert result["events"][-5:]==[["capture",name] for name in ROLES]
        assert set(os.listdir("/proc/self/fd"))==before
        rows.append({"case":row["case"],**result,"frames":frames})
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ("runtime","native","carrier","output"):
        parser.add_argument("--"+arg,type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir()
    program,pin=oracle(args.runtime,args.output)
    native=Native(args.native,args.carrier)
    native.work=native.carrier.Guarded(40)
    rows=[]
    try:
        with subprocess.Popen([program],stdin=subprocess.PIPE,stdout=subprocess.PIPE,encoding="utf-8") as original:
            for row in cases():
                reference=original_reply(original,row)
                actual,frames=drive(native,row)
                assert actual==reference,(row["case"],actual,reference)
                rows.append({"case":row["case"],**actual,"frames":frames})
            original.stdin.write("null\n")
            original.stdin.flush()
            assert original.wait(timeout=10)==0
        controls=frame_controls(native)
        physical=physical_controls(native)
    finally:
        native.image.close()
    report={"status":"PASS","rust_source_sha256":pin,"rust_cases":rows,"private_controls":controls,
            "local_memfd_fixture_controls":physical,"installed_release_qualified":False,"public_route_qualified":False}
    (args.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(f"PASS: {len(rows)} Rust comparisons, {len(controls)} frame controls and {len(physical)} sealed FD fixtures")


if __name__=="__main__":
    os.umask(0o077)
    main()
