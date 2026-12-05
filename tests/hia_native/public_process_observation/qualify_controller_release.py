#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify real startup cell -> HIA admission -> sealed immutable role capture."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import ctypes
import json
import os
from pathlib import Path
import subprocess
from threading import Barrier

import qualify_admission as admission
from qualify_binding import exact_item, pack, sha, word
import qualify_capture as capture
import qualify_controller_role_file as original_role
import qualify_controller_startup as startup
import qualify_startup_carrier as startup_carrier


PTR, SIZE = ctypes.c_void_p, ctypes.c_uint64


class View(ctypes.Structure):
    _fields_ = [("address", PTR), ("size", SIZE), ("epoch", SIZE), ("role", SIZE)]


class Native:
    def __init__(self, images, library, cell):
        self.images, self.library, self.cell = images, library, cell
        create = library.runtime_controller_release_cache_new
        create.argtypes, create.restype = [PTR], PTR
        self.drop = library.runtime_controller_release_cache_free
        self.drop.argtypes, self.drop.restype = [PTR], None
        self.cache = create(ctypes.addressof(cell))
        assert self.cache
        self.run = library.runtime_controller_release_native
        self.run.argtypes = [PTR,PTR,SIZE,SIZE,PTR,PTR,SIZE,PTR,PTR,SIZE,PTR]
        self.run.restype = ctypes.c_uint32
        self.functions = (PTR*4)(*(images[name]._address for name in (
            "controller_release", "capture", "sha256", "errno")))

    def invoke(self, action, role=0, pin=None, capacity=176):
        expected = None if pin is None else ctypes.create_string_buffer(pin.encode(),64)
        output = ctypes.create_string_buffer(capacity)
        ctypes.memset(ctypes.addressof(output),0xA5,capacity)
        view, used = View(), SIZE()
        trace = (SIZE*(64*4))()
        code = self.run(ctypes.addressof(self.functions),self.cache,action,role,
                        None if expected is None else ctypes.addressof(expected),
                        ctypes.addressof(output),capacity,ctypes.addressof(view),
                        ctypes.addressof(trace),64,ctypes.addressof(used))
        assert used.value <= 64
        effects = [list(trace[i*4:i*4+4]) for i in range(used.value)]
        if code in (startup.SHORT,startup.INVALID):
            assert output.raw == b"\xa5"*capacity
            assert not view.address and (view.size,view.epoch,view.role)==(0,0,0)
            return {"boundary":hex(code)}, b"", effects, view
        assert 40 <= code <= capacity, (hex(code),effects)
        raw = output.raw[:code]
        assert raw[:8]==b"PJNRR001" and word(raw,16)==action and word(raw,24)==role
        assert word(raw,32)==len(raw)-40
        if word(raw,8):
            value={"error":raw[40:].decode()}
        elif action==1:
            value={"release":bool(word(raw,40))}
        elif action==2:
            value={"pin":raw[40:].decode()}
        else:
            assert len(raw)==40 and view.size>0 and view.epoch==self.cell.value and view.role==role
            value={"bytes":view.size,"sha256":sha(ctypes.string_at(view.address,view.size))}
            assert readonly(view.address,view.size)
        if action!=3 or "error" in value:
            assert not view.address and (view.size,view.epoch,view.role)==(0,0,0)
        return value,raw,effects,view

    def close(self):
        if self.cache:
            self.drop(self.cache)
            self.cache=None


def readonly(address, size):
    for row in Path("/proc/self/maps").read_text().splitlines():
        bounds,permissions,*_ = row.split()
        lower,upper=(int(value,16) for value in bounds.split("-"))
        if lower<=address<upper:
            return upper>=address+size and permissions.startswith("r--")
    return False


def preparation_parts(runtime, jobs):
    ssh=(runtime/"src/mcp/runtime/ssh.rs").read_text()
    assert sha(ssh.encode())=="4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063"
    pieces=[exact_item(jobs,key).replace("pub(super) ","").replace("super::ssh::","")
            for key in ("pub(super) enum NativeJobOperation","pub(super) struct PreparedNativeJob",
                        "pub(super) struct NativeJobInput","pub(super) fn prepare(",
                        "fn string<","fn integer(","fn binding(","fn words(","fn observation_payload(")]
    methods=[exact_item(jobs,"pub(super) fn "+name+"(","\n\t}").replace("pub(super) ","")
             for name in ("wire","validate_observation")]
    pieces+=["impl NativeJobInput {",*methods,"}",exact_item(ssh,"pub fn shell_quote(")]
    pieces.append(r'''
fn submit_payload(_request:&Value,_entries:&NativeJobEntries)->Result<Vec<u8>> { unreachable!() }
fn cancel_payload(_request:&Value)->Result<Vec<u8>> { unreachable!() }
fn hex(bytes:&[u8])->String { bytes.iter().map(|b|format!("{b:02x}")).collect() }
fn prepared_observation(row:&Value)->Result<Value> {
    let make=|name| {
        let pin=&row["configured"][name];
        NativeJobPin { executable:pin["path"].as_str().unwrap().into(),
                       sha256:pin["pin"].as_str().unwrap().into() }
    };
    let host=HostConfig {
        platform:if row["linux"]==true { Platform::Linux } else { Platform::Macos },
        native_jobs:(!row["configured"].is_null()).then(||NativeJobEntries {
            entry:make("entry"),submit:make("submit"),observation:make("observation"),
            cancel:make("cancel"),launcher:make("launcher"),
        }),
    };
    let request=&row["request"];
    let operation=if row["status"]==true { NativeJobOperation::Status(request) }
                  else { NativeJobOperation::Read(request) };
    let prepared=prepare(&host,operation)?;
    if row["pooled"]==true { prepared.input.validate_observation(&prepared.command)?; }
    let wire=prepared.input.wire()?;
    Ok(json!({"command":prepared.command,"header":hex(&prepared.input.header),
              "payload":hex(&prepared.input.payload),"image_bytes":prepared.input.image.len(),
              "image_sha256":hia_contract::sha256(&prepared.input.image),
              "wire_sha256":hia_contract::sha256(&wire)}))
}
''')
    return pieces


def build_oracle(runtime, output, references, *, preparation=False):
    releases=(runtime/"src/mcp/hia_controller_release.rs").read_text()
    jobs=(runtime/"src/mcp/runtime/native_jobs.rs").read_text()
    config=(runtime/"src/mcp/runtime/config.rs").read_text()
    expected=json.loads((runtime/"authoring/public_process_v1/staged/public_process_observation_admission_v1_composition.json").read_bytes())["original_references"]
    for name,raw in (("src/mcp/runtime/native_jobs.rs",jobs),("src/mcp/runtime/config.rs",config)):
        assert sha(raw.encode())==expected[name]["sha256"]
    start=releases.index("\n\tfn native_job_pin(")
    end=releases.index("\n}\n\nfn native_job_limit",start)
    methods="impl Release {"+releases[start:end]+"\n}\n"
    functions=[exact_item(releases,'#[cfg(target_os = "linux")]\nfn verify_native_image_seals(')]
    functions += [exact_item(releases,"pub(super) fn "+name+"(").replace("pub(super) ","pub(crate) ")
                  for name in ("has_native_job_transport","native_job_artifact_sha256","native_job_artifact")]
    functions.append(exact_item(releases,"pub fn install("))
    definitions=admission.RUST.split("struct NativeJobPin",1)[1].split("thread_local!",1)[0]
    definitions="struct NativeJobPin"+definitions
    parts=[exact_item(jobs,key).replace("pub(super) ","") for key in (
        "pub(super) fn admit(", "fn require_native_transport() -> Result<()> {\n\tensure!(",
        "fn artifact_pin(name: &str)", "fn artifact(name: &str, expected: &str)")]
    prepare=exact_item(jobs,"pub(super) fn prepare(").split("-> Result<PreparedNativeJob> {",1)[1]
    prefix=prepare.split("\n\tlet (kind, role, pin, payload) =",1)[0]
    parts.append("fn prepare_prefix(host: &HostConfig) -> Result<()> {"+prefix+"\n\tOk(())\n}")
    parts.append(exact_item(config,"impl NativeJobEntries {").replace("pub(super) ",""))
    parts.append(exact_item(admission.RUST,"fn original("))
    extra = r'''
use anyhow::bail;
use std::env;
mod mcp {
    pub(crate) mod hia_controller_release {
        pub(crate) use crate::{has_native_job_transport,native_job_artifact_sha256,native_job_artifact};
    }
}
const NAMES: [&str;8] = @NAMES@;
fn observe(input: &Value) -> Result<Value> {
    if input.get("configured").is_some() {
        return original(input).map(|admitted| json!({"admitted":admitted}));
    }
    let role=NAMES[input["role"].as_u64().unwrap() as usize];
    Ok(match input["action"].as_u64().unwrap() {
        1 => json!({"release":has_native_job_transport()}),
        2 => json!({"pin":native_job_artifact_sha256(role)?}),
        3 => {
            let pin=input["expected"].as_str().unwrap();
            let first=native_job_artifact(role,pin)?;
            let second=native_job_artifact(role,pin)?;
            ensure!(Arc::ptr_eq(&first,&second), "original role cache was not shared");
            json!({"bytes":first.len(),"sha256":hia_contract::sha256(&first)})
        },
        _ => anyhow::bail!("invalid qualification action"),
    })
}
fn emit(value: &Value) {
    println!("{value}");
    std::io::stdout().flush().unwrap();
}
fn main() {
    let mut line=String::new();
    io::stdin().read_line(&mut line).unwrap();
    let header: Value=serde_json::from_str(&line).unwrap();
    let result=if let Some(path)=header["manifest"].as_str() {
        install(Path::new(path),header["pin"].as_str().unwrap())
    } else { Ok(()) };
    emit(&result.map(|_|json!({"ready":true})).unwrap_or_else(|e|json!({"error":e.to_string()})));
    loop {
        line.clear();
        if io::stdin().read_line(&mut line).unwrap()==0 { break; }
        let input: Value=serde_json::from_str(&line).unwrap();
        emit(&observe(&input).unwrap_or_else(|e|json!({"error":e.to_string()})));
    }
}
'''
    if preparation:
        parts.extend(preparation_parts(runtime,jobs))
        extra=extra.replace('    if input.get("configured").is_some() {',
                            '    if input["prepare_wire"]==true { return prepared_observation(input); }\n'
                            '    if input.get("configured").is_some() {')
    extra=extra.replace("@NAMES@",json.dumps(capture.NAMES))
    old=original_role.RUST
    try:
        original_role.RUST="\n".join((old.split("\nfn observe(",1)[0],methods,*functions,
                                      definitions,*parts,extra))
        return original_role.oracle(runtime,output,references)
    finally:
        original_role.RUST=old


class Oracle:
    def __init__(self, binary, manifest=None, pin=None):
        self.process=subprocess.Popen([binary],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        header={} if manifest is None else dict(manifest=str(manifest),pin=pin)
        assert self.ask(header)=={"ready":True}

    def ask(self, row):
        self.process.stdin.write(json.dumps(row).encode()+b"\n")
        self.process.stdin.flush()
        raw=self.process.stdout.readline()
        assert raw, ("oracle closed",self.process.poll(),self.process.stderr.read())
        return json.loads(raw)

    def query(self, action, role=0, pin=""):
        return self.ask(dict(action=action,role=role,expected=pin))

    def close(self):
        self.process.stdin.close()
        assert self.process.wait(timeout=20)==0
        assert not self.process.stderr.read()
        self.process.stdout.close()
        self.process.stderr.close()


def prepare(native, images, row):
    profile=admission.profile(row)
    reply=b""
    effects=[]
    for phase in range(12):
        raw=admission.request(row,profile,phase,reply)
        with startup.Guarded(4096) as out, startup.Guarded(4096) as work:
            code=startup.native_call(images["admission"],raw,out,work)
            assert 48<=code<=out.size
            value=out.read(code)
        assert value[:8]==b"PJNAR001"
        action,role,size,diagnostic,reserved=(word(value,i) for i in (8,16,24,32,40))
        assert not reserved and size==code-48
        if action in (0,4):
            return {"admitted":action==4},effects
        if action==5:
            return {"error":value[48:].decode()},effects
        pin=value[48:].decode() if action==3 else None
        result,reply,calls,view=native.invoke(action,role,pin)
        assert "boundary" not in result
        effects.append(dict(action=action,role=role,effects=calls,retained_bytes=view.size))
    raise AssertionError("admission did not terminate")


def frame_controls(image, owner, cell, expected, indexes):
    query=b"HCRLQ001"+pack(3,7,cell.value,1648,0)+expected.encode()
    query+=owner.read(8)+owner.read(40,88)+owner.read(1600,512)
    assert len(query)==1760
    with startup.Guarded(192) as out, startup.Guarded(8) as work:
        code=startup.native_call(image,query,out,work)
        assert code==192
        valid=out.read(code)
        table=owner.read(80,512+80*indexes[7])
        assert valid==b"HCRLR001"+pack(word(table,0))+capture.private_wire(
            action=3,role=7,protocol=26,epoch=cell.value,fd=word(table,0),
            installed=table[16:80].decode(),expected=expected)
        mutations=[("truncated",query[:-1]),("trailing",query+b"x"),("magic",b"bad-tag!"+query[8:])]
        for offset,value,label in ((8,4,"action"),(16,8,"role"),(24,0,"foreign-null-epoch"),
                                   (32,1647,"extent"),(40,1,"reserved"),(112,0,"state"),
                                   (120,16,"flags"),(128,25,"protocol"),(136,27,"version"),
                                   (144,10,"role-count")):
            altered=bytearray(query)
            altered[offset:offset+8]=pack(value)
            mutations.append((label,bytes(altered)))
        for label,raw in mutations:
            ctypes.memset(out.address,0xA5,out.size)
            assert startup.native_call(image,raw,out,work)==startup.INVALID,label
            assert out.read(192)==b"\xa5"*192,label
        with startup.Guarded(191) as small:
            ctypes.memset(small.address,0xA5,small.size)
            assert startup.native_call(image,query,small,work)==startup.SHORT
            assert small.read(191)==b"\xa5"*191
        return dict(invalid_frames=len(mutations),short_capacity=191,exact_capacity=192,
                    all_refusals_preserve_entire_output=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir()
    source=args.runtime/"authoring/public_process_v1"
    startup_receipt=json.loads((source/"staged/public_process_controller_startup_v1_composition.json").read_bytes())
    release_receipt=json.loads((source/"staged/public_process_controller_release_v1_composition.json").read_bytes())
    inputs=[source/name for name in ("controller_startup_carrier.c","controller_startup_bridge.S",
            "controller_role_file_bridge.S","controller_release_carrier.c","observation_capture_bridge.S")]
    pins={p.name:sha(p.read_bytes()) for p in inputs}
    library=args.output/"installed-release-capture.so"
    command=["cc","-shared","-fPIC","-pthread","-Wl,-z,noexecstack","-Wall","-Wextra","-Werror",
             "-o",str(library),*map(str,inputs)]
    subprocess.run(command,check=True)
    catalog=(args.runtime/"src/mcp/hia_tool_catalog.json").read_bytes()
    runner=startup_carrier.Carrier(args.runtime,args.build,library,startup_receipt,catalog)
    oracle,oracle_source=build_oracle(args.runtime,args.output,startup_receipt["runtime_references"])
    elf=original_role.executable(args.output)
    outcomes=[]
    before=set(os.listdir("/proc/self/fd"))
    try:
        for version in (0,1,5,6,25,26):
            cell=PTR()
            native=Native(runner.images,runner.library,cell)
            owner=None
            old=None
            try:
                files={}
                if version:
                    root=args.output/f"release-v{version}"
                    files=startup.make_release(root,runner.names,catalog,elf,version)
                    for ordinal in startup.logical_roles(version):
                        if ordinal>=2:
                            name=runner.names[ordinal]
                            data=elf+("installed role "+name).encode()
                            (root/name).write_bytes(data)
                            files[name]=sha(data)
                    manifest=root/runner.names[0]
                    pin=startup.write_manifest(manifest,files,version)
                    owner,installed,_=runner.invoke(manifest,pin,cell)
                    assert owner is not None and installed["version"]==version
                    old=Oracle(oracle,manifest,pin)
                else:
                    old=Oracle(oracle)
                observed,_,events,_=native.invoke(1)
                assert observed==old.query(1) and not events
                checks=[dict(action=1,result=observed)]
                if version!=26:
                    for action in (2,3):
                        selected="f"*64 if action==3 else None
                        observed,_,events,_=native.invoke(action,pin=selected)
                        assert observed==old.query(action,pin=selected or "") and not events
                        checks.append(dict(action=action,result=observed))
                    outcomes.append(dict(version=version,cases=checks))
                    continue
                for role,name in enumerate(capture.NAMES):
                    observed,_,events,_=native.invoke(2,role)
                    assert observed==old.query(2,role)=={"pin":files[name]} and not events
                    checks.append(dict(action=2,role=role,result=observed))
                # Replace every filesystem role after both true installations.
                # Neither capture path is permitted to reopen these names.
                for name in capture.NAMES:
                    replacement=root/(name+".replacement")
                    replacement.write_bytes(b"not the installed image")
                    replacement.replace(root/name)
                for action,role,capacity in ((1,0,47),(2,0,103),(3,0,175)):
                    selected=files[capture.NAMES[role]] if action==3 else None
                    value,_,events,_=native.invoke(action,role,selected,capacity)
                    assert value=={"boundary":hex(startup.SHORT)} and not events
                row=admission.fixture("actual-installed-cell",prepare=True)
                for field,name in zip(admission.FIELDS,admission.ROLES,strict=True):
                    row["configured"][field]={"path":str(root/name),"pin":files[name]}
                result,events=prepare(native,runner.images,row)
                assert result==old.ask(row)=={"admitted":True}
                assert [(e["action"],e["role"]) for e in events]==(
                    [(1,0)]+[(2,n) for n in range(5)]+[(3,n) for n in range(5)])
                assert all([a[1] for a in e["effects"]]==[1,2,3,4,5] for e in events if e["action"]==3)
                checks.append(dict(case="real-installed-admission",result=result,events=events))
                for role,name in enumerate(capture.NAMES):
                    observed,_,events,view=native.invoke(3,role,files[name])
                    assert observed==old.query(3,role,files[name])
                    assert observed["sha256"]==files[name]
                    assert (not events) if role<5 else ([e[1] for e in events]==[1,2,3,4,5])
                    again,_,repeated,shared=native.invoke(3,role,files[name])
                    assert again==observed and not repeated and shared.address==view.address
                    checks.append(dict(action=3,role=role,result=observed,effects=events,
                                       reused_same_readonly_mapping=True))
                bad=copy.deepcopy(row)
                bad["configured"]["launcher"]["pin"]="f"*64
                result,events=prepare(native,runner.images,bad)
                assert result==old.ask(bad) and "error" in result
                assert [(e["action"],e["role"]) for e in events]==[(1,0)]+[(2,n) for n in range(5)]
                checks.append(dict(case="last-configured-pin-before-any-capture",result=result,events=events))
                for configured,linux in ((None,False),(row["configured"],False)):
                    bad=copy.deepcopy(row)
                    bad.update(prepare=False,configured=configured,linux=linux)
                    result,events=prepare(native,runner.images,bad)
                    assert result==old.ask(bad) and not events
                    checks.append(dict(case="configuration-and-platform-before-release",result=result))
                concurrent=Native(runner.images,runner.library,cell)
                try:
                    barrier=Barrier(12)
                    def race():
                        barrier.wait()
                        return concurrent.invoke(3,2,files[capture.NAMES[2]])
                    with ThreadPoolExecutor(max_workers=12) as pool:
                        futures=[pool.submit(race) for _ in range(12)]
                        answers=[future.result() for future in futures]
                    assert len({item[3].address for item in answers})==1
                    assert all(item[0]==answers[0][0] for item in answers)
                    assert sum(bool(item[2]) for item in answers)==1
                    assert [e[1] for item in answers for e in item[2]]==[1,2,3,4,5]
                    checks.append(dict(case="concurrent-first-capture",callers=12,
                                       actual_capture_chains=1,same_readonly_mapping=True))
                finally:
                    concurrent.close()
                controls=frame_controls(runner.images["controller_release"],owner,cell,
                                        files[capture.NAMES[7]],release_receipt["startup_ordinals"])
                outcomes.append(dict(version=version,cases=checks,frame_controls=controls,
                                     short_before_io_controls=3,paths_replaced_after_install=True))
            finally:
                native.close()
                if old:
                    old.close()
                if owner:
                    runner.retire(owner,cell)
        assert set(os.listdir("/proc/self/fd"))==before
    finally:
        runner.close()
    assert pins=={p.name:sha(p.read_bytes()) for p in inputs}
    result=dict(status="PASS",cases=outcomes,source_pins=pins,
                native_construction_sha256=sha((args.build/"CONSTRUCTION.json").read_bytes()),
                original_rust_elf_sha256=sha(oracle.read_bytes()),original_source_sha256=oracle_source,
                oracle_cargo_toml_sha256=sha((args.output/"oracle/Cargo.toml").read_bytes()),
                oracle_cargo_lock_sha256=sha((args.output/"oracle/Cargo.lock").read_bytes()),
                release_composition_sha256=sha((source/"staged/public_process_controller_release_v1_composition.json").read_bytes()),
                carrier_build_command=command,native_carrier_sha256=sha(library.read_bytes()),
                no_descriptor_leak=True,actual_installed_release=True,caller_release_fields=False,
                public_route_qualified=False)
    (args.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("PASS: six installed-release states, real admission and eight captured roles; one shared concurrent cache",flush=True)


if __name__=="__main__":
    main()
