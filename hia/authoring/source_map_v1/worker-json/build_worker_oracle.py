#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add a raw-byte observation adapter around the unchanged original WorkerRequest."""
import argparse, hashlib, json, subprocess, sys
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
BASE_MANIFEST="8a0b362c54f188e815ed3e352cc5ae24899da5ebd86e7f1d6fa8188a8a2c08f0"
PARENT_APPEND='''

// Raw-byte test visibility only. The complete original WorkerRequest and all
// original parser functions and tests above remain byte-for-byte unchanged.
pub fn oracle_worker_request_bytes(bytes: &[u8]) -> serde_json::Value {
    match serde_json::from_slice::<WorkerRequest>(bytes) {
        Ok(request) => serde_json::json!({"ok": true, "request": request}),
        Err(error) => serde_json::json!({"ok": false, "error": error.to_string(),
            "line": error.line(), "column": error.column(),
            "category": format!("{:?}", error.classify())}),
    }
}
'''
MAIN_APPEND='''

fn worker_json_oracle_entry(input: &serde_json::Value) -> serde_json::Value {
    if input.get("op").and_then(serde_json::Value::as_str) != Some("worker_request") {
        return mcp::rea_source_map::oracle_entry(input);
    }
    if let Some(wire) = input.get("wire").and_then(serde_json::Value::as_str) {
        return mcp::rea_source_map::oracle_worker_request_bytes(wire.as_bytes());
    }
    if let Some(value) = input.get("bytes") {
        return match serde_json::from_value::<Vec<u8>>(value.clone()) {
            Ok(bytes) => mcp::rea_source_map::oracle_worker_request_bytes(&bytes),
            Err(error) => serde_json::json!({"adapter_error": error.to_string()}),
        };
    }
    serde_json::json!({"adapter_error": "raw wire or byte array is required"})
}
'''
def require(ok,message):
    if not ok:raise ValueError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("base","runtime","cargo","output"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("cargo_home",nargs="?",type=Path)
    a=p.parse_args();a.base=a.base.resolve(strict=True);a.runtime=a.runtime.resolve(strict=True)
    raw=(a.base/"publication-manifest.json").read_bytes();require(PIN(raw)["sha256"]==BASE_MANIFEST,"original oracle recipe manifest")
    manifest=json.loads(raw);captured={}
    for name,pin in manifest["files"].items():
        path=(a.base/name).resolve(strict=True);data=path.read_bytes()
        require(path.is_relative_to(a.base) and PIN(data)==pin,"original recipe file "+name);captured[name]=data
    a.output=a.output.absolute();a.output.mkdir(parents=True,exist_ok=False);recipe=a.output/"recipe";recipe.mkdir()
    prepared=dict(captured)
    old=prepared["adapter/main.rs"].decode();needle="mcp::rea_source_map::oracle_entry(&input)"
    require(old.count(needle)==1,"original main dispatch")
    prepared["adapter/main.rs"]=("// Copyright 2026 Muvon Un Limited\n"+old.replace(needle,"worker_json_oracle_entry(&input)")+MAIN_APPEND).encode()
    prepared["adapter/parent-visibility.rs.append"] += PARENT_APPEND.encode()
    extension=dict(schema="hepta.runtime.source-map-worker-json.oracle-extension.v1",base_manifest=PIN(raw),
        runtime_commit="8da8ca25a59c186c155d9456ae17bd3836e53dd5",original_struct_unchanged=True,
        original_functions_and_tests_unchanged=True,raw_worker_json_deserialized_by_original_serde=True,
        wire_transport_does_not_parse_worker_json=True,source_map_urls_followed=False,parsed_javascript_executed=False,
        modified_adapters={name:dict(before=PIN(captured[name]),after=PIN(prepared[name])) for name in
            ("adapter/main.rs","adapter/parent-visibility.rs.append")})
    prepared["worker-json-extension.json"]=(json.dumps(extension,sort_keys=True,indent=2)+"\n").encode()
    for name,data in prepared.items():
        path=recipe/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
    successor=dict(manifest);successor["files"]={name:PIN(data) for name,data in prepared.items()}
    (recipe/"publication-manifest.json").write_text(json.dumps(successor,sort_keys=True,indent=2)+"\n")
    command=[sys.executable,"-I","-B",str(recipe/"build_oracle.py"),"--runtime",str(a.runtime),"--cargo",str(a.cargo),"--output",str(a.output/"build")]
    if a.cargo_home:command += ["--cargo-home",str(a.cargo_home)]
    child=subprocess.run(command,capture_output=True,timeout=1200)
    (a.output/"build.stdout").write_bytes(child.stdout);(a.output/"build.stderr").write_bytes(child.stderr)
    require(child.returncode==0,"original-source oracle build failed; retain stderr")
    buildraw=(a.output/"build/BUILD.json").read_bytes();build=json.loads(buildraw)
    require(build["status"]=="PASS" and build["original_tests_passed"]==23
            and build["dependency_lock"]["resolved_dependencies"]==110,"original test/dependency gate")
    require((a.base/"publication-manifest.json").read_bytes()==raw,"base manifest changed")
    for name,data in captured.items():require((a.base/name).read_bytes()==data,"original recipe changed")
    result=dict(schema="hepta.runtime.source-map-worker-json.oracle-build.v1",status="PASS",base_manifest=PIN(raw),
        extension=extension,build=PIN(buildraw),binary=build["binary"],binary_path=build["binary_path"],
        original_tests_passed=23,exact_original_dependencies=110,terminal_base_inputs_unchanged=True,
        original_oracle_modified=False,public_route_registered=False,production_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()
