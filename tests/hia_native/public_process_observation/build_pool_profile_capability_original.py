#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original Profile plus its actual installed-config Serde closure."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import tomllib
import traceback
from types import ModuleType

SUPPORT="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
PINS={
"src/mcp/runtime/ssh_observation_profile.rs":"5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
"src/mcp/runtime/ssh_observation_validation.rs":"a03afdff594755032acf748f8f0cff433086969865fcfc72ac8d1e06abc31c55",
"src/mcp/runtime/ssh_observation_activity.rs":"1c3b835852bdff2917d60fdf91ed7273a56dbc20b854d5272586f1e7f45f3adf",
"src/mcp/runtime/config.rs":"229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
"src/mcp/runtime/config_identity.rs":"3e63ba2b3b22f2ccc1331c5ac166c017168a799f3ddc0806fb56b2649e76c06d",
"src/mcp/weight_config.rs":"13c2a3c98298ca270e73c8181c52107bbf6ac1a9ad34e2b9e725f8957177b9f5",
"src/mcp/rea_provider.rs":"c3a440361c7bcc45b6ea8673f4fb0a8988cd524bcac2530d64597660bbe1a7aa",
"src/mcp/rea_engine_profile.rs":"8ae64270b19420a1d96e08bc8de34fbeae54d3e1af62b3df6fdcc8dd2ecbe39e",
"src/mcp/hia_provider.rs":"95dc45f0d47ee441a5ae945561fb501385d63f656c86248430fec0cc6a835c8a",
}

def derive(root, bridge, capture, pin):
    originals={name:capture(root/name) for name in PINS}
    assert all(pin(raw)["sha256"]==PINS[name] for name,raw in originals.items())
    selected=[]
    def interval(name,first,last):
        raw=originals[name]
        first=first.encode();last=last.encode()
        assert raw.count(first)==1 and raw.count(last)==1,(name,first,last)
        start=raw.index(first);end=raw.index(last)
        assert start<end
        out=raw[start:end]
        selected.append(dict(path=name,first_byte=start,last_byte=end,source=pin(raw),selected=pin(out),complete_declarations=True))
        return out.decode()
    config=interval("src/mcp/runtime/config.rs",
        "#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]\n#[serde(rename_all = \"snake_case\")]\npub enum Platform",
        "impl RuntimeConfig {")
    config += interval("src/mcp/runtime/config.rs","pub fn runtime_config() ->", "const DEFAULT_DANGEROUS:")
    global_=b"static RUNTIME_CONFIG: OnceLock<InstalledRuntimeConfig> = OnceLock::new();"
    assert originals["src/mcp/runtime/config.rs"].count(global_)==1
    config=("use anyhow::{anyhow,bail,Context,Result};\nuse serde::{Deserialize,Serialize};\n"
        "use std::{collections::BTreeMap,path::{Path,PathBuf},sync::OnceLock};\nmod config_identity;\n"
        +global_.decode()+"\n"+config+"\n"
        "pub(super) fn install_profile_reference(raw:&[u8])->Result<()> {\n"
        " let config:RuntimeConfig=serde_json::from_slice(raw)?;\n"
        " RUNTIME_CONFIG.set(InstalledRuntimeConfig::new(config)).map_err(|_|anyhow!(\"reference config already installed\"))\n}\n")
    identity=interval("src/mcp/runtime/config_identity.rs","#[derive(Clone, Serialize)]\npub(super) struct LoadProvenance", "impl LoadedRuntimeConfig {")
    weight=interval("src/mcp/weight_config.rs","#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]\n#[serde(deny_unknown_fields)]\npub struct WeightWorkerProfile", "pub(crate) fn absolute_normal_path(")
    rea=interval("src/mcp/rea_provider.rs","#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]",
        "#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]\n#[serde(deny_unknown_fields)]\npub struct ReaStaticRequest")
    engine=interval("src/mcp/rea_engine_profile.rs","#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]\n#[serde(deny_unknown_fields)]\npub struct GhidraEngineProfile",
        "#[derive(Clone, Debug, Deserialize, Serialize)]")
    hia=interval("src/mcp/hia_provider.rs","#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]\n#[serde(deny_unknown_fields)]\npub struct HiaWorkerProfile",
        "fn inside(path:")
    validation=originals["src/mcp/runtime/ssh_observation_validation.rs"]+b"""
// Test-only construction of the ORIGINAL OwnerTicket. Its methods/Drop are
// retained byte-for-byte above; no replacement check_current implementation.
pub(super) fn profile_reference_ticket(deadline:Instant,cancelled:bool)->Result<OwnerTicket> {
    let activity=Arc::new(Activity::default());
    let stop=CancellationToken::new();
    if cancelled {stop.cancel();}
    Ok(OwnerTicket{completion:Completion{_activity:activity.lease()?,stop,completed:false},deadline})
}
"""
    files={
        "src/main.rs":b"mod mcp {pub mod weight_config;pub mod rea_provider;pub mod hia_provider;pub mod runtime {pub mod config;mod activity;mod validation;mod profile;pub fn run()->anyhow::Result<()> {profile::profile_reference_main()}}}\nfn main()->anyhow::Result<()> {mcp::runtime::run()}\n",
        "src/mcp/runtime/profile.rs":originals["src/mcp/runtime/ssh_observation_profile.rs"]+b"\n"+bridge,
        "src/mcp/runtime/activity.rs":originals["src/mcp/runtime/ssh_observation_activity.rs"],
        "src/mcp/runtime/validation.rs":validation,
        "src/mcp/runtime/config.rs":config.encode(),
        "src/mcp/runtime/config/config_identity.rs":("use serde::Serialize;\n"+identity).encode(),
        "src/mcp/weight_config.rs":("use serde::{Deserialize,Serialize};\n"+weight).encode(),
        "src/mcp/rea_provider.rs":("use serde::{Deserialize,Serialize};\nuse std::collections::BTreeMap;\n"+engine+rea).encode(),
        "src/mcp/hia_provider.rs":("use serde::{Deserialize,Serialize};\n"+hia).encode(),
    }
    return files,dict(originals={name:pin(raw) for name,raw in originals.items()},selections=selected,
        complete_profile_unchanged=True,complete_validation_and_activity_unchanged=True,
        actual_all_config_serde_types_and_defaults=True,actual_lazy_installed_policy_digest=True,
        reference_starts_at_already_installed_config=True,reference_full_config_startup_claimed=False,
        installed_configuration_stub_always_refuses=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","rust-toolchain","source","support","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in ("runtime","rust_toolchain","source","support"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    tmp=a.output/"tmp";tmp.mkdir(mode=0o700);os.environ["TMPDIR"]=str(tmp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType("pool_profile_complete_rust_custody");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);started=time.monotonic()
    result=dict(schema="hepta.runtime.pool-profile-complete-original-build.v1",status="FAIL",behavior_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        bridge=guard.capture(a.source/"pool_profile_capability_original_bridge.rs")
        files,proof=derive(a.runtime,bridge,guard.capture,support.pin)
        crate=a.output/"original";crate.mkdir()
        for name,raw in files.items():
            target=crate/name;target.parent.mkdir(exist_ok=True,parents=True);target.write_bytes(raw)
        guard.tree(crate/"src")
        source_manifest=guard.capture(a.runtime/"Cargo.toml")
        source_lock=guard.capture(a.runtime/"Cargo.lock")
        versions={row["name"]:row["version"] for row in tomllib.loads(source_lock.decode())["package"]}
        dependencies={name:versions[name] for name in ("anyhow","libc","ring","serde","serde_json","tokio","tokio-util","schemars")}
        features={"serde":["derive"],"serde_json":["float_roundtrip","raw_value"],
            "tokio":["rt-multi-thread","macros","process","fs","sync","signal","io-std","io-util","net","time"],
            "tokio-util":["codec","rt"],"schemars":["derive"]}
        manifest='[package]\nname="hia-pool-profile-complete-original"\nversion="0.0.0"\nedition="2021"\n[dependencies]\n'
        for name,version in dependencies.items():
            manifest+=name+' = { version = "='+version+'"'
            if name in features:manifest+=', features = '+json.dumps(features[name])
            manifest+=' }\n'
        (crate/"Cargo.toml").write_text(manifest)
        guard.capture(crate/"Cargo.toml")
        (a.output/"RUNTIME_CARGO_LOCK").write_bytes(source_lock);guard.capture(a.output/"RUNTIME_CARGO_LOCK")
        (crate/"Cargo.lock").write_bytes(source_lock)
        selected_tools={}
        for name in ("rustc","cargo"):
            tool=a.rust_toolchain/"bin"/name
            version=commands.run(name+"-version",[tool,"--version","--verbose"],timeout=30).decode()
            assert "1.95.0" in version
            selected_tools[name]=dict(path=str(tool),identity=support.pin(guard.capture(tool)),version=version)
        assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in selected_tools["rustc"]["version"]
        rustc,cargo=(a.rust_toolchain/"bin"/n for n in ("rustc","cargo"))
        sysroot=commands.run("rust-sysroot",[rustc,"--print","sysroot"],timeout=30).decode().strip()
        assert Path(sysroot).resolve(strict=True)==a.rust_toolchain
        for directory in (a.rust_toolchain/"lib",a.rust_toolchain/"lib/rustlib/x86_64-unknown-linux-gnu/lib"):
            for path in directory.iterdir():
                if path.is_file():guard.capture(path.resolve(strict=True))
        standard=a.rust_toolchain/"lib/rustlib/src/rust/library"
        guard.tree(standard)
        env=dict(os.environ,RUSTC=str(rustc),CARGO_BUILD_JOBS="1")
        for name in tuple(env):
            assert not (name.startswith(("CARGO_PROFILE_","CARGO_TARGET_")) or name in
                ("RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS","RUSTC_BOOTSTRAP")) or not env[name],name
        directories=[p/".cargo" for p in (crate,*crate.parents)]
        directories.append(Path(os.environ.get("CARGO_HOME",str(Path.home()/".cargo"))))
        for directory in directories:
            for name in ("config","config.toml"):
                path=directory/name
                if os.path.lexists(path):
                    data=tomllib.loads(guard.capture(path).decode())
                    assert not set(data)&{"profile","target","env"}
                    assert not set(data.get("build",{}))&{"rustc","rustc-wrapper","rustc-workspace-wrapper","rustflags","target"}
                else:guard.absent(path)
        # Cargo derives this new small crate's lock normally from the complete
        # actual runtime lock. No original lock or Cargo source is rewritten.
        metadata=json.loads(commands.run("derive-cargo-metadata",[cargo,"metadata","--offline","--format-version","1"],cwd=crate,env=env,timeout=180))
        derived_lock=guard.capture(crate/"Cargo.lock")
        locked=json.loads(commands.run("locked-cargo-metadata",[cargo,"metadata","--locked","--offline","--format-version","1"],cwd=crate,env=env,timeout=180))
        assert locked==metadata
        for package in metadata["packages"]:
            path=Path(package["manifest_path"]).resolve(strict=True)
            if package.get("source"):guard.tree(path.parent)
            else:guard.capture(path)
        built=commands.run("cargo-build",[cargo,"build","--locked","--offline","--message-format=json","-vv"],cwd=crate,env=env,timeout=300)
        artifacts=[json.loads(line) for line in built.splitlines() if line.startswith(b"{")]
        binaries=[row for row in artifacts if row.get("reason")=="compiler-artifact" and row.get("executable")]
        assert len(binaries)==1 and binaries[0]["target"]["name"]=="hia-pool-profile-complete-original"
        binary=Path(binaries[0]["executable"]).resolve(strict=True)
        assert binary==crate/"target/debug/hia-pool-profile-complete-original"
        assert guard.capture(crate/"Cargo.lock")==derived_lock
        guard.tree(crate/"target")
        support.write(a.output/"SOURCE_PROJECTION.json",proof);guard.capture(a.output/"SOURCE_PROJECTION.json")
        support.write(a.output/"COMMANDS.json",commands.rows)
        assert json.loads(guard.capture(a.output/"COMMANDS.json"))==commands.rows
        guard.recheck()
        result.update(status="PASS",source_projection=proof,source_manifest=support.pin(source_manifest),
            source_lock=support.pin(source_lock),derived_manifest=support.pin(manifest.encode()),derived_lock=support.pin(derived_lock),
            dependency_features=features,compiler=selected_tools,packages=metadata,cargo_artifact=binaries[0],
            binary=dict(path=str(binary),**support.pin(guard.capture(binary))),inputs=guard.identities(),
            all_inputs_terminal_reread=True,stdlib_complete_source_bound=True)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        result["elapsed_seconds"]=time.monotonic()-started
        support.write(a.output/"RESULT.json",result)
        print(json.dumps(dict(status=result["status"],elapsed=result["elapsed_seconds"])),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
