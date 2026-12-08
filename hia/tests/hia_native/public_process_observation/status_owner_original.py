#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete original Rust extraction and ordinary fixed-toolchain construction."""
import ast
import json
import os
from pathlib import Path
import sys
import tomllib

T="tests/hia_native/public_process_observation/"

def derive(args,guard,support):
    runtime=args.runtime
    binding_path=runtime/(T+"qualify_binding.py")
    binding_raw=guard.capture(binding_path)
    selected=support.selected_source(binding_raw.decode(),("exact_item",))
    binding=support.module("status_owner_exact_Rust_items",binding_path,selected)
    exact_item=binding.exact_item
    texts={name:guard.capture(runtime/name).decode() for name in (
        "src/mcp/hia_controller_release.rs","src/mcp/hia_helper_process.rs","src/mcp/hia_contract.rs",
        "src/mcp/hia_request_prepare.rs","src/mcp/hia_wire_candidate.rs","src/mcp/runtime/jobs.rs",
        "src/mcp/runtime/native_jobs.rs",T+"qualify_controller_role_file.py")}
    release=texts["src/mcp/hia_controller_release.rs"]
    helper=texts["src/mcp/hia_helper_process.rs"]
    contract=texts["src/mcp/hia_contract.rs"]
    request=texts["src/mcp/hia_request_prepare.rs"]
    wire=texts["src/mcp/hia_wire_candidate.rs"]
    jobs=texts["src/mcp/runtime/jobs.rs"]
    native=texts["src/mcp/runtime/native_jobs.rs"]
    tree=ast.parse(texts[T+"qualify_controller_role_file.py"])
    node,=[n for n in tree.body if isinstance(n,ast.Assign)
           and any(isinstance(t,ast.Name) and t.id=="RUST" for t in n.targets)]
    original_template=ast.literal_eval(node.value)
    template=original_template.split("\nfn observe(",1)[0]
    stock=release[release.index("const CATALOG:"):release.index("\n\tfn native_job_pin(")]
    stock+="\n}\n"+exact_item(release,"fn native_job_limit(")
    sealed=exact_item(helper,"const SEALS:","F_SEAL_WRITE;")+"\n"+exact_item(helper,"pub(super) fn sealed(")
    sha=exact_item(contract,"pub(super) fn sha256(")
    template=template.replace("CONTRACT_SHA",sha).replace("STOCK_SEALED",sealed).replace("STOCK_LOAD",stock)
    fragments={};mechanical={}
    def item(name,text,anchor,end="\n}",visibility=True):
        raw=exact_item(text,anchor,end)
        fragments[name]=dict(source=support.pin(raw.encode()),anchor=anchor,end=end)
        cooked=raw.replace("pub(super)","pub(crate)") if visibility else raw
        if cooked!=raw:
            assert cooked.replace("pub(crate)","pub(super)")==raw
            mechanical[name]=dict(only_visibility_expanded=True,derived=support.pin(cooked.encode()))
        return cooked
    releases=[item("release-"+name,release,anchor) for name,anchor in (
        ("install","pub fn install("),("release_name","fn release_name("),
        ("admitted_image","fn admitted_image<"),("selected","pub(super) fn selected("),
        ("image","pub(super) fn image("),("lifecycle_owner_selected","pub(super) fn lifecycle_owner_selected("))]
    wires=[item("wire-"+name,wire,anchor) for name,anchor in (
        ("image_selected","pub(super) fn image_selected("),("read_regular","fn read_regular("),
        ("admit_executable","pub(super) fn admit_executable("))]
    constants=[]
    for name in ("JOB_POLL_PATH","JOB_POLL_SHA","JOB_WITNESS_PATH","JOB_WITNESS_SHA",
                 "JOB_TERMINAL_PATH","JOB_TERMINAL_SHA","JOB_LIFECYCLE_PATH","JOB_LIFECYCLE_SHA",
                 "JOB_TERMINAL_RECEIPT_PATH"):
        constants.append(item(name,request,"const "+name+":",";"))
    methods=list(constants)
    for name,anchor in (
        ("hia_job_key","pub(super) fn hia_job_key("),("valid_digest","fn valid_digest("),
        ("job_poll_selected","pub(super) fn job_poll_selected("),
        ("job_terminal_selected","pub(super) fn job_terminal_selected("),
        ("job_lifecycle_selected","pub(super) fn job_lifecycle_selected("),
        ("job_witness_selected","pub(super) fn job_witness_selected("),
        ("job_terminal_receipt_selected","pub(super) fn job_terminal_receipt_selected("),
        ("JobStatusUnavailable","#[derive(Debug)]\npub(super) enum JobStatusUnavailable"),
        ("JobStatusUnavailableDisplay","impl std::fmt::Display for JobStatusUnavailable"),
        ("JobLifecycle","pub(super) enum JobLifecycle {"),
        ("JobPollDecision","pub(super) enum JobPollDecision {"),
        ("job_terminal_witness","pub(super) async fn job_terminal_witness("),
        ("job_terminal_state","pub(super) async fn job_terminal_state("),
        ("decode_job_terminal_state","fn decode_job_terminal_state("),
        ("job_lifecycle_owner","pub(super) async fn job_lifecycle_owner("),
        ("job_lifecycle","pub(super) async fn job_lifecycle("),
        ("job_poll_window","pub(super) async fn job_poll_window("),
        ("job_poll_decision","pub(super) async fn job_poll_decision(")):
        methods.append(item(name,request,anchor))
    methods.append(item("JobStatusUnavailableError",request,
        "impl std::error::Error for JobStatusUnavailable","{}"))
    for role,name in ((1,"job_witness_image"),(2,"job_terminal_image"),(3,"job_lifecycle_image")):
        raw=item(name,request,"pub(super) fn "+name+"(")
        before="fn "+name+"(";after="fn original_"+name+"("
        assert raw.count(before)==1
        derived=raw.replace(before,after)
        assert derived.replace(after,before)==raw
        wrapper='pub(crate) fn '+name+"()->Result<&'static File> { crate::event(serde_json::json!({\"acquire\":"+str(role)+"})); original_"+name+"() }\n"
        methods.extend((derived,wrapper))
        mechanical[name+"-trace"]=dict(original=support.pin(raw.encode()),derived=support.pin(derived.encode()),
            definition_renamed_only=True,wrapper=support.pin(wrapper.encode()))
    for name,anchor,needle,role in (
        ("job_poll","async fn job_poll(","\tstatic IMAGE:",0),
        ("job_terminal_state_from_receipt","pub(super) async fn job_terminal_state_from_receipt(","\tlet image =",4)):
        raw=item(name,request,anchor)
        inserted="\tcrate::event(serde_json::json!({\"acquire\":"+str(role)+"}));\n"
        assert raw.count(needle)==1
        derived=raw.replace(needle,inserted+needle)
        assert derived.replace(inserted+needle,needle)==raw
        methods.append(derived)
        mechanical[name+"-trace"]=dict(original=support.pin(raw.encode()),derived=support.pin(derived.encode()),
            original_whole_body_inverse_exact=True,inserted=inserted)
    raw=item("run_filter",request,"async fn run_filter(")
    derived=raw.replace("async fn run_filter(","async fn original_run_filter(",1)
    assert derived.replace("async fn original_run_filter(","async fn run_filter(",1)==raw
    methods.append(derived)
    mechanical["run_filter-trace"]=dict(original=support.pin(raw.encode()),derived=support.pin(derived.encode()),
        definition_renamed_only=True,actual_original_helper_executed=True)
    controls=[item("jobs-"+name,jobs,anchor,visibility=False) for name,anchor in (
        ("poll_job_status","async fn poll_job_status<"),("operator_status_request","fn operator_status_request("),
        ("observe_operator_status","async fn observe_operator_status<"),
        ("project_terminal_status_with_witness","async fn project_terminal_status_with_witness("),
        ("terminal_publication_pending","fn terminal_publication_pending("),
        ("WitnessedReceipt","enum WitnessedReceipt {"),("project_job_witness","async fn project_job_witness("),
        ("project_lifecycle_status","async fn project_lifecycle_status("))]
    controls += [item("native-"+name,native,anchor,visibility=False) for name,anchor in (
        ("string","fn string<'a>("),("integer","fn integer("),("binding","fn binding("),
        ("words","fn words("),("observation_payload","fn observation_payload("))]
    driver=guard.capture(args.source/"status_owner_original_driver.rs").decode()
    for label,items in (("ORIGINAL_RELEASE",releases),("ORIGINAL_WIRE",wires),
                        ("ORIGINAL_METHODS",methods),("ORIGINAL_CONTROL",controls)):
        assert driver.count(label)==1,label
        driver=driver.replace(label,"\n".join(items))
    source=(template+"\n"+driver).encode()
    return source,helper.encode(),dict(complete_original_status_fragments=fragments,
        source_mechanical_projections=mechanical,whole_original_helper_source=support.pin(helper.encode()),
        original_release_load_prefix=support.pin(stock.encode()),original_sealed=support.pin(sealed.encode()),
        original_role_template=support.pin(original_template.encode()),selected_role_prefix=support.pin(template.encode()),
        generated_source=support.pin(source),snapshot_and_monotonic_inputs_controlled=True,
        actual_original_once_locks_File_try_clone_run_filter_and_helper=True,
        pool_environment_and_legacy_routes_qualified=False)

def build(args,guard,commands,support):
    raw,helper,proof=derive(args,guard,support)
    output=args.output/"original-status"
    source=output/"src";(source/"mcp").mkdir(parents=True)
    (source/"main.rs").write_bytes(raw)
    (source/"mcp/original_helper.rs").write_bytes(helper)
    (source/"hia_tool_catalog.json").write_bytes(guard.capture(args.runtime/"src/mcp/hia_tool_catalog.json"))
    guard.tree(source)
    lock=guard.capture(args.runtime/"Cargo.lock")
    pins={(p["name"],p["version"],p.get("checksum")) for p in tomllib.loads(lock.decode())["package"]}
    declared=tomllib.loads(guard.capture(args.runtime/"Cargo.toml").decode())
    selected_versions={}
    for name in ("anyhow","serde","serde_json","sha2","libc","tokio","tracing"):
        value=declared["target"]["cfg(unix)"]["dependencies"][name] if name=="libc" else declared["dependencies"][name]
        requirement=value if isinstance(value,str) else value["version"]
        versions=[version for n,version,_ in pins if n==name and version.startswith(requirement)]
        assert len(versions)==1,(name,versions)
        selected_versions[name]=versions[0]
    manifest=output/"Cargo.toml"
    (output/"Cargo.lock").write_bytes(lock)
    commands.evidence("status-original-Cargo.lock",lock)
    sysroot=args.rust_std.parents[6]
    rustc,cargo=sysroot/"bin/rustc",sysroot/"bin/cargo"
    versions={}
    for name,tool in (("rustc",rustc),("cargo",cargo)):
        data=commands.run("status-"+name+"-version",[tool,"--version","--verbose"],timeout=30)
        assert b"1.95.0" in data
        versions[name]=dict(path=str(tool),identity=support.pin(guard.capture(tool)),version=data.decode())
    assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in versions["rustc"]["version"]
    actual_root=commands.run("status-sysroot",[rustc,"--print","sysroot"],timeout=30).decode().strip()
    assert Path(actual_root).resolve(strict=True)==sysroot
    for path in (sysroot/"lib/rustlib/x86_64-unknown-linux-gnu/lib").iterdir():
        if path.is_file():guard.capture(path.resolve(strict=True))
    for path in (sysroot/"lib").glob("*.so*"):guard.capture(path.resolve(strict=True))
    env=dict(os.environ,RUSTC=str(rustc),CARGO_BUILD_JOBS="1")
    for name in tuple(env):
        assert not (name.startswith(("CARGO_PROFILE_","CARGO_TARGET_")) or name in
            ("RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS","RUSTC_BOOTSTRAP")) or not env[name],name
    configs=[p/".cargo" for p in dict.fromkeys((output,*output.parents,args.runtime,*args.runtime.parents))]
    configs.append(Path(os.environ.get("CARGO_HOME",str(Path.home()/".cargo"))))
    for directory in configs:
        for name in ("config","config.toml"):
            path=directory/name
            if os.path.lexists(path):
                config=tomllib.loads(guard.capture(path).decode())
                assert not set(config)&{"profile","target","env"}
                assert not set(config.get("build",{}))&{"rustc","rustc-wrapper","rustc-workspace-wrapper","rustflags","target"}
            else:guard.absent(path)
    # The original Runtime enables Tokio time through its complete dependency
    # graph. Bind that actual graph before deriving this small executable; the
    # top-level Cargo.toml alone does not describe the original feature union.
    original_metadata=json.loads(commands.run("status-original-metadata",
        [cargo,"metadata","--offline","--locked","--filter-platform","x86_64-unknown-linux-gnu","--format-version","1"],
        cwd=args.runtime,timeout=180,env=env))
    root_package,=[row for row in original_metadata["packages"]
                   if row["id"]==original_metadata["resolve"]["root"]]
    assert Path(root_package["manifest_path"]).resolve(strict=True)==args.runtime/"Cargo.toml"
    for row in original_metadata["packages"]:
        guard.capture(Path(row["manifest_path"]).resolve(strict=True))
    original_nodes={row["id"]:row for row in original_metadata["resolve"]["nodes"]}
    original_features={}
    deps=[]
    for name,version in selected_versions.items():
        package,=[row for row in original_metadata["packages"] if row["name"]==name and row["version"]==version]
        features=original_nodes[package["id"]]["features"]
        assert features==sorted(set(features)),name
        original_features[name]=dict(id=package["id"],features=features)
        attrs='version = "='+version+'", default-features = false, features = '+json.dumps(features)
        deps.append(name+" = { "+attrs+" }")
    assert "time" in original_features["tokio"]["features"]
    manifest.write_text('[package]\nname="original-installed-status"\nversion="0.0.0"\nedition="2024"\n[dependencies]\n'+"\n".join(deps)+"\n")
    guard.capture(manifest)
    metadata=json.loads(commands.run("status-metadata",[cargo,"metadata","--offline","--format-version","1"],
                                    cwd=output,timeout=180,env=env))
    nodes={row["id"]:row for row in metadata["resolve"]["nodes"]}
    for name,row in original_features.items():
        assert nodes[row["id"]]["features"]==row["features"],name
    derived_lock=guard.capture(output/"Cargo.lock")
    assert all((p["name"],p["version"],p.get("checksum")) in pins
               for p in tomllib.loads(derived_lock.decode())["package"] if "source" in p)
    packages=[]
    for package in metadata["packages"]:
        path=Path(package["manifest_path"]).resolve(strict=True)
        if package.get("source"):guard.tree(path.parent)
        else:guard.capture(path)
        packages.append(dict(id=package["id"],manifest=str(path)))
    built=commands.run("status-build",[cargo,"build","--offline","--locked","--message-format=json","-vv"],
                       cwd=output,timeout=300,env=env)
    artifacts=[json.loads(line) for line in built.splitlines() if line.startswith(b"{")]
    selected=[row for row in artifacts if row.get("reason")=="compiler-artifact" and row.get("executable")]
    assert len(selected)==1 and selected[0]["target"]["name"]=="original-installed-status"
    binary=Path(selected[0]["executable"]).resolve(strict=True)
    assert binary==output/"target/debug/original-installed-status"
    guard.tree(output/"target")
    proof.update(compiler=versions,sysroot=str(sysroot),manifest=support.pin(guard.capture(manifest)),
        derived_lock=support.pin(derived_lock),selected_packages=packages,actual_metadata=metadata,
        original_metadata=original_metadata,original_selected_features=original_features,
        cargo_artifact=selected[0],actual_rustc_commands_retained_in_build_stderr=True,
        binary=dict(path=str(binary),**support.pin(guard.capture(binary))))
    return binary,proof
