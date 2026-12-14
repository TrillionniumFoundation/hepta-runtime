#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build a fresh offline original-Rust typed RawMap observer. No HIA native code."""
import argparse,hashlib,json,os,shutil,subprocess,sys,time,tomllib
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def need(ok,message):
    if not ok:raise ValueError(message)
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use python -I -B")
    p=argparse.ArgumentParser();p.add_argument("--runtime",type=Path,required=True)
    p.add_argument("--cargo",type=Path,required=True);p.add_argument("--cargo-home",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    here=Path(__file__).resolve().parent;out=a.output.absolute()
    need(not out.exists(),"new output required")
    pins=json.loads((here/"original-source-pins.json").read_bytes())
    need(pins["runtime_commit"]=="8da8ca25a59c186c155d9456ae17bd3836e53dd5","original commit")
    originals={name:(a.runtime/name).read_bytes() for name in pins["files"]}
    for name,raw in originals.items():need(pin(raw)==pins["files"][name],"original source changed: "+name)
    captured={name:(here/name).read_bytes() for name in ["Cargo.toml","Cargo.lock","main.rs","mcp-mod.rs","parser-typed.rs.append","parent-visibility.rs.append"]}
    need(pin(captured["Cargo.lock"])["sha256"]=="2410fc6a0353288a81a914e8b54e0e13cdbaddd9cd505a4c8725b8c142a3b297","oracle lock")
    original_lock=tomllib.loads(originals["Cargo.lock"].decode())
    subset=tomllib.loads(captured["Cargo.lock"].decode())
    identity=lambda x:tuple(x.get(k) for k in ("name","version","source","checksum"))
    original_packages={identity(x) for x in original_lock["package"]}
    dependencies=[x for x in subset["package"] if x["name"]!="hia-source-map-oracle"]
    need(len(dependencies)==110 and all(identity(x) in original_packages for x in dependencies),"exact dependency subset")
    out.mkdir(parents=True,exist_ok=False)
    project=out/"project";project.mkdir();receipts=out/"receipts";receipts.mkdir()
    for name,raw in originals.items():
        d=out/"original"/name;d.parent.mkdir(parents=True,exist_ok=True);d.write_bytes(raw)
        if name not in ("Cargo.toml","Cargo.lock"):
            d=project/name;d.parent.mkdir(parents=True,exist_ok=True);d.write_bytes(raw)
    for name,dest in [("Cargo.toml","Cargo.toml"),("Cargo.lock","Cargo.lock"),("main.rs","src/main.rs"),("mcp-mod.rs","src/mcp/mod.rs")]:
        (project/dest).write_bytes(captured[name])
    append={"src/mcp/rea_source_map_parser.rs":"parser-typed.rs.append","src/mcp/rea_source_map.rs":"parent-visibility.rs.append"}
    for name,extra in append.items():(project/name).write_bytes(originals[name]+captured[extra])
    cache=out/"cargo-home";cache.mkdir();(cache/"registry").symlink_to(a.cargo_home/"registry",target_is_directory=True)
    temp=out/"temp";temp.mkdir()
    env=dict(os.environ,CARGO_HOME=str(cache),CARGO_TARGET_DIR=str(out/"target"),CARGO_NET_OFFLINE="true",
             CARGO_BUILD_JOBS="2",TMPDIR=str(temp),PATH=str(a.cargo.parent)+os.pathsep+os.environ.get("PATH","/usr/bin:/bin"))
    commands=[]
    def execute(label,argv,timeout=600):
        begin=time.monotonic();r=subprocess.run(argv,cwd=project,env=env,capture_output=True,timeout=timeout)
        (receipts/(label+".stdout")).write_bytes(r.stdout);(receipts/(label+".stderr")).write_bytes(r.stderr)
        record=dict(command=argv,cwd=str(project),exit_code=r.returncode,seconds=time.monotonic()-begin,stdout=pin(r.stdout),stderr=pin(r.stderr))
        write(receipts/(label+".json"),record);commands.append(record)
        need(r.returncode==0,label+" failed; retained complete stdout/stderr")
    cargo=[str(a.cargo),"+1.95.0"]
    execute("cargo-version",cargo+["--version"],30)
    execute("metadata",cargo+["metadata","--offline","--locked","--format-version","1"],120)
    execute("build-typed-reference",cargo+["build","--offline","--locked","--bin","hia-source-map-oracle"])
    for name,raw in originals.items():
        need((a.runtime/name).read_bytes()==raw,"source changed during build: "+name)
        if name.startswith("src/"):need((project/name).read_bytes()==raw+captured[append[name]] if name in append else (project/name).read_bytes()==raw,"original prefix differs: "+name)
    need((project/"Cargo.lock").read_bytes()==captured["Cargo.lock"],"dependency lock changed")
    binary=out/"target/debug/hia-source-map-oracle";frozen=out/"frozen/hia-source-map-typed-oracle"
    frozen.parent.mkdir();shutil.copyfile(binary,frozen);frozen.chmod(0o555)
    need(frozen.read_bytes()==binary.read_bytes(),"frozen binary differs")
    report=dict(schema="hepta.runtime.source-map-rawmap-typed.original-observer.v1",status="BUILT",
        original_commit=pins["runtime_commit"],original_sources={n:pin(v) for n,v in originals.items()},
        adapters={n:pin(v) for n,v in captured.items()},original_dependency_count=len(dependencies),
        original_types_and_functions_unchanged=True,original_tests_copied_unchanged=True,original_tests_run=False,
        binary_path=str(frozen),binary=pin(frozen.read_bytes()),commands=commands,
        runtime_hia_native_executed=False,typed_only=True)
    write(out/"BUILD.json",report)
    print(json.dumps(dict(status="BUILT",binary_path=str(frozen),binary=report["binary"],original_dependency_count=len(dependencies))))
if __name__=="__main__":main()
