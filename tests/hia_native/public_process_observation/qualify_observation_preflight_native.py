#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run complete original installed preflight on the new native carrier graph."""
import argparse
import ast
import ctypes
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import traceback
from types import ModuleType

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

P,T=support.P,support.T

def replace(raw,changes):
    value=raw
    for before,after in changes:
        assert value.count(before)==1 and after not in value,(before,value.count(before))
        value=value.replace(before,after)
    inverse=value
    for before,after in reversed(changes):
        assert inverse.count(after)==1
        inverse=inverse.replace(after,before)
    assert inverse==raw
    return value

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","baseline","build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","baseline","build"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.observation-preflight-native-qualification.v1",status="FAIL")
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","RUSTC","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER",
                     "RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","CARGO_TARGET_DIR"):
            assert not os.environ.get(name),name
        assert os.environ.get("RUSTUP_TOOLCHAIN") in (None,"1.95.0")
        guard=support.Guard()
        guard.capture(Path(__file__));guard.capture(Path(support.__file__))
        assert guard.capture(Path(__file__))==guard.capture(args.runtime/(T+Path(__file__).name))
        assert guard.capture(Path(support.__file__))==guard.capture(args.runtime/(T+"preflight_native_support.py"))
        closure=support.python_closure(args.runtime,[args.runtime/(T+"qualify_installed_preflight.py"),
            args.runtime/(T+"qualify_helper_process.py"),args.runtime/"scripts/public_hia_service_compiler.py"],guard)
        construction_raw=guard.capture(args.build/"CONSTRUCTION.json");construction=json.loads(construction_raw)
        assert construction["schema"]=="hepta.runtime.observation-preflight-native-build.v1"
        assert construction["status"]=="PASS" and construction["all_inputs_terminal_reread"] is True
        assert construction["public_route_qualified"] is False and construction["installed_process_anchor_qualified"] is False
        assert construction["author_regeneration_byte_exact"] is True
        for name,row in construction["sources"].items():guard.capture(support.member(args.runtime,name),row)
        for name,row in construction["qualification_inputs"].items():guard.capture(Path(name),row)
        assert construction["baseline"]["path"]==str(args.baseline)
        guard.capture(args.baseline/"CONSTRUCTION.json",construction["baseline"]["construction"])
        guard.capture(args.baseline/"INSTALLED_CONFIG.json",construction["baseline"]["installed_configuration"])
        guard.capture(construction["baseline"]["installed_executable"]["path"],construction["baseline"]["installed_executable"]["identity"])
        support.components(args.runtime,args.hepta,args.build,construction,guard)
        baseline=json.loads((args.baseline/"CONSTRUCTION.json").read_bytes())
        support.components(args.runtime,args.hepta,args.baseline,baseline,guard)
        sys.path.insert(0,str(args.runtime/"scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        directory=args.output/"full-compiler-readback";directory.mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,directory)
        current=guard.capture(directory/"COMPILER_ADMISSION.json");assert json.loads(current)==compiler.authority
        for root,expected in ((args.build,construction["compiler_admission"]),(args.baseline,baseline["compiler_admission"])):
            previous=json.loads(guard.capture(root/"COMPILER_ADMISSION.json",expected))
            for field in ("source_identity","compiler","profile"):assert previous[field]==compiler.authority[field]
        # The original binding oracle chooses cargo +1.95.0 itself. Bind that
        # ordinary rustup selection plus the actual fixed compiler/Cargo bytes;
        # preserve its original metadata/derive-lock and build commands.
        helper=support.load(args.runtime/(T+"qualify_helper_process.py"),"preflight_original_helper_qualification",guard)
        assert support.pin(guard.capture(args.runtime/(T+"qualify_helper_process.py")))["sha256"]=="54da58af915dae0e3dd3b3020d991df2df67765111f32fd097c48761ccb49b14"
        authority,originals=helper.authority(args.runtime)
        for name,raw in originals.items():guard.capture(args.runtime/name,support.pin(raw))
        rust_inputs=helper.InputGuard()
        rust=helper.rust_context(args,rust_inputs,authority,args.output/"original-installed/oracle")
        cargo=shutil.which("cargo");assert cargo
        cargo_path=Path(cargo).resolve(strict=True);guard.capture(cargo_path)
        guard.capture(args.runtime/"Cargo.toml");guard.capture(args.runtime/"Cargo.lock")
        namespace=support.load(args.runtime/(T+"qualify_installed_preflight.py"),"native_original_installed_preflight",guard)
        path=args.runtime/(T+"qualify_installed_preflight.py");raw=guard.capture(path)
        assert support.pin(raw)["sha256"]==support.PINS[T+"qualify_installed_preflight.py"]
        custody=args.output/"input-custody";custody.mkdir();custody_rows=[]
        def retained(label,raw,source):
            path=custody/(label+"-"+support.pin(raw)["sha256"]+".bin")
            if path.exists():assert path.read_bytes()==raw
            else:path.write_bytes(raw)
            guard.capture(path,support.pin(raw))
            row=dict(kind=label,source=str(source),retained=str(path),identity=support.pin(raw))
            custody_rows.append(row);return row
        # Observe the exact ordinary Cargo calls without changing their argv,
        # environment, limits, derive-lock behavior or original source body.
        original_subprocess=namespace.binding.subprocess
        class OracleProcess:
            def __getattr__(self,name):return getattr(original_subprocess,name)
            def run(self,argv,*positional,**keywords):
                if not argv or str(argv[0])!="cargo":return original_subprocess.run(argv,*positional,**keywords)
                root=Path(keywords["cwd"])
                before={name:(root/name).read_bytes() for name in ("Cargo.toml","Cargo.lock","src/main.rs")}
                for name,value in before.items():retained("oracle-before-"+name.replace("/","_"),value,root/name)
                value=original_subprocess.run(argv,*positional,**keywords)
                assert (root/"Cargo.toml").read_bytes()==before["Cargo.toml"]
                assert (root/"src/main.rs").read_bytes()==before["src/main.rs"]
                if "build" in argv:assert (root/"Cargo.lock").read_bytes()==before["Cargo.lock"]
                for name in before:retained("oracle-after-"+name.replace("/","_"),(root/name).read_bytes(),root/name)
                custody_rows.append(dict(kind="original-cargo-command",argv=list(map(str,argv)),cwd=str(root),
                    original_timeout=keywords.get("timeout"),returncode=value.returncode))
                return value
        namespace.binding.subprocess=OracleProcess()
        original_config=namespace.InstalledConfiguration
        class ObservedConfiguration(original_config):
            def __init__(self,binary,output,path=None):
                before=None if path is None else Path(path).read_bytes()
                if before is not None:retained("installed-configuration-input",before,path)
                guard.capture(binary,construction["baseline"]["installed_executable"]["identity"])
                super().__init__(binary,output,path)
                if before is not None:assert Path(path).read_bytes()==before
        namespace.InstalledConfiguration=ObservedConfiguration
        library_path=support.member(args.build,construction["library"]["path"])
        guard.capture(library_path,construction["library"]["identity"])
        guard.recheck()
        library=ctypes.CDLL(str(library_path))
        anchor=ctypes.create_string_buffer(32);anchor_address=ctypes.addressof(anchor)
        assert anchor_address%8==0
        init=library.test_preflight_anchor_init;init.argtypes=[ctypes.c_void_p];init.restype=ctypes.c_int
        assert init(anchor_address)==0
        anchor_initial=anchor.raw
        native_source=support.selected(raw,"Native",ast.ClassDef)
        native_changes=(
            (b'"record_io","record","profile")\n',b'"record_io","record","profile","metadata")\n'),
            (b'self.new.argtypes=[PTR,QUERY,PTR];',b'self.new.argtypes=[PTR,QUERY,PTR,PTR];'),
            (b'self.owner=self.new(ctypes.addressof(self.images),config.query,id(config))\n',
             b'self.owner=self.new(ctypes.addressof(self.images),config.query,id(config),native_preflight_anchor)\n'))
        native_changed=replace(native_source,native_changes)
        native_file=args.output/"original-Native-private-binding.py";native_file.write_bytes(native_changed);guard.capture(native_file)
        scope,selections=support.loader(args.runtime,guard)
        loaded=[]
        def images(runtime,old_build):
            assert runtime==args.runtime and old_build==args.baseline
            guard.recheck()
            old=scope["load_images"](runtime,args.baseline);new=scope["load_images"](runtime,args.build)
            table={name:old[name] for name in ("preflight","value","params","binding","errno","record_io","record","profile")}
            table.update({name:new[name] for name in ("directory","mkdir","metadata")})
            loaded.extend(old.values());loaded.extend(new.values())
            for name,value in old.items():
                if table.get(name) is not value:value.close()
            guard.recheck();return table
        def bound_library(runtime,output):
            assert runtime==args.runtime
            guard.capture(library_path,construction["library"]["identity"])
            return library,{name:row["sha256"] for name,row in construction["sources"].items()}
        namespace.__dict__.update(native_preflight_anchor=anchor_address,native_preflight_images=images,
            native_preflight_library=bound_library)
        exec(compile(native_changed,str(native_file),"exec"),namespace.__dict__)
        original_step=namespace.Native.step
        def observed_step(owner):
            captures=[]
            for domain in ("native-profile","legacy-profile"):
                path=args.output/"original-installed"/domain/"state/jobs/job-01.json"
                try:metadata=path.lstat()
                except FileNotFoundError:continue
                if not stat.S_ISREG(metadata.st_mode):continue
                descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
                try:
                    parts=[]
                    while True:
                        part=os.read(descriptor,65536)
                        if not part:break
                        parts.append(part)
                    value=b"".join(parts)
                finally:os.close(descriptor)
                retained("record-before-original-step",value,path);captures.append((path,value))
            result=original_step(owner)
            assert all(path.read_bytes()==value for path,value in captures)
            return result
        namespace.Native.step=observed_step
        qualify_source=support.selected(raw,"qualify")
        qualify_changes=(
            (b'    images=startup.load_images(args.runtime,args.build)\n',b'    images=native_preflight_images(args.runtime,args.build)\n'),
            (b'    lib,sources=library(args.runtime,args.output)\n',b'    lib,sources=native_preflight_library(args.runtime,args.output)\n'))
        qualify_changed=replace(qualify_source,qualify_changes)
        qualify_file=args.output/"original-qualify-private-binding.py";qualify_file.write_bytes(qualify_changed);guard.capture(qualify_file)
        exec(compile(qualify_changed,str(qualify_file),"exec"),namespace.__dict__)
        inner=argparse.Namespace(runtime=args.runtime,build=args.baseline,output=args.output/"original-installed")
        namespace.qualify(inner)
        original_result=guard.capture(inner.output/"RESULT.json");report=json.loads(original_result)
        assert report["status"]=="PASS" and len(report["cases"])==52
        assert len(report["original_binding_cases"])==74 and len(report["private_binding_frame_controls"])==6
        assert report["actual_installed_configuration"] and report["actual_native_record_io"]
        assert report["shared_installed_configuration_reinstalled"] is False
        # Capture only completed evidence and the original oracle's inputs and
        # executable, not Cargo incremental caches or transient intermediate IO.
        evidence=[]
        for path in sorted(inner.output.rglob("*")):
            if not path.is_file() or path.is_symlink():continue
            relative=path.relative_to(inner.output)
            if "target" in relative.parts:continue
            evidence.append(dict(path=str(path),identity=support.pin(guard.capture(path))))
        executable=inner.output/"oracle/target/debug/original-process-observation-binding"
        guard.capture(executable)
        assert json.loads((inner.output/"RESULT.json").read_bytes())==report
        assert anchor.raw[:16]==anchor_initial[:16] and anchor.raw[17:]==anchor_initial[17:]
        assert anchor.raw[16] in (0,1,2)
        before=anchor.raw;assert init(anchor_address)==0 and anchor.raw==before
        compiler._recheck();rust_inputs.recheck();guard.recheck()
        assert shutil.which("cargo")==cargo and Path(cargo).resolve(strict=True)==cargo_path
        modules=support.check_loaded_modules(args.runtime,guard)
        result.update(status="PASS",original_report=dict(path=str(inner.output/"RESULT.json"),identity=support.pin(original_result),report=report),
            construction=dict(path=str(args.build/"CONSTRUCTION.json"),identity=support.pin(construction_raw)),
            original_Native=support.pin(native_source),derived_Native=support.pin(native_changed),whole_Native_inverse_exact=True,
            original_qualify=support.pin(qualify_source),derived_qualify=support.pin(qualify_changed),whole_qualify_inverse_exact=True,
            original_case_actions_assertions_and_limits_unchanged=True,original_C_carrier_executed=False,
            metadata_and_mkdir_use_same_anchor=True,ordinary_calls_never_reset_anchor=True,
            final_anchor_value=anchor.raw[16],actual_installed_config_fixture=True,
            actual_native_record_io=True,actual_native_mkdir=True,selected_loader=selections,
            actual_rust_toolchain=rust["report"],rust_inputs=rust_inputs.identities(),
            absent_rust_inputs=sorted(map(str,rust_inputs.missing)),oracle_executable=support.pin(executable.read_bytes()),
            python_import_sources=closure,actual_loaded_runtime_modules=modules,
            evidence=evidence,qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            fixture_and_oracle_custody=custody_rows,
            original_compiler_commands_and_fixture_actions_preserved=True,
            installed_public_route_qualified=False,whole_public_execution_graph_qualified=False)
        guard.recheck()
    except BaseException as error:
        result.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc());raise
    finally:support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",physical_cases=52,original_binding_cases=74,frame_controls=6,output=str(args.output))),flush=True)

if __name__=="__main__":main()
