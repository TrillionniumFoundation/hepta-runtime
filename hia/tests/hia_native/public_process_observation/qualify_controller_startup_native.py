#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run original startup cases on the actual native graph and its original C reference."""
import argparse
import ast
import ctypes
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import time
import traceback
from types import ModuleType

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support
P,T=support.P,support.T
ORIGINAL="a40b00e6fa0f29eb440485a489be96bc0435bbe1f66f3885b57d19b506824030"
ROLE="adb7e8814ca855013bfdc15f6b8df0c7610911e22e5705a658499d532f312c33"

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
    for name in ("runtime","hepta","cold","build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","build"):setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.controller-startup-native-qualification.v1",status="FAIL")
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","RUSTC","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER",
                     "RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","CARGO_TARGET_DIR"):
            assert not os.environ.get(name),name
        assert os.environ.get("RUSTUP_TOOLCHAIN") in (None,"1.95.0")
        guard=support.Guard();guard.capture(Path(__file__));guard.capture(Path(support.__file__))
        assert guard.capture(Path(__file__))==guard.capture(args.runtime/(T+Path(__file__).name))
        assert guard.capture(Path(support.__file__))==guard.capture(args.runtime/(T+"preflight_native_support.py"))
        closure=support.python_closure(args.runtime,[args.runtime/(T+"qualify_startup_carrier.py"),
            args.runtime/(T+"qualify_helper_process.py"),args.runtime/"scripts/public_hia_service_compiler.py"],guard)
        original_raw=guard.capture(args.runtime/(T+"qualify_startup_carrier.py"))
        assert support.pin(original_raw)["sha256"]==ORIGINAL
        assert support.pin(guard.capture(args.runtime/(T+"qualify_controller_role_file.py")))["sha256"]==ROLE
        construction_raw=guard.capture(args.build/"CONSTRUCTION.json");construction=json.loads(construction_raw)
        assert construction["schema"]=="hepta.runtime.controller-startup-native-build.v1"
        assert construction["status"]=="PASS" and construction["all_inputs_terminal_reread"] is True
        assert construction["public_route_qualified"] is False and construction["actual_installed_startup_qualified"] is False
        assert set(construction["components"])=={"controller_startup","controller_role","controller_manifest","sha256","controller_manifest_error","canonical","metadata"}
        for name,row in construction["sources"].items():guard.capture(support.member(args.runtime,name),row)
        for path,row in construction["qualification_inputs"].items():guard.capture(Path(path),row)
        support.components(args.runtime,args.hepta,args.build,construction,guard)
        sys.path.insert(0,str(args.runtime/"scripts"));sys.path.insert(0,str(args.runtime/T))
        from public_hia_service_compiler import CurrentServiceCompiler
        admission=args.output/"full-compiler-readback";admission.mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,admission)
        guard.capture(admission/"COMPILER_ADMISSION.json")
        previous=json.loads(guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
        for field in ("source_identity","compiler","profile"):assert previous[field]==compiler.authority[field]
        helper=support.load(args.runtime/(T+"qualify_helper_process.py"),"startup_native_original_rust_authority",guard)
        assert support.pin(guard.capture(args.runtime/(T+"qualify_helper_process.py")))["sha256"]=="54da58af915dae0e3dd3b3020d991df2df67765111f32fd097c48761ccb49b14"
        authority,originals=helper.authority(args.runtime)
        for name,raw in originals.items():guard.capture(args.runtime/name,support.pin(raw))
        rust_inputs=helper.InputGuard()
        rust=helper.rust_context(args,rust_inputs,authority,args.output/"original-oracle/oracle")
        cargo=shutil.which("cargo");assert cargo
        cargo_path=Path(cargo).resolve(strict=True);guard.capture(cargo_path)
        guard.capture(args.runtime/"Cargo.toml");guard.capture(args.runtime/"Cargo.lock")
        build=support.Build(args.output,guard)
        # Bind the actual cc selected by each unmodified original fixture build.
        cc=shutil.which("cc");assert cc and Path(cc).resolve(strict=True)==build.tools["cc"]
        namespace=support.load(args.runtime/(T+"qualify_startup_carrier.py"),"original_startup_carrier",guard)
        receipt_path=args.runtime/(P+"staged/public_process_controller_role_file_v1_composition.json")
        receipt=json.loads(guard.capture(receipt_path))
        for name,digest in receipt["runtime_references"].items():
            assert support.pin(guard.capture(args.runtime/name))["sha256"]==digest,name
        catalog=guard.capture(args.runtime/"src/mcp/hia_tool_catalog.json")
        custody=args.output/"input-custody";custody.mkdir();custody_rows=[];commands=[]
        def retained(kind,raw,source):
            path=custody/(kind+"-"+support.pin(raw)["sha256"]+".bin")
            if path.exists():assert path.read_bytes()==raw
            else:path.write_bytes(raw)
            guard.capture(path,support.pin(raw))
            custody_rows.append(dict(kind=kind,source=str(source),retained=str(path),identity=support.pin(raw)))
        original_subprocess=namespace.subprocess
        class Process:
            def __getattr__(self,name):return getattr(original_subprocess,name)
            def run(self,argv,*positional,**keywords):
                args0=list(map(str,argv));index=len(commands)
                row=dict(argv=args0,timeout_seconds=keywords.get("timeout"),cwd=str(keywords.get("cwd",Path.cwd())))
                before={};root=Path(keywords["cwd"]) if "cwd" in keywords else None
                if args0[0]=="cargo":
                    assert root is not None
                    for name in ("Cargo.toml","Cargo.lock","src/main.rs","src/hia_tool_catalog.json"):
                        before[name]=(root/name).read_bytes();retained("oracle-before-"+name.replace("/","_"),before[name],root/name)
                created=[]
                # The original test's argv, limits and explicit stream bindings
                # remain unchanged; otherwise retain its ordinary inherited logs.
                options=dict(keywords)
                if not options.get("capture_output"):
                    for stream in ("stdout","stderr"):
                        if stream not in options:
                            path=args.output/(f"command-{index}-"+stream)
                            handle=path.open("xb");options[stream]=handle;created.append((handle,path,stream))
                start=time.monotonic_ns()
                try:value=original_subprocess.run(argv,*positional,**options)
                finally:
                    for handle,_,_ in created:handle.close()
                row.update(exit_code=value.returncode,elapsed_ns=time.monotonic_ns()-start)
                for _,path,stream in created:row[stream]=dict(path=str(path),identity=support.pin(guard.capture(path)))
                for stream in ("stdout","stderr"):
                    data=getattr(value,stream,None)
                    if data is not None:
                        if isinstance(data,str):data=data.encode()
                        retained(f"command-{index}-"+stream,data,args0[0]);row[stream]=support.pin(data)
                if before:
                    for name,data in before.items():
                        after=(root/name).read_bytes()
                        if name!="Cargo.lock" or "build" in args0:assert after==data
                        retained("oracle-after-"+name.replace("/","_"),after,root/name)
                commands.append(row);return value
        proxy=Process();namespace.subprocess=proxy;namespace.original_role.subprocess=proxy
        oracle_dir=args.output/"original-oracle";oracle_dir.mkdir()
        oracle,oracle_source=namespace.startup.make_original(args.runtime,oracle_dir,receipt["runtime_references"])
        guard.capture(oracle)
        for path in oracle_dir.rglob("*"):
            if path.is_file() and "target" not in path.relative_to(oracle_dir).parts:guard.capture(path)
        anchor=ctypes.create_string_buffer(32);anchor_address=ctypes.addressof(anchor)
        library_path=support.member(args.build,construction["library"]["path"])
        guard.capture(library_path,construction["library"]["identity"]);guard.recheck()
        library=ctypes.CDLL(str(library_path))
        init=library.test_startup_anchor_init;init.argtypes=[ctypes.c_void_p];init.restype=ctypes.c_int
        assert anchor_address%8==0 and init(anchor_address)==0
        anchor_initial=anchor.raw
        libc=ctypes.CDLL(None);libc.getauxval.argtypes=[ctypes.c_ulong];libc.getauxval.restype=ctypes.c_ulong
        secure=libc.getauxval(23);assert secure==0,"qualification must remain an ordinary unprivileged process"
        def process_capability():
            # os.environ may legitimately relocate libc's actual environ vector
            # between startup calls. Each call borrows the current live vector.
            environment=ctypes.c_void_p.in_dll(libc,"environ").value
            assert environment
            return (ctypes.c_uint64*3)(environment,secure,anchor_address)
        native_namespace=ModuleType("native_startup_carrier_private_binding")
        native_namespace.__dict__.update(namespace.__dict__)
        native_namespace.__dict__.update(__name__="native_startup_carrier_private_binding",native_startup_process=process_capability)
        carrier_source=support.selected(original_raw,"Carrier",ast.ClassDef)
        carrier_changes=(
            (b'self.run.argtypes = [PTR,PTR,SIZE,PTR,SIZE,PTR,PTR,PTR,SIZE,PTR]',b'self.run.argtypes = [PTR,PTR,SIZE,PTR,SIZE,PTR,PTR,PTR,SIZE,PTR,PTR]'),
            (b'self.functions = (PTR*5)',b'self.functions = (PTR*7)'),
            (b'"controller_startup","controller_role","controller_manifest","sha256","controller_manifest_error")))',
             b'"controller_startup","controller_role","controller_manifest","sha256","controller_manifest_error","canonical","metadata")))'),
            (b'        code = self.run(ctypes.addressof(self.functions)',b'        process = native_startup_process()\n        code = self.run(ctypes.addressof(self.functions)'),
            (b'ctypes.addressof(mapping), ctypes.addressof(trace), 128, ctypes.addressof(used))',
             b'ctypes.addressof(mapping), ctypes.addressof(trace), 128, ctypes.addressof(used), ctypes.addressof(process))'))
        carrier_changed=replace(carrier_source,carrier_changes)
        carrier_file=args.output/"original-Carrier-private-binding.py";carrier_file.write_bytes(carrier_changed);guard.capture(carrier_file)
        exec(compile(carrier_changed,str(carrier_file),"exec"),native_namespace.__dict__)
        def private_build(inputs,carrier):
            for path in inputs:guard.capture(path,construction["sources"][str(path.relative_to(args.runtime))])
            row=next(row for row in construction["commands"] if row["argv"][0]==str(build.tools["ld"]) and "-shared" in row["argv"])
            argv=list(row["argv"]);argv[argv.index("-o")+1]=str(carrier)
            for item in argv[argv.index("-o")+2:]:guard.capture(Path(item))
            build.run("native-private-relink",argv)
            assert guard.capture(carrier)==guard.capture(library_path)
            return argv
        native_namespace.native_private_build=private_build
        main_source=support.selected(original_raw,"main")
        main_changes=((b'    command = ["cc", "-shared", "-fPIC", "-Wl,-z,noexecstack", "-Wall", "-Wextra",\n'
                       b'               "-Werror", "-o", str(carrier), *map(str, inputs)]\n'
                       b'    subprocess.run(command, check=True)\n',
                       b'    command = native_private_build(inputs,carrier)\n'),)
        main_changed=replace(main_source,main_changes)
        main_file=args.output/"original-main-private-binding.py";main_file.write_bytes(main_changed);guard.capture(main_file)
        exec(compile(main_changed,str(main_file),"exec"),native_namespace.__dict__)
        original_argv=sys.argv
        reports={}
        try:
            for label,module in (("original-c-carrier",namespace),("native-text-carrier",native_namespace)):
                output=args.output/label
                sys.argv=[str(args.runtime/(T+"qualify_startup_carrier.py")),"--runtime",str(args.runtime),
                    "--build",str(args.build),"--receipt",str(receipt_path),"--output",str(output),"--original",str(oracle)]
                module.main()
                raw=guard.capture(output/"RESULT.json");inner=json.loads(raw)
                assert inner["status"]=="PASS" and len(inner["cases"])==8
                reports[label]=dict(path=str(output/"RESULT.json"),identity=support.pin(raw),report=inner)
        finally:sys.argv=original_argv
        # Exercise actual canonicalization and actual process-environment reads
        # through both complete carriers, including side effects and FD cleanup.
        extra=args.output/"actual-boundaries";extra.mkdir()
        reference=namespace.Carrier(args.runtime,args.build,args.output/"original-c-carrier/controller-startup-carrier.so",receipt,catalog)
        native=native_namespace.Carrier(args.runtime,args.build,library_path,receipt,catalog)
        rows=[];before_fds=set(os.listdir("/proc/self/fd"))
        try:
            elf=(args.output/"native-text-carrier/real-role-test.elf").read_bytes()
            files=namespace.startup.make_release(extra/"valid",receipt["role_order"],catalog,elf,26)
            manifest=extra/"valid"/receipt["role_order"][0]
            pin=namespace.startup.write_manifest(manifest,files)
            def compare(label,path,digest=pin,capacity=131152):
                observed=[]
                for runner in (reference,native):
                    cell=ctypes.c_void_p();owner,state,events=runner.invoke(path,digest,cell,capacity)
                    try:observed.append(dict(state=state,effects=events,installed=owner is not None))
                    finally:
                        if owner is not None:runner.retire(owner,cell)
                    assert not cell.value and set(os.listdir("/proc/self/fd"))==before_fds
                assert observed[0]==observed[1],(label,observed)
                rows.append(dict(case=label,reference=observed[0],native=observed[1]))
            compare("valid-current-environment",manifest)
            for label,path in (("empty",""),("root","/"),("relative","rel/manifest"),
                ("missing-parent",extra/"absent"/"manifest"),("non-directory-parent",str(manifest)+"/child"),
                ("missing-manifest",manifest.parent/"absent"),("final-slash",str(manifest)+"/"),
                ("repeated-separators",str(manifest.parent)+"//./"+manifest.name)):
                compare(label,path)
            alias=extra/"parent-alias";alias.symlink_to(manifest.parent,target_is_directory=True)
            compare("symlink-parent",alias/manifest.name)
            link=manifest.parent/"manifest-alias";link.symlink_to(manifest.name)
            compare("symlink-final",link)
            raw_name=os.fsdecode(os.fsencode(manifest.parent)+b"/raw-\xfe.json")
            Path(raw_name).write_bytes(manifest.read_bytes());compare("non-utf8-basename",raw_name)
            compare("wrong-manifest-pin",manifest,"x"*64)
            # All original fixed environment names; no value is serialized.
            startup_receipt=json.loads(guard.capture(args.runtime/(P+"staged/public_process_controller_startup_v1_composition.json")))
            for name in startup_receipt["environment_order"]:
                assert name not in os.environ
                os.environ[name]=""
                try:compare("present-even-empty-"+name,"",pin)
                finally:del os.environ[name]
            malformed=extra/"typed-malformed.json";malformed.write_bytes(b'{"schema":1.234567890123456789,"files":{}}')
            digest=namespace.sha(malformed.read_bytes())
            compare("typed-diagnostic",malformed,digest)
            compare("typed-diagnostic-short-no-prefix",malformed,digest,80)
        finally:reference.close();native.close()
        assert set(os.listdir("/proc/self/fd"))==before_fds
        evidence=[];links={}
        for path in sorted(args.output.rglob("*")):
            relative=path.relative_to(args.output)
            if "target" in relative.parts or path==args.output/"RESULT.json":continue
            metadata=path.lstat()
            if stat.S_ISREG(metadata.st_mode):evidence.append(dict(path=str(path),identity=support.pin(guard.capture(path))))
            elif stat.S_ISLNK(metadata.st_mode):links[str(path)]=os.readlink(path)
        assert all(os.readlink(path)==target for path,target in links.items())
        assert anchor.raw[:16]==anchor_initial[:16] and anchor.raw[17:]==anchor_initial[17:]
        assert anchor.raw[16] in (0,1,2)
        old=anchor.raw;assert init(anchor_address)==0 and anchor.raw==old
        compiler._recheck();rust_inputs.recheck();build.recheck();guard.recheck()
        assert shutil.which("cargo")==cargo and Path(cargo).resolve(strict=True)==cargo_path
        assert shutil.which("cc")==cc and Path(cc).resolve(strict=True)==build.tools["cc"]
        modules=support.check_loaded_modules(args.runtime,guard)
        result.update(status="PASS",original_reports=reports,actual_boundary_comparisons=rows,
            original_Carrier=support.pin(carrier_source),derived_Carrier=support.pin(carrier_changed),whole_Carrier_inverse_exact=True,
            original_main=support.pin(main_source),derived_main=support.pin(main_changed),whole_main_inverse_exact=True,
            original_case_actions_assertions_and_limits_unchanged=True,original_C_carrier_executed=True,
            original_startup_oracle_source=oracle_source,original_startup_oracle_executable=support.pin(oracle.read_bytes()),
            construction=dict(path=str(args.build/"CONSTRUCTION.json"),identity=support.pin(construction_raw)),
            native_shared_library_relinked_byte_exact=True,actual_process_environment_qualified=True,
            actual_secure_execution_mode=secure,metadata_uses_one_shared_anchor=True,ordinary_calls_never_reset_anchor=True,
            final_anchor_value=anchor.raw[16],actual_rust_toolchain=rust["report"],rust_inputs=rust_inputs.identities(),
            absent_rust_inputs=sorted(map(str,rust_inputs.missing)),python_import_sources=closure,
            actual_loaded_runtime_modules=modules,fixture_and_oracle_custody=custody_rows,
            original_commands=commands,native_commands=build.rows,evidence=evidence,fixture_symlinks=links,
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            private_startup_transactions_qualified=True,public_route_qualified=False,installed_public_process_anchor_qualified=False)
        guard.recheck()
    except BaseException as error:
        result.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc());raise
    finally:support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",original_cases_each=8,actual_boundary_comparisons=len(rows),output=str(args.output))),flush=True)
if __name__=="__main__":main()
