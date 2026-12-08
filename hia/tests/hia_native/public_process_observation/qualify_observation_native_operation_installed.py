#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind real startup, release cache, typed preparation and native observation.

The original 26 preparation cases, four physical observations and 24 retained
child deliveries execute unchanged. Their startup is the new native carrier,
not the former C fixture. Extra operation requests borrow the same installed
cell and process anchor. A private actor endpoint exposes its actual submitted
wire to the original physical typed-entry check; it is not an SSH actor gate.
"""
import argparse
import ast
import ctypes
import importlib
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import traceback
from types import ModuleType

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support
import qualify_observation_native_operation as reference
import qualify_observation_native_operation_carrier as carrier
import release_prepare_native_support as prepare_support
import qualify_release_prepare_native as prepare_gate

P,T=support.P,support.T
PTR,U64,U32=ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint32
ORIGINAL_PREPARE="820443a32d80cdbf80f2f104586091ca52e531c5d8b67afefedb0e45487be5f2"
ORIGINAL_STARTUP="a40b00e6fa0f29eb440485a489be96bc0435bbe1f66f3885b57d19b506824030"
PREPARE_SUPPORT="f74e025b897b6be7db7f1b907bd65f73c2201d832faff6b88b0d9a9d0bb44fbd"
PREPARE_GATE="07aa04e11902442cd3a6827f5711d98468cef757f94ba02d89fa2d4687c1da61"

class Guard(support.Guard):
    def __init__(self):
        super().__init__();self.files=self.raw

def inverse(raw,changes):
    changed=raw
    for before,after in changes:
        assert changed.count(before)==1,(before,changed.count(before))
        changed=changed.replace(before,after)
    restored=changed
    for before,after in reversed(changes):
        assert restored.count(after)==1
        restored=restored.replace(after,before)
    assert restored==raw
    return changed,dict(original=support.pin(raw),derived=support.pin(changed),
        changes=[[a.decode(),b.decode()] for a,b in changes],whole_source_inverse_exact=True)

def capture_build(args,root,guard,compiler,schema,builder_name):
    raw=guard.capture(root/"CONSTRUCTION.json");receipt=json.loads(raw)
    assert receipt["status"]=="PASS" and receipt["schema"]==schema
    assert receipt["all_inputs_terminal_reread"] and not receipt["public_route_qualified"]
    builder=support.load(args.runtime/(T+builder_name),"installed_operation_"+builder_name[:-3],guard)
    if builder_name=="build_observation_native_operation.py":
        assert set(receipt["sources"])==builder.SOURCES
        assert set(receipt["components"])==set(builder.COMPONENTS)
        assert all(row["source_path"]==builder.COMPONENTS[name] for name,row in receipt["components"].items())
    else:
        expected=dict(builder.MODULES,sha256=str(args.hepta/"examples/hia_bootstrap/sha256.hepta"))
        assert set(receipt["components"])==set(expected)
        assert all(row["source_path"]==expected[name] for name,row in receipt["components"].items())
    for name,row in receipt["sources"].items():guard.capture(args.runtime/name,row)
    for name,row in receipt["qualification_inputs"].items():guard.capture(Path(name),row)
    support.components(args.runtime,args.hepta,root,receipt,guard)
    prior=json.loads(guard.capture(root/"COMPILER_ADMISSION.json",receipt["compiler_admission"]))
    for field in ("source_identity","compiler","profile","source_inputs","cold_receipt","original_physical_phase_readback"):
        assert prior[field]==compiler.authority[field],field
    return receipt,support.pin(raw)

def operation_probe(args,guard,build,modules,scope,oracle,original,runner,native,old,row,
                    direct,manifest,pin,owner,cell,library,records):
    """Every public-shaped input below still uses a private actor endpoint.
    The actual cache and sealed image capabilities come solely from startup.
    """
    lib=carrier.functions(library)
    lib.operation_installed_capture_result.argtypes=[PTR,U64,PTR,U64,U64]
    lib.operation_installed_capture_result.restype=ctypes.c_int
    funcs=(PTR*13)(*[modules[n]._address for n in ("operation","materialize","command","result","value","error")],
        *list(native.functions))
    cache=lib.runtime_controller_release_cache_new
    cache.argtypes=[PTR];cache.restype=PTR
    release_cache=cache(ctypes.byref(cell));assert release_cache
    free_cache=lib.runtime_controller_release_cache_free;free_cache.argtypes=[PTR];free_cache.restype=None
    pure=reference.Pure(modules,scope)
    Runner,runner_proof=reference.runner_type(args,guard)
    transcript_runner=Runner(args,guard,modules["operation"],scope)
    fake_driver=object.__new__(carrier.Driver);fake_driver.lib=lib
    root=args.output/"operation-observations";root.mkdir()
    borrowed=[];fd_before=set(os.listdir("/proc/self/fd"))
    try:
        specs=[("installed-read",False,None,False),("installed-status-snapshot",True,None,False),
            ("installed-missing-profile",False,"missing",False),
            ("installed-last-pin",False,"pin",False),
            ("installed-invalid-last-path",False,"path",False),
            ("installed-pending-drop",False,None,True)]
        for label,status,change,drop in specs:
            value=row(label,status,False)
            if change=="missing":value["configured"]=None
            elif change=="pin":value["configured"]["launcher"]["pin"]="f"*64
            elif change=="path":value["configured"]["launcher"]["path"]="relative"
            expected_prepare=old.ask(value)
            prepared,segments,effects=native.invoke(value)
            assert prepared==expected_prepare,(label,prepared,expected_prepare)
            t=reference.Transcript(pure,oracle,kind=2 if status else 1,stdout=b"null")
            t.profile=original.admission.profile(value);t.payload=original.payload(value)
            if "error" in prepared:
                t.preparation_error=prepared["error"].encode()
                t.prepared=b"PJNPR001"+reference.words(1,0,0,len(t.preparation_error),0,0,0)+t.preparation_error
                t.image=b"";t.epoch=0
            else:
                t.header,expected_view,body=segments
                assert body==t.payload
                t.image=ctypes.string_at(expected_view.address,expected_view.size)
                t.epoch=expected_view.epoch;t.command=prepared["command"].encode()
                t.prepared=b"PJNPR001"+reference.words(0,len(t.command),96,len(t.payload),
                    len(t.image),t.epoch,2)+t.command+t.header+t.payload
            t.request=b"PJONOQ01"+reference.words(t.kind,len(t.target),len(t.profile),len(t.payload),0,0,0)
            t.request+=t.target+t.profile+t.payload
            keep=carrier.Driver.fixture(fake_driver,t,pending=100 if drop else 1)
            p=lib.operation_api_new(funcs,release_cache,lib.operation_test_hub());assert p
            request=ctypes.create_string_buffer(t.request);view=carrier.View();capture_keep=[]
            try:
                assert lib.operation_api_start(p,request,len(t.request))==0
                first=lib.operation_api_poll(p,ctypes.byref(view))
                counts=list(struct.unpack("<4Q",ctypes.string_at(p+488,32)))
                assert counts[:2]==[1,1]
                actual_trace=carrier.stats(lib)
                assert actual_trace[0]==1 and actual_trace[1]==0 and actual_trace[16]==0
                physical=None
                if t.preparation_error is None:
                    assert first==reference.WAIT and not view.bytes and not view.extent
                    assert counts[2:]==[1,24] and actual_trace[2:5]==[1,1,0]
                    pointer,size,epoch,role=struct.unpack("<4Q",ctypes.string_at(p+392,32))
                    assert pointer and (size,epoch,role)==(len(t.image),t.epoch,2)
                    assert original.release.readonly(pointer,size)
                    assert ctypes.string_at(pointer,size)==t.image
                    borrowed.append((pointer,size,t.image))
                    submitted=carrier.span(lib,"input")
                    assert submitted==t.header+t.image+t.payload
                    for suffix,data in (("wire",submitted),("command",carrier.span(lib,"command"))):
                        path=root/(label+"."+suffix);path.write_bytes(data);guard.capture(path)
                    assert actual_trace[5:7]==list(struct.unpack_from("<2Q",t.deadline,16))
                    if drop:
                        assert lib.operation_api_reset(p)==reference.INVALID
                        assert lib.operation_api_drop(p)==0
                        assert lib.operation_api_poll(p,ctypes.byref(view))==reference.CANCELLED
                        assert not view.bytes and not view.extent
                        assert carrier.stats(lib)[4]==1 and not carrier.stats(lib)[15]
                        assert ctypes.string_at(pointer,size)==t.image
                        records.append(dict(case=label,status="PASS",one_original_deadline=True,
                            same_installed_cache_loan_retained_after_caller_drop=True,
                            clock_prepare_submit_counts=counts,physical_actor_join_qualified=False))
                        continue
                    # The complete original typed-entry function executes the
                    # byte-identical command and wire captured at submit above.
                    actual_view=original.release.View(pointer,size,epoch,role)
                    physical=original.physical_output((t.header,actual_view,t.payload),t.command.decode(),
                        direct,t.payload,root,label,status)
                    t.stdout=guard.capture(root/(label+".stdout"))
                    capture_keep=[ctypes.create_string_buffer(t.stdout),ctypes.create_string_buffer(b"")]
                    assert lib.operation_installed_capture_result(capture_keep[0],len(t.stdout),capture_keep[1],0,0)==0
                    assert lib.operation_api_poll(p,ctypes.byref(view))==32
                else:
                    assert first==32 and counts[2]==0 and actual_trace[2:5]==[0,0,0]
                raw=ctypes.string_at(view.bytes,view.extent)
                expected=transcript_runner.drive(label+"-actual-capability-HIA-reference",t,work_size=0)
                assert (view.code,raw)==(expected["return_word"],expected["result_bytes"])
                original_code,original_bytes=t.expected()
                assert (view.code,raw)==(original_code,original_bytes)
                if t.preparation_error is None:
                    encoded=t.encoded;count=reference.word(encoded,16)
                    assert carrier.span(lib,"command")==encoded[64:64+count]
                    assert carrier.span(lib,"input")==encoded[64+count:]
                    assert carrier.stats(lib)[2:5]==[1,2,1]
                observed=carrier.stats(lib);after=carrier.View()
                assert lib.operation_api_poll(p,ctypes.byref(after))==view.code
                assert (after.bytes,after.extent,after.code)==(view.bytes,view.extent,view.code)
                assert carrier.stats(lib)==observed
                assert list(struct.unpack("<4Q",ctypes.string_at(p+488,32)))==counts
                output=ctypes.create_string_buffer(len(raw));ctypes.memset(output,0xa5,len(raw));used=U64(99)
                assert lib.operation_api_result(p,output,len(raw)-1,ctypes.byref(used))==reference.SHORT
                assert used.value==0 and output.raw==b"\xa5"*len(raw)
                assert lib.operation_api_result(p,output,len(raw),ctypes.byref(used))==view.code
                assert used.value==len(raw) and output.raw==raw
                path=root/(label+".result");path.write_bytes(raw);guard.capture(path)
                records.append(dict(case=label,status="PASS",result=support.pin(raw),
                    complete_original_rust_preparation_match=True,complete_original_rust_decode_match=True,
                    one_clock_before_actual_prepare=True,clock_prepare_submit_counts=counts,
                    same_original_absolute_deadline=True,physical=physical,
                    completed_result_and_short_output_do_not_repeat_effects=True))
            finally:
                if lib.operation_api_reset(p)!=0:assert lib.operation_api_drop(p)==0
                assert lib.operation_api_free(p)==0
                lib.operation_test_cleanup();del keep,capture_keep
            assert request.raw==t.request+b"\0"
        assert len(records)==6 and len(borrowed)==3
        assert len({(p,n) for p,n,_ in borrowed})==1
        for p,n,data in borrowed:assert ctypes.string_at(p,n)==data and original.release.readonly(p,n)
    finally:
        free_cache(release_cache)
    assert set(os.listdir("/proc/self/fd"))==fd_before
    return dict(rows=records,reference_runner=runner_proof,reference_calls=transcript_runner.calls,
        pure_calls=pure.calls,one_immutable_observer_cache_across_requests_and_drop=True,
        real_installed_cell=True,actual_new_startup=True,actual_actor_qualified=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","startup-build","operation-build","physical-stage","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","build","startup_build","operation_build","physical_stage"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.observation-native-operation-installed.v1",status="FAIL")
    modules={};live_images=[]
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        for name,value in os.environ.items():
            assert not (value and (name.startswith(("CARGO_PROFILE_","CARGO_TARGET_","CARGO_BUILD_")) or
                name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","RUSTC","RUSTFLAGS","RUSTC_WRAPPER",
                    "RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS","RUSTC_BOOTSTRAP"))),name
        guard=Guard();guard.capture(Path(__file__));guard.capture(Path(support.__file__))
        assert guard.capture(Path(__file__))==guard.capture(args.runtime/(T+Path(__file__).name))
        assert support.pin(guard.capture(Path(prepare_support.__file__)))["sha256"]==PREPARE_SUPPORT
        assert support.pin(guard.capture(Path(prepare_gate.__file__)))["sha256"]==PREPARE_GATE
        closure=support.python_closure(args.runtime,[args.runtime/(T+name) for name in (
            Path(__file__).name,"qualify_observation_prepare.py","qualify_startup_carrier.py",
            "qualify_release_prepare_native.py","qualify_observation_native_operation_carrier.py",
            "build_controller_startup_native.py","build_observation_native_operation.py")]+
            [args.runtime/"scripts/public_hia_service_compiler.py"],guard)
        for name,pin in prepare_gate.PRODUCTION_PINS.items():
            assert support.pin(guard.capture(args.runtime/(P+name)))["sha256"]==pin,name
        for name,pin in prepare_support.METADATA_PINS.items():
            assert support.pin(guard.capture(args.runtime/(P+name)))["sha256"]==pin,name
        for name,(size,digest) in prepare_support.STAGE_PINS.items():
            guard.capture(args.physical_stage/name,dict(bytes=size,sha256=digest))
        sys.path.insert(0,str(args.runtime/"scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        readback=args.output/"full-compiler-readback";readback.mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,readback)
        guard.capture(readback/"COMPILER_ADMISSION.json")
        startup_receipt,startup_identity=capture_build(args,args.startup_build,guard,compiler,
            "hepta.runtime.controller-startup-native-build.v1","build_controller_startup_native.py")
        operation_receipt,operation_identity=capture_build(args,args.operation_build,guard,compiler,
            "hepta.runtime.observation-native-operation-build.v1","build_observation_native_operation.py")
        prepare_receipt,_,packers=prepare_support.capture_construction(args,guard,compiler)
        for name in ("controller_startup","controller_role_file","controller_manifest","controller_release","observation_prepare"):
            path=args.runtime/(P+"staged/public_process_"+name+"_v1_composition.json")
            composition=json.loads(guard.capture(path))
            for relative,digest in composition.get("runtime_references",{}).items():
                assert support.pin(guard.capture(args.runtime/relative))["sha256"]==digest,relative
        build=support.Build(args.output,guard)
        original_read=guard.capture(args.runtime/"asm/public_read_ssh.S",carrier.ORIGINAL_READ)
        direct=guard.capture(args.runtime/(P+"observation_direct_native_bridge.S"),carrier.DIRECT)
        assembly=guard.capture(args.runtime/(P+"observation_native_operation_bridge.S"))
        projection=support.load(args.runtime/(P+"observation_native_operation_projection.py"),"installed_operation_projection",guard)
        derived,projection_proof=projection.derive(guard.capture(args.runtime/(P+"observation_preflight_native_bridge.S")))
        assert derived==assembly
        combined=args.output/"operation-with-private-actor.S"
        combined.write_bytes(carrier.CONSTANTS+b".equ HIA_OBSERVATION_CLOCK_TEST,1\n"+original_read+b"\n"+direct+b"\n"+assembly)
        guard.capture(combined)
        canonical=args.startup_build/"startup-common-canonical.S"
        assert support.pin(guard.capture(canonical))==startup_receipt["canonical_common"]["assembly"]
        paths=[canonical,combined]+[args.runtime/(P+n) for n in (
            "controller_startup_native_bridge.S","controller_startup_effect_native_bridge.S",
            "controller_role_file_native_bridge.S","controller_release_native_bridge.S",
            "observation_capture_native_bridge.S","observation_prepare_native_bridge.S",
            "statx_metadata_native_bridge.S","statx_availability_native_bridge.S")]+[
            args.runtime/(T+"observation_native_operation_installed_test.c"),
            args.runtime/(T+"observation_native_operation_test_actor.S")]
        for path in paths:guard.capture(path)
        includes=["-I",str(args.runtime/P),"-I",str(args.runtime/T)]
        dependency=build.run("actual-test-header-dependencies",[build.tools["cc"],"-M","-MT","installed-native",*includes,paths[-2]])
        tokens=shlex.split(dependency.decode().replace("\\\n"," "));assert tokens[0]=="installed-native:"
        for name in tokens[1:]:guard.capture(Path(name).resolve(strict=True))
        scope,selections=support.loader(args.runtime,guard);guard.recheck()
        modules=scope["load_images"](args.runtime,args.operation_build)
        oracle=reference.original.Oracle(args,guard,build)
        rust=prepare_gate.rust_tools(args,guard,build)
        original=importlib.import_module("qualify_observation_prepare")
        startup_module=importlib.import_module("qualify_startup_carrier")
        original_startup=guard.capture(args.runtime/(T+"qualify_startup_carrier.py"))
        assert support.pin(original_startup)["sha256"]==ORIGINAL_STARTUP
        anchor=ctypes.create_string_buffer(32);anchor_address=ctypes.addressof(anchor)
        assert anchor_address%8==0
        libc=ctypes.CDLL(None);libc.getauxval.argtypes=[ctypes.c_ulong];libc.getauxval.restype=ctypes.c_ulong
        secure=libc.getauxval(23);assert secure==0
        def process_capability():
            environment=ctypes.c_void_p.in_dll(libc,"environ").value;assert environment
            return (U64*3)(environment,secure,anchor_address)
        def installed_images():
            left=scope["load_images"](args.runtime,args.build)
            right=scope["load_images"](args.runtime,args.startup_build)
            for name,image in right.items():
                if name in left:
                    assert prepare_receipt["components"][name]["image_identity"]==startup_receipt["components"][name]["image_identity"]
                    image.close()
                else:left[name]=image
            live_images.append(left)
            return left
        carrier_part=support.selected(original_startup,"Carrier",ast.ClassDef)
        carrier_changes=[
            (b"self.images = startup.load_images(runtime,build)",b"self.images = _installed_images()"),
            (b"self.run.argtypes = [PTR,PTR,SIZE,PTR,SIZE,PTR,PTR,PTR,SIZE,PTR]",b"self.run.argtypes = [PTR,PTR,SIZE,PTR,SIZE,PTR,PTR,PTR,SIZE,PTR,PTR]"),
            (b"self.functions = (PTR*5)",b"self.functions = (PTR*7)"),
            (b'"controller_startup","controller_role","controller_manifest","sha256","controller_manifest_error")))',
             b'"controller_startup","controller_role","controller_manifest","sha256","controller_manifest_error","canonical","metadata")))'),
            (b"        code = self.run(ctypes.addressof(self.functions)",b"        process = _installed_process()\n        code = self.run(ctypes.addressof(self.functions)"),
            (b"ctypes.addressof(mapping), ctypes.addressof(trace), 128, ctypes.addressof(used))",
             b"ctypes.addressof(mapping), ctypes.addressof(trace), 128, ctypes.addressof(used), ctypes.addressof(process))")]
        carrier_source,carrier_proof=inverse(carrier_part,carrier_changes)
        carrier_path=args.output/"original-Carrier-installed-binding.py";carrier_path.write_bytes(carrier_source);guard.capture(carrier_path)
        carrier_scope=dict(vars(startup_module),_installed_images=installed_images,_installed_process=process_capability)
        exec(compile(carrier_source,str(carrier_path),"exec"),carrier_scope)
        NativeCarrier=carrier_scope["Carrier"]
        installations=[];retained={};instances=[];probe_rows=[];probes=[]
        custody=args.output/"installed-input-custody";custody.mkdir()
        def saved(label,raw):
            path=custody/(label+"-"+support.pin(raw)["sha256"]+".bin")
            if path.exists():assert path.read_bytes()==raw
            else:path.write_bytes(raw)
            guard.capture(path)
            return dict(path=str(path),identity=support.pin(raw))
        def factory(runtime,build_path,binary,receipt,catalog):
            guard.capture(binary);runner=NativeCarrier(runtime,build_path,binary,receipt,catalog)
            init=runner.library.operation_installed_anchor_init;init.argtypes=[PTR];init.restype=ctypes.c_int
            assert init(anchor_address)==0
            bind=runner.library.operation_installed_bind;bind.argtypes=[PTR,PTR];bind.restype=ctypes.c_int
            assert bind(runner.images["metadata"]._address,anchor_address)==0
            instances.append((runner,binary,anchor.raw))
            invoke,retire=runner.invoke,runner.retire
            def observed_invoke(path,pin_value,cell,*rest,**kw):
                snapshot={p:p.read_bytes() for p in sorted(path.parent.iterdir()) if p.is_file()}
                owner,state,events=invoke(path,pin_value,cell,*rest,**kw)
                assert snapshot=={p:p.read_bytes() for p in snapshot}
                record=dict(path=str(path),expected_pin=pin_value,state=state,effects=events,
                    files={p.name:saved("startup-input-"+p.name,raw) for p,raw in snapshot.items()})
                if owner is not None:
                    leases={}
                    for ordinal in range(2,20):
                        fd,held=struct.unpack("<2Q",owner.read(16,512+80*ordinal))
                        if held:
                            n=os.fstat(fd).st_size;raw=os.pread(fd,n,0);assert len(raw)==n
                            leases[ordinal]=(fd,raw)
                            record.setdefault("sealed_roles",{})[str(ordinal)]=saved("sealed-"+str(ordinal),raw)
                    retained[owner.address]=leases
                installations.append(record)
                return owner,state,events
            def observed_retire(owner,cell):
                for ordinal,(fd,raw) in retained.pop(owner.address).items():
                    assert os.fstat(fd).st_size==len(raw) and os.pread(fd,len(raw),0)==raw,ordinal
                return retire(owner,cell)
            runner.invoke=observed_invoke;runner.retire=observed_retire
            return runner
        def probe(runner,native,old,row,direct,manifest,pin,owner,cell):
            assert len(instances)==1 and instances[0][0] is runner
            probes.append(operation_probe(args,guard,build,modules,scope,oracle,original,runner,native,old,row,
                direct,manifest,pin,owner,cell,instances[0][1],probe_rows))
        raw=guard.capture(args.runtime/(T+"qualify_observation_prepare.py"))
        assert support.pin(raw)["sha256"]==ORIGINAL_PREPARE
        part=support.selected(raw,"main")
        tree=ast.parse(part)
        assignment=next(node for node in tree.body[0].body if isinstance(node,ast.Assign)
            and isinstance(node.targets[0],ast.Name) and node.targets[0].id=="files")
        old_inputs=ast.get_source_segment(part.decode(),assignment).encode()
        changes=[(old_inputs,b"files=_installed_carrier_sources(source)"),
            (b"*map(str,files)]",b"*_installed_cc_flags,*map(str,files)]"),
            (b"runner=startup_carrier.Carrier(args.runtime,args.build,library,composition,catalog)",
             b"runner=_installed_carrier(args.runtime,args.build,library,composition,catalog)"),
            (b"        delivery=direct_delivery(native,first)",b"        delivery=direct_delivery(native,first)\n"
             b"        _operation_installed_probe(runner,native,old,row,direct,manifest,pin,owner,cell)")]
        changed,main_proof=inverse(part,changes)
        main_path=args.output/"original-prepare-main-installed-binding.py";main_path.write_bytes(changed);guard.capture(main_path)
        namespace=dict(vars(original),_installed_carrier_sources=lambda unused:paths,
            _installed_carrier=factory,_installed_cc_flags=[*includes,"-Wl,-z,defs"],_operation_installed_probe=probe)
        exec(compile(changed,str(main_path),"exec"),namespace)
        commands=prepare_gate.Commands(args,guard)
        gate=args.output/"original-prepare"
        for parent in (gate,gate/"oracle"):
            for name in ("config","config.toml"):guard.missing(parent/".cargo"/name)
        original_oracle=original.release.Oracle;prepare_oracle_streams=[]
        class Stream:
            def __init__(self,underlying,capture):self.underlying=underlying;self.capture=capture
            def write(self,data):
                n=self.underlying.write(data);self.capture.append(data[:n]);return n
            def readline(self,*args):
                data=self.underlying.readline(*args);self.capture.append(data);return data
            def __getattr__(self,name):return getattr(self.underlying,name)
        class PrepareOracle(original_oracle):
            def __init__(self,binary,manifest=None,pin=None):
                guard.capture(binary)
                root=binary.parent.parent.parent
                for name in ("Cargo.toml","Cargo.lock","src/main.rs","src/hia_tool_catalog.json"):
                    guard.capture(root/name)
                super().__init__(binary,manifest,pin)
            def ask(self,row):
                incoming=[];outgoing=[]
                before_in,before_out=self.process.stdin,self.process.stdout
                self.process.stdin,self.process.stdout=Stream(before_in,incoming),Stream(before_out,outgoing)
                try:answer=super().ask(row)
                finally:self.process.stdin,self.process.stdout=before_in,before_out
                request,response=b"".join(incoming),b"".join(outgoing)
                assert request==json.dumps(row).encode()+b"\n" and json.loads(response)==answer
                index=len(prepare_oracle_streams)
                prepare_oracle_streams.append(dict(
                    request=saved("prepare-oracle-"+str(index)+"-stdin",request),
                    response=saved("prepare-oracle-"+str(index)+"-stdout",response)))
                return answer
        argv=[str(args.runtime/(T+"qualify_observation_prepare.py")),"--runtime",str(args.runtime),"--build",str(args.build),
            "--physical-stage",str(args.physical_stage),"--fresh-observers",str(args.build/"native-observers"),"--output",str(gate)]
        previous_argv=sys.argv;previous_run=subprocess.run
        try:
            sys.argv=argv;subprocess.run=commands;original.release.Oracle=PrepareOracle;namespace["main"]()
        finally:
            sys.argv=previous_argv;subprocess.run=previous_run;original.release.Oracle=original_oracle
        assert not retained and len(instances)==len(probes)==1
        inner_raw=guard.capture(gate/"RESULT.json");inner=json.loads(inner_raw)
        assert inner["status"]=="PASS" and len(inner["cases"])==26 and len(inner["physical"])==4
        assert inner["retained_hia_delivery"]["child_calls"]==24
        initial=instances[0][2]
        assert anchor.raw[:16]==initial[:16] and anchor.raw[17:]==initial[17:] and anchor.raw[16] in (1,2)
        for path in sorted(args.output.rglob("*")):
            if path.is_file() and not path.is_symlink() and "target" not in path.relative_to(args.output).parts:
                guard.capture(path)
        oracle.recheck();compiler._recheck();build.recheck();guard.recheck()
        loaded=support.check_loaded_modules(args.runtime,guard)
        result.update(status="PASS",startup_construction=startup_identity,operation_construction=operation_identity,
            prepare_construction=support.pin(guard.capture(args.build/"CONSTRUCTION.json")),native_packers=packers,
            native_operation_projection=projection_proof,original_Carrier_projection=carrier_proof,
            original_prepare_main_projection=main_proof,original_prepare_report=inner,
            original_prepare_report_identity=support.pin(inner_raw),original_prepare_argv=argv,
            operation=probes[0],installations=installations,final_shared_anchor_state=anchor.raw[16],
            original_case_actions_assertions_and_limits_unchanged=True,one_metadata_anchor_for_startup_and_capture=True,
            original_startup_C_executed=False,actual_native_startup_release_and_prepare=True,
            actual_original_rust=oracle.report,original_rust_calls=oracle.calls,rust_toolchain=rust,
            original_prepare_oracle_streams=prepare_oracle_streams,
            commands=build.rows+commands.rows,selected_loader=selections,python_closure=closure,
            actual_loaded_runtime_modules=loaded,qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            private_actor_endpoint=True,actual_physical_ssh_actor_executed=False,
            public_route_qualified=False,whole_runtime_qualified=False)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        for image in modules.values():image.close()
        # Original Carrier.close already retired its merged image owners.
        support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",original_prepare_cases=26,original_physical=4,
        original_retained_children=24,installed_operation_cases=len(probe_rows),
        native_startup=True,physical_ssh_actor=False,public_route=False)),flush=True)

if __name__=="__main__":main()
