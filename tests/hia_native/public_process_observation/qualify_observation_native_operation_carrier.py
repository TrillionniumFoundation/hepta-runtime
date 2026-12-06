#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the installed-operation carrier to the complete original HIA transcript.

This first carrier domain uses explicitly private clock/preparation/actor
transcripts. Six real HIA images, original Rust methods, the real new direct
start and the complete old capture/drop/reset execute. No SSH/installed/public
qualification is inferred from the endpoint fixtures.
"""
import argparse
import ast
import ctypes
import json
import os
from pathlib import Path
import struct
import sys
import time
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support
import qualify_observation_native_operation as reference

P,T=support.P,support.T
U64=ctypes.c_uint64;PTR=ctypes.c_void_p;U32=ctypes.c_uint32
INVALID,SHORT,FAULT,CANCELLED=reference.INVALID,reference.SHORT,reference.FAULT,reference.CANCELLED
WAIT=reference.WAIT
REFERENCE={"bytes":20074,"sha256":"33d7343fe9c3c1773cfdac68cf059e2818308bae9822446eadb6eb977eb6306a"}
PRECEDING={"bytes":2734548,"sha256":"1218bb256fa05a07db6d9bf5d67d7b0e9c34e91319356e6a4ead2fb82f2ee65f"}
ORIGINAL_READ={"bytes":14829,"sha256":"4b21c0c839227e4eca9b8cdd54078259005d68c8478b106363ec9ab95cc5872f"}
DIRECT={"bytes":6788,"sha256":"cd01e730f066df7cab7e6e63db5a36bed1df8b9aad23dae1f60cc721e7f3e981"}
FILES=[P+n for n in ("observation_native_operation_projection.py","observation_native_operation_bridge.S",
    "observation_native_operation_bridge.h","observation_preflight_native_bridge.S",
    "observation_direct_native_bridge.S","observation_direct_native_bridge.h")]+[T+n for n in (
    "observation_native_operation_test_effects.c","observation_native_operation_test_actor.S",
    "qualify_observation_native_operation_carrier.py","preflight_native_support.py")]
CONSTANTS=b"""/* Private endpoint table only: not a production SSH actor identity. */
.equ RS_LIBRARY_ORIGIN,0
.equ RS_LIBRARY_MEMORY,4096
.equ RS_START,0
.equ RS_SUBMIT,32
.equ RS_CAPTURE,64
.equ RS_RELEASE,96
.equ RS_SHUTDOWN,128
.equ RS_JOIN,160
"""

class Fixture(ctypes.Structure):
    _fields_=[(name,U64) for name in ("prepared","prepared_bytes","image","image_bytes","epoch",
        "environment","environment_bytes","environment_count","seconds","nanoseconds","clock_errno",
        "stdout_bytes","stdout_count","stderr_bytes","stderr_count","exit_status","reason","error",
        "pending","submit_error","capture_error","release_error")]
class View(ctypes.Structure):_fields_=[("bytes",PTR),("extent",U64),("code",U64)]

def functions(path):
    lib=ctypes.CDLL(str(path))
    layouts={"operation_api_new":(PTR,[PTR,PTR,PTR]),"operation_api_start":(U32,[PTR,PTR,U64]),
        "operation_api_poll":(U32,[PTR,PTR]),"operation_api_result":(U32,[PTR,PTR,U64,PTR]),
        "operation_api_trace":(U32,[PTR,PTR]),"operation_api_drop":(U32,[PTR]),
        "operation_api_reset":(U32,[PTR]),"operation_api_free":(U32,[PTR]),
        "operation_api_clock":(U64,[PTR,U64,PTR,U64]),
        "operation_test_configure":(ctypes.c_int,[PTR]),"operation_test_hub":(PTR,[]),
        "operation_test_cache":(PTR,[]),"operation_test_stats":(PTR,[]),
        "operation_test_command":(PTR,[PTR]),"operation_test_input":(PTR,[PTR]),
        "operation_test_preparation":(PTR,[PTR]),"operation_test_cleanup":(None,[]),
        "operation_test_set_pending":(None,[U64]),"operation_test_release_error":(None,[ctypes.c_int64]),
        "operation_test_capture_error":(None,[ctypes.c_int64])}
    for name,(result,params) in layouts.items():
        f=getattr(lib,name);f.restype=result;f.argtypes=params
    return lib

def stats(lib):return list(struct.unpack("<18Q",ctypes.string_at(lib.operation_test_stats(),18*8)))
def span(lib,name):
    count=U64();ptr=getattr(lib,"operation_test_"+name)(ctypes.byref(count))
    assert ptr or count.value==0
    return ctypes.string_at(ptr,count.value) if count.value else b""

class Driver:
    def __init__(self,args,guard,images,scope,library,reference_runner):
        self.args=args;self.guard=guard;self.images=images;self.scope=scope;self.lib=functions(library)
        self.reference=reference_runner;self.records=[];self.all_waits=0
        self.image_array=(PTR*13)(*[images[name]._address for name in ("operation","materialize","command","result","value","error")],*([1]*7))
    def fixture(self,t,**overrides):
        buffers={name:ctypes.create_string_buffer(raw) for name,raw in (("prepared",t.prepared),("image",t.image),
            ("environment",t.env),("stdout_bytes",t.stdout),("stderr_bytes",t.stderr))}
        values=dict(prepared_bytes=len(t.prepared),image_bytes=len(t.image),epoch=t.epoch,
            environment_bytes=len(t.env),environment_count=len(t.environment),seconds=t.seconds,nanoseconds=t.nanos,
            clock_errno=t.clock_failure or 0,stdout_count=len(t.stdout),stderr_count=len(t.stderr),
            exit_status=t.exit_status,reason=t.capture_reason or 0,error=t.capture_errno,pending=1,
            submit_error=0,capture_error=0,release_error=0)
        values.update({name:ctypes.addressof(value) for name,value in buffers.items()});values.update(overrides)
        value=Fixture(**values);assert self.lib.operation_test_configure(ctypes.byref(value))==0
        return buffers,value
    def new(self):
        p=self.lib.operation_api_new(self.image_array,self.lib.operation_test_cache(),self.lib.operation_test_hub())
        assert p;return p
    def drive(self,label,t,work_size=0):
        expected=self.reference.drive(label+"-original-HIA-carrier",t,work_size=work_size)
        encoded=getattr(t,"encoded",None)
        keep=self.fixture(t);p=self.new();wire=ctypes.create_string_buffer(t.request);view=View();polls=[]
        try:
            assert self.lib.operation_api_start(p,wire,len(t.request))==0
            assert self.lib.operation_api_start(p,wire,len(t.request))==INVALID
            for _ in range(32):
                code=self.lib.operation_api_poll(p,ctypes.byref(view));polls.append(code)
                if code!=WAIT:break
                assert not view.bytes and not view.extent and not view.code
                current=stats(self.lib)
                assert current[0]==1 and current[1]==1 and current[2]==1 and current[15]==1
                assert self.lib.operation_api_reset(p)==INVALID
            else:raise AssertionError("private actor did not finish")
            raw=ctypes.string_at(view.bytes,view.extent) if view.extent else b""
            assert (code,view.code,raw)==(expected["return_word"],expected["return_word"],expected["result_bytes"]),(label,code,raw,expected)
            before=stats(self.lib);again=View()
            assert self.lib.operation_api_poll(p,ctypes.byref(again))==code
            assert (again.bytes,again.extent,again.code)==(view.bytes,view.extent,view.code) and stats(self.lib)==before
            with self.scope["Guarded"](max(1,len(raw))) as out:
                used=U64(99);ctypes.memset(out.address,0xa5,out.size)
                if raw:
                    assert self.lib.operation_api_result(p,out.address,len(raw)-1,ctypes.byref(used))==SHORT and used.value==0
                    assert out.read(out.size)==b"\xa5"*out.size
                assert self.lib.operation_api_result(p,out.address,out.size,ctypes.byref(used))==code
                assert used.value==len(raw) and out.read(used.value)==raw
            observed=stats(self.lib)
            assert observed[16]==0 and observed[15]==0,observed
            t.clock_calls=observed[0];t.prepare_calls=observed[1]
            t.capture_calls=struct.unpack("<Q",ctypes.string_at(p+504,8))[0]
            if t.prepare_calls:
                assert span(self.lib,"preparation")==b"PJNPQ001"+reference.words(0,len(t.profile),len(t.payload),0)+t.profile+t.payload
            if observed[2]:
                assert encoded is not None and reference.word(encoded,8)==0
                count=reference.word(encoded,16)
                assert span(self.lib,"command")==encoded[64:64+count]
                assert span(self.lib,"input")==encoded[64+count:]
                assert observed[5:7]==list(struct.unpack_from("<2Q",t.deadline,16))
                assert observed[7:13]==[0]*6
                assert observed[2]==observed[4]==1 and observed[3]==2
                assert polls==[WAIT,code]
            else:assert polls==[code] and not observed[3] and not observed[4]
            t.wire_compared=bool(observed[2])
            row=dict(case=label,return_word=code,result_bytes=raw,result=support.pin(raw),
                polls=polls,effects=observed,reference=support.pin(expected["result_bytes"]),
                complete_reference_match=True,original_wire_unchanged=bool(observed[2]),
                no_yield_before_real_actor_wait=True,completed_api_replay_uses_retained_bytes=True)
            self.records.append({k:v for k,v in row.items() if k!="result_bytes"});self.all_waits+=polls.count(WAIT)
            return row
        finally:
            if self.lib.operation_api_reset(p)!=0:self.lib.operation_api_drop(p)
            assert self.lib.operation_api_free(p)==0
            self.lib.operation_test_cleanup();del keep

def semantic_flows(args,guard,runner,pure,oracle):
    path=args.runtime/(T+"qualify_observation_native_operation.py");raw=guard.capture(path,REFERENCE)
    complete=support.selected(raw,"qualify");anchor=b"    def rejected(label,target=None,transform=None,**kwargs):\n"
    assert complete.count(anchor)==1
    at=complete.index(anchor);prefix=complete[:at];tail=complete[at:]
    selected=prefix+b"    return rows\n"
    assert selected[:-len(b"    return rows\n")]+tail==complete
    scope=dict(vars(reference));exec(compile(selected,str(path),"exec"),scope)
    rows=scope["qualify"](runner,pure,oracle)
    assert len(rows)==63
    return rows,dict(original_file=support.pin(raw),complete_original_function=support.pin(complete),
        executed_flow_prefix=support.pin(selected),unchanged_flow_prefix=support.pin(prefix),
        retained_original_control_suffix=support.pin(tail),whole_function_inverse_exact=True,
        original_113_hia_controls_from_preceding_qualification=True)

def lifecycle_controls(driver,pure,oracle):
    rows=[];lib=driver.lib
    def passed(name,**values):rows.append(dict(case=name,status="PASS",**values))
    def fresh(**overrides):
        t=reference.Transcript(pure,oracle);keep=driver.fixture(t,**overrides);p=driver.new()
        wire=ctypes.create_string_buffer(t.request);return t,keep,p,wire
    def finish(p):
        assert lib.operation_api_free(p)==0;lib.operation_test_cleanup()
    t,keep,p,wire=fresh()
    assert lib.operation_api_start(p,None,0)==INVALID
    assert lib.operation_api_poll(p,None)==INVALID
    assert stats(lib)[:5]==[0]*5
    finish(p);passed("null-and-empty-before-any-effects")
    t,keep,p,wire=fresh()
    assert lib.operation_api_start(p,wire,len(t.request))==0
    assert lib.operation_api_drop(p)==0
    view=View();assert lib.operation_api_poll(p,ctypes.byref(view))==CANCELLED and not view.bytes and not view.extent
    assert stats(lib)[:5]==[0]*5
    finish(p);passed("drop-before-first-poll-has-no-clock-prepare-or-actor")
    for label,error in (("pending-drop",0),("failed-drop-retains-same-caller",-5)):
        t,keep,p,wire=fresh(pending=100,release_error=error)
        assert lib.operation_api_start(p,wire,len(t.request))==0
        view=View();assert lib.operation_api_poll(p,ctypes.byref(view))==WAIT
        assert stats(lib)[:4]==[1,1,1,1]
        assert lib.operation_api_reset(p)==INVALID and lib.operation_api_free(p)==INVALID
        if error:
            assert lib.operation_api_drop(p)==FAULT and stats(lib)[15]==1
            lib.operation_test_release_error(0)
        assert lib.operation_api_drop(p)==0 and stats(lib)[15]==0
        assert stats(lib)[4]==1+int(bool(error))
        assert lib.operation_api_poll(p,ctypes.byref(view))==CANCELLED
        finish(p);passed(label,clock_samples=1,preparations=1,submissions=1,
            actual_actor_join_qualified=False)
    for kind,error in (("submit",-12),("submit",-22),("capture",-12),("capture",-71)):
        t,keep,p,wire=fresh(**{kind+"_error":error})
        assert lib.operation_api_start(p,wire,len(t.request))==0
        view=View();code=lib.operation_api_poll(p,ctypes.byref(view))
        assert code==(0xfffffffc if error==-12 else FAULT) and not view.extent
        assert stats(lib)[15]==0 and stats(lib)[16]==0
        finish(p);passed(kind+"-error-"+str(error),no_public_error_fabricated=True)
    # The frozen image capability can be substituted only in this private test.
    callback_type=ctypes.CFUNCTYPE(U64,PTR,U64,PTR,U64,PTR,U64)
    for code in ((1<<32)+32,(1<<32)+INVALID,31):
        t,keep,p,wire=fresh();assert lib.operation_api_free(p)==0
        callback=callback_type(lambda *unused,code=code:code)
        array=(PTR*13)(*driver.image_array);array[0]=ctypes.cast(callback,PTR).value
        p=lib.operation_api_new(array,lib.operation_test_cache(),lib.operation_test_hub());assert p
        assert lib.operation_api_start(p,wire,len(t.request))==0
        view=View();assert lib.operation_api_poll(p,ctypes.byref(view))==INVALID and not view.extent
        assert stats(lib)[:5]==[0]*5
        finish(p);passed("full-image-return-"+str(code))
    t,keep,p,wire=fresh();assert lib.operation_api_start(p,wire,len(t.request))==0
    ctypes.c_ubyte.from_address(p+120).value=1
    view=View();assert lib.operation_api_poll(p,ctypes.byref(view))==INVALID
    assert lib.operation_api_drop(p)==INVALID and stats(lib)[:5]==[0]*5
    ctypes.c_ubyte.from_address(p+120).value=0
    assert lib.operation_api_drop(p)==0
    finish(p);passed("same-request-busy-refusal")
    return rows

def real_clock_controls(library,scope):
    lib=functions(library);rows=[];wire=ctypes.create_string_buffer(b"PJONC001")
    for n in (0,7):
        with scope["Guarded"](40) as out:
            ctypes.memset(out.address,0xa5,40)
            assert lib.operation_api_clock(wire,n,out.address,40)==INVALID
            assert out.read(40)==b"\xa5"*40;rows.append(dict(case="invalid-input-size-"+str(n)))
    for cap in (0,39):
        with scope["Guarded"](40) as out:
            ctypes.memset(out.address,0xa5,40)
            assert lib.operation_api_clock(wire,8,out.address,cap)==SHORT
            assert out.read(40)==b"\xa5"*40;rows.append(dict(case="short-output-"+str(cap)))
    for index in range(3):
        with scope["Guarded"](40) as out:
            before=time.monotonic_ns();code=lib.operation_api_clock(wire,8,out.address,40);after=time.monotonic_ns()
            raw=out.read(40);assert code==40 and raw[:8]==b"PJONCT01"
            status,error,seconds,nanos=struct.unpack_from("<4Q",raw,8)
            assert status==error==0 and nanos<1_000_000_000
            observed=seconds*1_000_000_000+nanos;assert before<=observed<=after
            rows.append(dict(case="actual-clock-monotonic-"+str(index),before=before,observed=observed,after=after))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","build","preceding","original-read-bridge","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","build","preceding","original_read_bridge"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.observation-native-operation-carrier-qualification.v1",status="FAIL");modules={}
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):assert not os.environ.get(name),name
        guard=support.Guard();sources={name:guard.capture(args.runtime/name) for name in FILES}
        assert guard.capture(Path(__file__))==sources[T+Path(__file__).name]
        closure=support.python_closure(args.runtime,[args.runtime/(T+"qualify_observation_native_operation.py"),
            args.runtime/"scripts/public_hia_service_compiler.py"],guard)
        assert guard.capture(Path(reference.__file__),REFERENCE)==guard.capture(args.runtime/(T+"qualify_observation_native_operation.py"))
        preceding_raw=guard.capture(args.preceding,PRECEDING);preceding=json.loads(preceding_raw)
        assert preceding["status"]=="PASS" and preceding["flow_count"]==63 and preceding["control_count"]==113
        assert preceding["all_inputs_terminal_reread"]
        builder=support.load(args.runtime/(T+"build_observation_native_operation.py"),"native_operation_builder",guard)
        construction_raw=guard.capture(args.build/"CONSTRUCTION.json");construction=json.loads(construction_raw)
        assert construction["schema"]=="hepta.runtime.observation-native-operation-build.v1" and construction["status"]=="PASS"
        assert preceding["construction"]==support.pin(construction_raw)
        assert set(construction["sources"])==builder.SOURCES and set(construction["components"])==set(builder.COMPONENTS)
        for name,row in construction["sources"].items():guard.capture(args.runtime/name,row)
        for name,row in construction["qualification_inputs"].items():guard.capture(Path(name),row)
        for name,row in construction["components"].items():assert row["source_path"]==builder.COMPONENTS[name]
        support.components(args.runtime,args.hepta,args.build,construction,guard)
        sys.path.insert(0,str(args.runtime/"scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        readback=args.output/"complete-compiler-readback";readback.mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,readback)
        guard.capture(readback/"COMPILER_ADMISSION.json")
        prior=json.loads(guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
        for field in ("source_identity","compiler","profile","source_inputs","cold_receipt","original_physical_phase_readback"):
            assert prior[field]==compiler.authority[field],field
        projection=support.load(args.runtime/(P+"observation_native_operation_projection.py"),"operation_projection",guard)
        assembly,proof=projection.derive(sources[P+"observation_preflight_native_bridge.S"])
        assert assembly==sources[P+"observation_native_operation_bridge.S"]
        original=guard.capture(args.original_read_bridge,ORIGINAL_READ)
        direct=guard.capture(args.runtime/(P+"observation_direct_native_bridge.S"),DIRECT)
        build=support.Build(args.output,guard);libraries={}
        for mode in ("observed","production-clock"):
            prefix=CONSTANTS+(b".equ HIA_OBSERVATION_CLOCK_TEST,1\n" if mode=="observed" else b"")
            combined=prefix+original+b"\n"+direct+b"\n"+assembly
            assert combined[len(prefix):len(prefix)+len(original)]==original and combined.endswith(assembly)
            path=args.output/(mode+".S");path.write_bytes(combined);guard.capture(path)
            lib=args.output/(mode+".so")
            build.run("build-"+mode,[build.tools["cc"],"-std=c11","-O2","-shared","-fPIC",
                "-Wl,-z,noexecstack","-Wall","-Wextra","-Werror",path,
                args.runtime/(T+"observation_native_operation_test_effects.c"),
                args.runtime/(T+"observation_native_operation_test_actor.S"),"-o",lib],120)
            guard.capture(lib);libraries[mode]=lib
        scope,selections=support.loader(args.runtime,guard);guard.recheck()
        modules=scope["load_images"](args.runtime,args.build)
        oracle=reference.original.Oracle(args,guard,build)
        Runner,runner_proof=reference.runner_type(args,guard)
        preceding_runner=Runner(args,guard,modules["operation"],scope)
        pure=reference.Pure(modules,scope)
        driver=Driver(args,guard,modules,scope,libraries["observed"],preceding_runner)
        rows,flows_proof=semantic_flows(args,guard,driver,pure,oracle)
        controls=lifecycle_controls(driver,pure,oracle)
        clocks=real_clock_controls(libraries["production-clock"],scope)
        for module in modules.values():module.close()
        modules={};oracle.recheck();compiler._recheck();build.recheck();guard.recheck()
        result.update(status="PASS",sources={n:support.pin(b) for n,b in sources.items()},projection=proof,
            construction=support.pin(construction_raw),preceding_qualification=PRECEDING,
            unchanged_original_lifecycle=ORIGINAL_READ,unchanged_direct_start=DIRECT,
            original=oracle.report,original_calls=oracle.calls,reference_runner=runner_proof,
            unchanged_flow_selection=flows_proof,flows=rows,flow_count=len(rows),
            controls=controls,control_count=len(controls),actual_monotonic_clock_controls=clocks,
            native_operation_calls=preceding_runner.calls,pure_calls=pure.calls,carrier_physical_waits=driver.all_waits,
            selected_loader=selections,python_closure=closure,commands=build.rows,tools=build.selections,
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            real_six_hia_images=True,private_clock_preparation_and_actor_transcripts=True,
            original_physical_actor_executed=False,actual_installed_release_qualified=False,
            public_route_qualified=False,whole_runtime_qualified=False)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        for module in modules.values():module.close()
        support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",flows=len(rows),controls=len(controls),clock_controls=len(clocks),
        original_actor=False,installed_release=False,public_route=False)),flush=True)

if __name__=="__main__":main()
