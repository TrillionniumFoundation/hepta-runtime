#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the real public body image through its new native request owner.

The original full HIA body corpus is unchanged.  New carrier controls use
explicit private child endpoints; installed owners and public registration
require their separate physical graph qualification.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import shlex
import struct
import sys
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support
import qualify_observation_body as original

P,T=support.P,support.T
U64=ctypes.c_uint64;U32=ctypes.c_uint32;PTR=ctypes.c_void_p
INVALID,SHORT,FAULT,CANCELLED=original.INVALID,original.SHORT,original.FAULT,original.CANCELLED
WAIT=original.WAIT
ORIGINAL={"bytes":19039,"sha256":"f19a91eb8e40be405d5d901a896302f30aea4f8ba6dd5ef5013eb8bee49fe7fe"}
FILES=[P+n for n in ("observation_body_native_projection.py","observation_body_native_bridge.S",
    "observation_body_native_bridge.h","observation_native_operation_bridge.S")]+[T+n for n in (
    "observation_body_native_test.c","qualify_observation_body_native.py","preflight_native_support.py")]

class View(ctypes.Structure):_fields_=[("bytes",PTR),("extent",U64),("code",U64)]
class Fixture(ctypes.Structure):
    _fields_=[(name,U64) for name in ("input","input_bytes","output","output_bytes","code","waits",
        "start_error","drop_error","reset_error","view_mode")]

def library(path):
    lib=ctypes.CDLL(str(path))
    methods={"body_test_configure":(ctypes.c_int,[PTR,U64,U64]),"body_api_new":(PTR,[PTR]),
        "body_api_start":(U32,[PTR,PTR,U64]),"body_api_poll":(U32,[PTR,PTR]),
        "body_api_result":(U32,[PTR,PTR,U64,PTR]),"body_api_trace":(U32,[PTR,PTR]),
        "body_api_drop":(U32,[PTR]),"body_api_reset":(U32,[PTR]),"body_api_free":(U32,[PTR]),
        "body_test_pending":(None,[U32,U64]),"body_test_errors":(None,[U32,U64,U64]),
        "body_test_stats":(PTR,[U32]),"body_test_input":(PTR,[U32,PTR]),
        "body_test_root_calls":(U64,[]),"body_test_pool":(None,[U64]),
        "body_test_bad_new":(PTR,[U32]),"body_test_corrupt_pending":(None,[PTR,U64,U64])}
    for name,(ret,args) in methods.items():
        fn=getattr(lib,name);fn.restype=ret;fn.argtypes=args
    return lib

class Driver:
    def __init__(self,args,guard,module,scope,lib,reference):
        self.args=args;self.guard=guard;self.module=module;self.scope=scope
        self.lib=library(lib);self.reference=reference;self.rows=[];self.polls=0
        self.root=args.output/"carrier";self.root.mkdir()

    def stats(self):
        return [list(struct.unpack("<8Q",ctypes.string_at(self.lib.body_test_stats(i),64))) for i in (1,2,3)]

    def inputs(self):
        out=[]
        for i in (1,2,3):
            n=U64();p=self.lib.body_test_input(i,ctypes.byref(n))
            assert p or not n.value
            out.append(ctypes.string_at(p,n.value) if n.value else b"")
        return out

    def fixture(self,label,t,*,waits=(2,2,2),overrides=None,mode=0,pool=None,wire=None):
        expected=self.reference.drive(label+"-complete-original-body",t,wire=wire)
        root=self.root/label;root.mkdir();buffers=[];rows=[]
        actions={row["child"]:row for row in expected["actions"]}
        for child in (1,2,3):
            action=actions.get(child)
            inp=Path(action["input"]["path"]).read_bytes() if action else b""
            out=Path(action["output"]["path"]).read_bytes() if action else b""
            ib=ctypes.create_string_buffer(inp);ob=ctypes.create_string_buffer(out);buffers.extend((ib,ob))
            row=dict(input=ctypes.addressof(ib),input_bytes=len(inp),output=ctypes.addressof(ob),output_bytes=len(out),
                code=action["return_word"] if action else FAULT,waits=waits[child-1],start_error=0,drop_error=0,reset_error=0,view_mode=0)
            row.update((overrides or {}).get(child,{}));rows.append(Fixture(**row))
            for name,raw in (("input",inp),("output",out)):
                path=root/(str(child)+"-"+name+".bin");path.write_bytes(raw);self.guard.capture(path)
        configuration=(Fixture*3)(*rows)
        assert self.lib.body_test_configure(configuration,t.pool if pool is None else pool,mode)==0
        p=self.lib.body_api_new(self.module._address);assert p
        request=t.request if wire is None else wire;buf=ctypes.create_string_buffer(request)
        assert self.lib.body_api_start(p,buf,len(request))==0
        return p,(buffers,configuration,buf),expected,root

    def close(self,p):
        for i in (1,2,3):self.lib.body_test_errors(i,0,0);self.lib.body_test_pending(i,0)
        if self.lib.body_api_reset(p)!=0:
            assert self.lib.body_api_drop(p)==0
            assert self.lib.body_api_reset(p)==0
        assert self.lib.body_api_free(p)==0
        assert all(row[4]==0 for row in self.stats())

    def poll(self,p):
        view=View();code=self.lib.body_api_poll(p,ctypes.byref(view));self.polls+=1
        if code==WAIT:assert not view.bytes and not view.extent and not view.code
        raw=ctypes.string_at(view.bytes,view.extent) if view.extent else b""
        return code,view,raw

    def drive(self,label,t,*,wire=None):
        p,keep,expected,root=self.fixture(label,t,wire=wire);waits=[]
        try:
            assert self.lib.body_api_start(p,keep[2],len(t.request if wire is None else wire))==INVALID
            for _ in range(16):
                before=self.stats();calls=self.lib.body_test_root_calls()
                code,view,raw=self.poll(p);waits.append(code)
                after=self.stats()
                assert all(row[0]<=1 and not row[6] for row in after)
                if code!=WAIT:break
                active=[i+1 for i,row in enumerate(after) if row[4]==1]
                assert len(active)==1 and active[0] in (2,3)
                old=before[active[0]-1]
                if old[4]==1 and old[5]>1:assert self.lib.body_test_root_calls()==calls
                assert after[0][4]==0 and after[0][0]<=1
                assert self.lib.body_api_reset(p)==INVALID
            else:raise AssertionError("body continuation did not settle")
            assert (code,view.code,raw)==(expected["return_word"],expected["return_word"],expected["result_bytes"]),(label,code,expected)
            before=self.stats();calls=self.lib.body_test_root_calls();again=self.poll(p)
            assert again[0]==code and again[2]==raw and self.stats()==before and self.lib.body_test_root_calls()==calls
            with self.scope["Guarded"](max(1,len(raw))) as out:
                used=U64(123);ctypes.memset(out.address,0xa5,out.size)
                if raw:
                    assert self.lib.body_api_result(p,out.address,len(raw)-1,ctypes.byref(used))==SHORT and not used.value
                    assert out.read(out.size)==b"\xa5"*out.size
                assert self.lib.body_api_result(p,out.address,out.size,ctypes.byref(used))==code
                assert used.value==len(raw) and out.read(used.value)==raw
            actions={a["child"]:a for a in expected["actions"]}
            for child,(actual,wire_bytes) in enumerate(zip(self.stats(),self.inputs()),1):
                if child in actions:
                    assert actual[:4]==[1,3,0,1] and actual[4:7]==[0,0,0],(label,child,actual)
                    assert wire_bytes==Path(actions[child]["input"]["path"]).read_bytes()
                else:assert actual==[0]*8
            result_path=root/"result.bin";result_path.write_bytes(raw);self.guard.capture(result_path)
            row=dict(case=label,return_word=code,result=support.pin(raw),poll_codes=waits,
                child_counts=self.stats(),root_calls=calls,complete_original_hia_match=True,
                repeated_pending_polls_keep_same_child=True,child_starts_not_replayed=True,
                short_result_keeps_prefix_unchanged=True)
            self.rows.append(row);return row
        finally:self.close(p)

def flows(driver):
    for kind in (1,2):
        for pool in (0,1):driver.drive(f"ordered-{kind}-{pool}",original.Transcript(kind,pool,preflight=original.reference(kind,native=kind==1)))
    driver.drive("large-retained-deliveries",original.Transcript(2,1,arguments=b'{"x":"'+b"a"*65536+b'"}',
        preflight=original.reference(2,32768,True),value=b'"'+b"v"*65536+b'"',pretty=b'"'+b"p"*131072+b'"'))
    for i,value in enumerate((b"null",b"[]",b'"scalar"',b"false",b"18446744073709551615")):
        driver.drive("non-object-"+str(i),original.Transcript(value=value))
    for verdict in (1,2):
        text=b"original preflight failure";pre=b"PJOGR001"+original.words(verdict,1,len(text),0,0,0,0)+text
        driver.drive("preflight-reject-"+str(verdict),original.Transcript(preflight=pre))
    for verdict in (1,2,3):
        text=b"" if verdict==3 else b"original observation failure";t=original.Transcript()
        t.answers[2]=(32,original.message(b"PJOOR001",verdict,text));driver.drive("execution-reject-"+str(verdict),t)
    for child in (1,2,3):
        t=original.Transcript();t.answers[child]=(FAULT,b"");driver.drive("child-fault-"+str(child),t)
    request=original.Transcript().request
    for label,wire in (("short",request[:31]),("magic",b"BADMAGIC"+request[8:]),
        ("kind-zero",original.changed(request,8,0)),("kind-high",original.changed(request,8,(1<<32)+1)),
        ("length-high",original.changed(request,16,(1<<64)-1)),("reserved",original.changed(request,24,1)),
        ("trailing",request+b"x")):
        driver.drive("request-"+label,original.Transcript(),wire=wire)
    return driver.rows

def controls(driver):
    out=[];lib=driver.lib
    for field in range(11):
        assert not lib.body_test_bad_new(field);out.append(dict(case="new-null-or-misaligned-"+str(field)))
    cases=[("drop-before-poll",{},0),
        ("drop-execution",{2:{"waits":100}},2),
        ("drop-finish",{2:{"waits":0},3:{"waits":100}},3)]
    for label,override,active in cases:
        p,keep,expected,root=driver.fixture(label,original.Transcript(),overrides=override)
        try:
            if active:assert driver.poll(p)[0]==WAIT and driver.stats()[active-1][4]==1
            before=driver.stats();assert lib.body_api_drop(p)==0
            code,view,raw=driver.poll(p);assert code==CANCELLED and view.code==CANCELLED and not raw
            after=driver.stats()
            if active:assert after[active-1][2:5]==[1,1,0]
            else:assert after==before==[[0]*8 for _ in range(3)]
            out.append(dict(case=label,counts=after,caller_drop_only=True))
        finally:driver.close(p)
    p,keep,expected,root=driver.fixture("drop-retry",original.Transcript(),overrides={2:{"waits":100,"drop_error":FAULT}})
    try:
        assert driver.poll(p)[0]==WAIT and lib.body_api_drop(p)==FAULT
        assert driver.stats()[1][4]==1
        lib.body_test_errors(2,0,0);assert lib.body_api_drop(p)==0
        assert driver.stats()[1][0]==1 and driver.stats()[1][2:5]==[2,1,0]
        out.append(dict(case="drop-retry",counts=driver.stats(),same_child_retained=True))
    finally:driver.close(p)
    p,keep,expected,root=driver.fixture("completed-reset-retry",original.Transcript(),overrides={2:{"waits":0,"reset_error":FAULT}})
    try:
        assert driver.poll(p)[0]==FAULT and driver.stats()[1][4]==2
        assert lib.body_api_reset(p)==FAULT
        lib.body_test_errors(2,0,0);assert lib.body_api_reset(p)==0
        assert driver.stats()[1][0]==1 and driver.stats()[2][0]==0
        out.append(dict(case="completed-reset-retry",counts=driver.stats()))
    finally:driver.close(p)
    for offset,value in ((8,99),(16,1),(24,1),(40,(1<<64)-1),(104,1)):
        label="pending-frame-"+str(offset);p,keep,expected,root=driver.fixture(label,original.Transcript(),overrides={2:{"waits":100}})
        try:
            assert driver.poll(p)[0]==WAIT;before=driver.stats();calls=lib.body_test_root_calls()
            lib.body_test_corrupt_pending(p,offset,value);assert driver.poll(p)[0]==INVALID
            assert driver.stats()==before and lib.body_test_root_calls()==calls
            assert lib.body_api_drop(p)==0 and driver.stats()[1][2]==1
            out.append(dict(case=label,child_not_repolled=True,cleanup_owned=True))
        finally:driver.close(p)
    for label,options in (("pool-two",dict(pool=2)),("pool-high",dict(pool=(1<<32)+1)),
        ("hia-full-u64",dict(mode=1)),("nonempty-wait-view",dict(overrides={2:{"view_mode":1}})),
        ("wide-completed-view-code",dict(overrides={2:{"waits":0,"view_mode":2}}))):
        p,keep,expected,root=driver.fixture(label,original.Transcript(),**options)
        try:
            assert driver.poll(p)[0]==INVALID
            assert driver.stats()[2][0]==0
            out.append(dict(case=label,counts=driver.stats()))
        finally:driver.close(p)
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("runtime","hepta","cold","build","output"):p.add_argument("--"+n,type=Path,required=True)
    args=p.parse_args()
    for n in ("runtime","hepta","cold","build"):setattr(args,n,getattr(args,n).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.observation-body-native-qualification.v1",status="FAIL");modules={}
    try:
        for n in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):assert not os.environ.get(n),n
        guard=support.Guard();sources={n:guard.capture(args.runtime/n) for n in FILES}
        assert guard.capture(Path(__file__))==sources[T+Path(__file__).name]
        assert guard.capture(Path(support.__file__))==sources[T+"preflight_native_support.py"]
        assert guard.capture(Path(original.__file__),ORIGINAL)==guard.capture(args.runtime/(T+"qualify_observation_body.py"))
        guard.capture(Path(sys.executable).resolve(strict=True))
        closure=support.python_closure(args.runtime,[args.runtime/(T+"qualify_observation_body.py"),
            args.runtime/"scripts/public_hia_service_compiler.py"],guard)
        builder=support.load(args.runtime/(T+"build_observation_body.py"),"body_builder",guard)
        construction_raw=guard.capture(args.build/"CONSTRUCTION.json");construction=json.loads(construction_raw)
        assert construction["schema"]=="hepta.runtime.observation-body-build.v1" and construction["status"]=="PASS"
        assert construction["all_inputs_terminal_reread"] and construction["author_regeneration_byte_exact"]
        assert set(construction["sources"])==builder.SOURCES and set(construction["components"])=={"body"}
        for name,row in construction["sources"].items():guard.capture(args.runtime/name,row)
        for name,row in construction["qualification_inputs"].items():guard.capture(Path(name),row)
        support.components(args.runtime,args.hepta,args.build,construction,guard)
        sys.path.insert(0,str(args.runtime/"scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        readback=args.output/"complete-compiler-readback";readback.mkdir()
        compiler=CurrentServiceCompiler(args.runtime,args.hepta,args.cold,readback)
        guard.capture(readback/"COMPILER_ADMISSION.json")
        previous=json.loads(guard.capture(args.build/"COMPILER_ADMISSION.json",construction["compiler_admission"]))
        for field in ("source_identity","compiler","profile","source_inputs","cold_receipt","original_physical_phase_readback"):
            assert previous[field]==compiler.authority[field],field
        projection=support.load(args.runtime/(P+"observation_body_native_projection.py"),"body_projection",guard)
        assembly,proof=projection.derive(sources[P+"observation_native_operation_bridge.S"])
        assert assembly==sources[P+"observation_body_native_bridge.S"]
        support.write(args.output/"PROJECTION.json",proof);guard.capture(args.output/"PROJECTION.json")
        build=support.Build(args.output,guard);test=args.runtime/(T+"observation_body_native_test.c")
        headers=build.run("actual-headers",[build.tools["cc"],"-std=c11","-I",args.runtime/P,"-M",test])
        paths=shlex.split(headers.decode().replace("\\\n"," ").split(":",1)[1])
        assert paths
        for path in paths:guard.capture(Path(path).resolve(strict=True))
        lib=args.output/"body-native.so"
        build.run("compile",[build.tools["cc"],"-std=c11","-O2","-shared","-fPIC","-Wall","-Wextra","-Werror",
            "-Wl,-z,noexecstack","-I",args.runtime/P,args.runtime/(P+"observation_body_native_bridge.S"),test,"-o",lib],120)
        guard.capture(lib)
        symbols=build.run("symbols",[build.tools["nm"],"-D",lib]);assert b"body_api_poll" in symbols
        scope,selections=support.loader(args.runtime,guard);guard.recheck()
        modules=scope["load_images"](args.runtime,args.build)
        runner=original.Runner(args,guard,modules["body"],scope)
        original_flows,original_controls=original.qualification(runner)
        driver=Driver(args,guard,modules["body"],scope,lib,runner)
        rows=flows(driver);mechanical=controls(driver)
        for module in modules.values():module.close()
        modules={};compiler._recheck();build.recheck();guard.recheck()
        result.update(status="PASS",sources={n:support.pin(v) for n,v in sources.items()},projection=proof,
            construction=support.pin(construction_raw),original_source=ORIGINAL,
            original_full_corpus=dict(flows=original_flows,controls=original_controls),
            original_flow_count=len(original_flows),original_control_count=len(original_controls),
            carrier_flows=rows,carrier_flow_count=len(rows),carrier_controls=mechanical,
            carrier_control_count=len(mechanical),actual_native_calls=runner.calls,actual_carrier_polls=driver.polls,
            selected_loader=selections,python_closure=closure,commands=build.rows,tools=build.selections,
            actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime,guard),
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            actual_hia_body_executed=True,private_child_endpoints=True,
            real_installed_preflight_executor_finish_executed=False,
            actual_retained_audit_or_transport_executed=False,global_routes_registered=False,
            public_route_qualified=False,whole_runtime_qualified=False)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        for module in modules.values():module.close()
        support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",original_flows=len(original_flows),original_controls=len(original_controls),
        carrier_flows=len(rows),carrier_controls=len(mechanical),public_route=False)),flush=True)
if __name__=="__main__":main()
