#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise completion C/HIA with the actual retained append and fixed oracle.

The configuration callback is an explicit private test boundary. This gate
does not qualify the installed dispatcher or register a public tool.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import sys
import time
import traceback
from types import ModuleType
sys.path.insert(0,str(Path(__file__).resolve().parent))
from finish_support import PREFIX,TESTS,Guard,pin,write

U64=ctypes.c_uint64;PTR=ctypes.c_void_p
WAIT,INVALID,SHORT=0xffffffdf,0xffffffff,0xfffffffe
class Images(ctypes.Structure):_fields_=[(name,PTR) for name in ("finish","completion","pretty")]
class View(ctypes.Structure):_fields_=[("bytes",PTR),("count",U64),("code",U64)]
class Trace(ctypes.Structure):
    _fields_=[(name,U64) for name in ("sequence","phase","child","code","extent","audit_starts","audit_polls","delivery_only")]
QUERY=ctypes.CFUNCTYPE(ctypes.c_uint32,PTR,PTR,U64,ctypes.POINTER(PTR),ctypes.POINTER(U64))

def until(predicate,seconds,label):
    end=time.monotonic()+seconds
    while not predicate():
        if time.monotonic()>=end:raise AssertionError("Original physical bound exceeded: "+label)
        time.sleep(.001)

class Completion:
    def __init__(self,library,images,audit,root,source):
        self.audit=audit;self.source=source;self.root=root;self.lib=ctypes.CDLL(str(library));self.calls=[]
        self.response=ctypes.create_string_buffer(source.message(os.fsencode(root)))
        self.capability=ctypes.c_uint64(0xfeedbeef)
        @QUERY
        def query(capability,wire,size,out,used):
            assert capability==ctypes.addressof(self.capability)
            raw=ctypes.string_at(wire,size)
            assert raw==b"HRCFGQ01"+source.words(6,0)
            self.calls.append(raw);out[0]=ctypes.addressof(self.response);used[0]=len(self.response.raw)-1
            return used[0]
        self.query=query
        def bind(name,args,result):
            fn=getattr(self.lib,name);fn.argtypes=args;fn.restype=result;return fn
        self.new=bind("runtime_observation_finish_new",[ctypes.POINTER(Images),QUERY,PTR,PTR],PTR)
        self.start=bind("runtime_observation_finish_start",[PTR,U64,PTR,U64,PTR,U64],ctypes.c_uint32)
        self.poll=bind("runtime_observation_finish_poll",[PTR,ctypes.POINTER(View)],ctypes.c_uint32)
        self.result=bind("runtime_observation_finish_result",[PTR,PTR,U64,ctypes.POINTER(U64)],ctypes.c_uint32)
        self.trace=bind("runtime_observation_finish_trace",[PTR,ctypes.POINTER(Trace)],ctypes.c_uint32)
        self.drop=bind("runtime_observation_finish_drop",[PTR],ctypes.c_uint32)
        self.free=bind("runtime_observation_finish_free",[PTR],ctypes.c_uint32)
        self.images=Images(*(images[name]._address for name in ("finish","completion","pretty")))
        self.request=self.new(ctypes.byref(self.images),query,ctypes.byref(self.capability),audit.service);assert self.request
    def begin(self,kind,value):
        reference=self.source.preflight(kind,"rog","job-01")
        a=ctypes.create_string_buffer(reference);b=ctypes.create_string_buffer(value)
        self.before=time.time_ns()//1000000
        assert self.start(self.request,kind,a,len(reference),b,len(value))==0
        ctypes.memset(a,0x7e,len(reference));ctypes.memset(b,0x7e,len(value))
        trace=Trace();assert self.trace(self.request,ctypes.byref(trace))==0 and trace.audit_starts==0
        assert not self.calls
    def poll_once(self):
        view=View();code=self.poll(self.request,ctypes.byref(view))
        assert code in (WAIT,32),(hex(code),view.code,view.count)
        if code==WAIT:assert not view.bytes and view.count==0;return None
        assert view.bytes and view.count>=32 and view.code==32
        return ctypes.string_at(view.bytes,view.count)
    def finish(self):
        value=[None]
        def ready():value[0]=self.poll_once();return value[0] is not None
        until(ready,5,"actual retained completion")
        raw=value[0];assert self.calls==[b"HRCFGQ01"+self.source.words(6,0)]
        trace=Trace();assert self.trace(self.request,ctypes.byref(trace))==0 and trace.audit_starts==1
        out=ctypes.create_string_buffer(len(raw)-1);ctypes.memset(out,0xa5,len(out));used=U64(99)
        assert self.result(self.request,out,len(out),ctypes.byref(used))==SHORT
        assert used.value==0 and out.raw==b"\xa5"*len(out)
        out=ctypes.create_string_buffer(len(raw));used=U64(99)
        assert self.result(self.request,out,len(out),ctypes.byref(used))==32 and used.value==len(raw) and out.raw==raw
        assert self.poll_once()==raw
        return raw,{name:getattr(trace,name) for name,_ in Trace._fields_}
    def close(self):
        if self.request:
            assert self.drop(self.request)==0 and self.free(self.request)==0;self.request=None

def bundle(args,guard,construction,audit,original):
    area=args.output/"callsite";area.mkdir()
    built_cc=construction["actual_cc"]
    guard.capture(Path(built_cc["path"]),built_cc["identity"])
    if args.observed:
        guard.capture(args.runtime/(TESTS+"audit_test_observer.c"))
        selected=shutil.which("cc");assert selected is not None
        cc=Path(selected).resolve(strict=True)
        selection=dict(requested="cc",search_path=os.environ.get("PATH"),
            selected=str(Path(selected).absolute()),resolved=str(cc),identity=pin(guard.capture(cc)))
        generated,common,proof=original.build_observed(args.runtime,args.audit_build,args.output,audit)
        assert os.environ.get("PATH")==selection["search_path"]
        assert shutil.which("cc")==selected and Path(selected).resolve(strict=True)==cc
        guard.capture(cc,selection["identity"])
        proof=dict(proof,actual_selected_cc=selection)
        for path in sorted(generated.parent.iterdir()):
            if path.is_file():guard.capture(path)
    else:
        generated=args.audit_build/audit["library"];common=args.audit_build/audit["common_library"];proof=None
    for path,name in ((generated,audit["library"]),(common,audit["common_library"]),
                      (args.native/construction["library"]["path"],construction["library"]["path"])):
        raw=guard.capture(path);target=area/name;target.write_bytes(raw);guard.capture(target,pin(raw))
    return area/construction["library"]["path"],area/audit["library"],area/audit["common_library"],proof

def compare(args,guard,source,executable,call,root,raw,recorded,label):
    path=root/"audit/events.jsonl"
    if path.is_file():
        event=guard.capture(path);value=json.loads(event)
        stamp=value["at_unix_ms"]
        assert call.before<=stamp<=time.time_ns()//1000000
    else:event=None;stamp=0
    row=dict(raw=raw.decode(),tool=2 if "status" in label else 1,time=stamp,
        requested_host="rog",requested_id="job-01",stored_host="rog",stored_id="job-01",recorded=recorded)
    expected=source.rust(executable,[row],args.output,label,guard)[0]
    if event is not None:assert event==expected["event"].encode(),(label,event,expected["event"])
    return expected

def physical(args,guard,source,original,images,finish,library,audit_library,common,executable):
    rows=[];initial=set(os.listdir("/proc/self/fd"))
    if not args.observed:
        audit=original.Runtime(audit_library,common,images,False)
        try:
            for label,raw,kind,blocked in (
                ("read-object",b'{"audit_warning":"keep","nested":{"audit_recorded":"x"},"x":1}',1,False),
                ("status-nonobject",b"null",2,False),
                ("read-directory-failure",b'{"audit_warning":"private must be replaced","x":1}',1,True)):
                root=args.output/label
                if blocked:
                    root.write_bytes(b"PRIVATE_AUDIT_SECRET");guard.capture(root)
                call=Completion(library,finish,audit,root,source)
                try:
                    call.begin(kind,raw);answer,trace=call.finish()
                    expected=compare(args,guard,source,executable,call,root,raw,not blocked,label)
                    assert answer[32:]==expected["pretty"].encode() and b"PRIVATE_AUDIT_SECRET" not in answer
                    rows.append(dict(case=label,trace=trace,pretty=pin(answer[32:]),recorded=not blocked))
                finally:call.close()
            root=args.output/"cancel-before-poll";call=Completion(library,finish,audit,root,source)
            call.begin(1,b"{}");call.close()
            assert not root.exists() and audit.retained(audit.service)==0 and not call.calls
            rows.append(dict(case="cancel-before-poll-has-no-effects",audit_started=False))
        finally:audit.close()
    else:
        for label,barrier,detach,fail in (
            ("detach-before-directory",8,True,False),
            ("detach-at-real-sync",0,True,False),
            ("status-sync-failure",0,False,True)):
            audit=original.Runtime(audit_library,common,images,True)
            root=args.output/label;raw=b'{"audit_warning":"keep","x":1}'
            call=Completion(library,finish,audit,root,source)
            try:
                # The second original hook argument selects a continuation
                # token, not an identity. Directory preparation has token 0.
                assert audit.arm(barrier,0)==0
                if not barrier:assert audit.sync_arm(2 if fail else 1)==0
                kind=2 if fail else 1;call.begin(kind,raw)
                if fail:
                    answer,trace=call.finish();assert audit.sync_entered()==1
                    expected=compare(args,guard,source,executable,call,root,raw,False,label)
                    assert answer[32:]==expected["pretty"].encode()
                    rows.append(dict(case=label,trace=trace,partial_line_retained=True,pretty=pin(answer[32:])))
                else:
                    assert call.poll_once() is None
                    until(lambda:audit.entered()==1 if barrier else audit.sync_entered()==1,3,"original worker barrier")
                    assert call.poll_once() is None and audit.retained(audit.service)==1
                    result=ctypes.create_string_buffer(128);ctypes.memset(result,0xa5,128);used=U64(99)
                    assert call.result(call.request,result,len(result),ctypes.byref(used))==INVALID
                    assert result.raw==b"\xa5"*128 and used.value==0
                    trace=Trace();assert call.trace(call.request,ctypes.byref(trace))==0 and trace.audit_starts==1
                    # Destroying the outer completion consumes only its caller handle.
                    call.close();assert audit.retained(audit.service)==1
                    ctypes.memset(call.response,0x7e,len(call.response))
                    if barrier:assert audit.release(1)==0
                    else:audit.sync_release()
                    until(lambda:audit.retained(audit.service)==0,5,"original detached worker completion")
                    expected=compare(args,guard,source,executable,call,root,raw,True,label)
                    rows.append(dict(case=label,audit_starts=trace.audit_starts,
                        actual_detached_worker_completed=True,event=pin((root/"audit/events.jsonl").read_bytes()),
                        expected_pretty_if_attached=pin(expected["pretty"].encode())))
            finally:call.close();audit.close()
    assert set(os.listdir("/proc/self/fd"))==initial
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","native","audit-build","original","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--observed",action="store_true");args=parser.parse_args()
    for name in ("runtime","hepta","cold","native","audit_build","original"):setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute();args.output.mkdir();guard=Guard();loaded=[]
    try:
        guard.capture(Path(__file__));assert Path(__file__).read_bytes()==guard.capture(args.runtime/(TESTS+"qualify_observation_finish_physical.py"))
        source_path=args.runtime/(TESTS+"qualify_observation_finish.py");raw=guard.capture(source_path)
        source=ModuleType("finish_qualification_inputs");source.__file__=str(source_path)
        exec(compile(raw,str(source_path),"exec"),source.__dict__)
        previous=json.loads(guard.capture(args.original/"RESULT.json"));assert previous["status"]=="PASS" and previous["all_inputs_terminal_reread"]
        assert previous["qualification_inputs"][str(source_path)]==pin(raw)
        for name,identity in previous["qualification_inputs"].items():guard.capture(name,identity)
        for name,identity in previous["raw"]["oracle_inputs"].items():guard.capture(name,identity)
        assert all(not os.path.lexists(name) for name in previous["raw"]["oracle_missing_inputs"])
        item=previous["raw"]["oracle_executable"];executable=Path(item["path"]);guard.capture(executable,item["identity"])
        compiler,construction,audit,images,finish,original=source.admitted(args,guard)
        loaded=list(images.values())+list(finish.values())
        library,audit_library,common,proof=bundle(args,guard,construction,audit,original)
        rows=physical(args,guard,source,original,images,finish,library,audit_library,common,executable)
        if proof is not None:
            selection=proof["actual_selected_cc"];selected=shutil.which("cc")
            assert os.environ.get("PATH")==selection["search_path"] and selected is not None
            assert str(Path(selected).absolute())==selection["selected"]
            assert str(Path(selected).resolve(strict=True))==selection["resolved"]
        compiler._recheck();guard.recheck()
        assert all(not os.path.lexists(name) for name in previous["raw"]["oracle_missing_inputs"])
        write(args.output/"RESULT.json",dict(schema="hepta.runtime.observation-finish-physical.v1",status="PASS",
            observed=args.observed,cases=rows,case_count=len(rows),test_only_carrier=proof,
            real_retained_append_owner=True,actual_syscall_sync_and_worker_lifecycle=True,
            configuration_callback="explicit private fixed-root fixture; no installed-owner qualification claimed",
            raw_reference="private successful preflight fixture; real public lookup qualified separately",
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            installed_configuration_query_qualified=False,installed_public_route_qualified=False))
        print(json.dumps(dict(status="PASS",cases=len(rows),observed=args.observed,installed_public_route_qualified=False)),flush=True)
    except BaseException as error:
        write(args.output/"FAILURE.json",dict(status="FAIL",type=type(error).__name__,message=str(error),traceback=traceback.format_exc()));raise
    finally:
        for image in loaded:image.close()
if __name__=="__main__":main()
