# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual HIA Failure::wire differential. No Python semantic expected-result generator."""
from pathlib import Path
import ctypes,hashlib,json,mmap,os,platform,struct,sys,time,traceback,types

SHA=lambda b:hashlib.sha256(b).hexdigest()
SOURCE_SHA="da7e5461dc1888b7f0273c19c8c6bfd0eca6a2c9ee1d52fee641de43c2003c7d"
BASE_SHA="bab7421cd1542b62352b7ff8cf27b22192476d13d60b3a25e19e0a466f34ac42"
CAPTURE_SHA="df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
CASE_SHA="a4f69f6871cc22d5ffd28bc97c94422cec493b526e248ddf581291d5e3a7b663"
STDIN_SHA="0c067f37f4df8a42ebc3e8dbf3038d0667abf88dea0d1348abb953d3fa1b3061"
PREFIX=b'{"op":"failure_wire","raw":'
INVALID,CAPACITY=0xffffffff,0xfffffffe

def encode(v):
    return (json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False)+"\n").encode()

def request(state,root,used,op,seq,ack=None):
    assert len(state)>=2048
    out=bytearray(state);out[:256]=bytes(256)
    struct.pack_into("<8s7Q",out,0,b"HREFWQ01",op,seq,0,root,root,used,0)
    if ack is not None:
        assert len(ack)==128;out[64:192]=ack
    return bytes(out)

def changed(data,at,value):
    copy=bytearray(data);struct.pack_into("<Q",copy,at,value);return bytes(copy)

def changed_byte(data,at,value):
    copy=bytearray(data);copy[at]=value;return bytes(copy)

def run_wire(arena,label,cap=65664,collect=False):
    root,used=b.word(arena,336),b.word(arena,312)
    state=bytes(2048);op=seq=1;ack=None;parts=[];total=0
    events={"grow":0,"numeric":0,"continue":0,"empty_continue":0}
    if collect:samples.setdefault("start",(arena,root,used))
    for iteration in range(100000):
        before=request(state,root,used,op,seq,ack)
        ret,out,after=b.invoke(wire_fn,arena,before,cap,"wire:"+label)
        assert 128<=ret<=cap,(label,ret,op,seq)
        h=struct.unpack("<8s15Q",out[:128])
        assert h[0]==b"HREFWR01"and h[1]in(0,1,2,3)and h[2]==seq and h[3]in range(6),(label,h)
        assert h[4]==ret-128 and h[6]==total and h[7]==b.resolved(arena,root)
        assert h[8:10]==(root,used)and h[11:]==(0,)*5
        assert out[ret:]==b"\xa5"*(cap-ret)and after[:256]==before[:256]
        payload=out[128:ret];phase=h[1]
        if phase==1:
            assert h[10]and payload==b.request(1,1,b.scalar(arena,h[10],3))
            good=b.number_reply(payload,label+":"+str(seq))
            events["numeric"]+=1
            if collect:
                samples.setdefault("pending",(arena,root,used,after,h,good))
                name="pending-zero"if b.word(good,32)&0x7fffffffffffffff==0 else"pending-nonzero"
                samples.setdefault(name,(arena,root,used,after,h,good))
            state,op,seq,ack=after,3,seq+1,good
            continue
        parts.append(payload);total+=len(payload)
        if phase==2:
            assert h[5]>len(after),(label,h[5],len(after))
            events["grow"]+=1
            if collect:samples.setdefault("growth",(arena,root,used,after,h,None))
            state=after+bytes(h[5]-len(after));op,seq,ack=2,seq+1,None
            continue
        if phase==3:
            events["continue"]+=1;events["empty_continue"]+=not bool(payload)
            if collect and payload:samples.setdefault("stream",(arena,root,used,after,h,None))
            state,op,seq,ack=after,2,seq+1,None
            continue
        assert phase==0
        wire=b"".join(parts)
        actual=json.loads(wire)
        assert set(actual)=={"resultType","content","isError","_meta"} and actual["resultType"]=="complete"
        if collect:samples.setdefault("terminal",(arena,root,used,after,h,None))
        return actual,wire,events
    raise AssertionError(("wire progress",label))

def check_case(case,expected,chunk=65536,cap=65664,sort_budget=65536,lane="primary"):
    original=case["request_json"].encode()
    assert original.startswith(PREFIX)and original.endswith(b"}")
    # A fixed observer frame around the exact original payload, not a JSON value conversion.
    raw=original[len(PREFIX):-1]
    assert PREFIX+raw+b"}"==original
    label=str(case["ordinal"])+":"+lane
    start=b.calls
    arena,steps=b.decode_borrow(raw,label,chunk,sort_budget,65536)
    assert isinstance(arena,bytes)and arena[:8]==b"HRAVDW01"and b.word(arena,40)==4 and b.word(arena,416)==0
    assert set(expected)=={"error","wire"}
    if "original_wire"in case:
        b.strict_equal(expected["wire"],case["original_wire"])
    actual,wire,events=run_wire(arena,label,cap,True)
    b.strict_equal(actual,expected["wire"])
    row={"ordinal":case["ordinal"],"label":case["label"],"lane":lane,"passed":True,
         "wire_bytes":len(wire),"wire_sha256":SHA(wire),"actual":actual,"expected":expected["wire"],
         "decode_finish_steps":steps,"native_calls":b.calls-start,"events":events}
    observations.append(row);rows_stream.write(encode(row));rows_stream.flush()

START_MUTATIONS=[
 ("magic",0,0),("opcode-zero",8,0),("opcode-four",8,4),("sequence-zero",16,0),("sequence-two",16,2),
 ("reserved-mode",24,1),("reserved-word",56,1),("unexpected-ack",64,1),
 ("reserved-192",192,1),("reserved-248",248,1),("initial-context",256,1)]
ACK_MUTATIONS=[
 ("magic",0,0),("phase-one",8,1),("sequence-zero",16,0),("length-zero",24,0),("length-large",24,33),
 ("infinity",32,0x7ff0000000000000),("negative-infinity",32,0xfff0000000000000),
 ("nan",32,0x7ff8000000000001),("reserved40",40,1),("reserved48",48,1),("reserved56",56,1)]

def control_names():
    names=["start:"+label for label,at,val in START_MUTATIONS]
    names += ["start:root-mismatch","start:failure-root-mismatch","start:used-plus-one","start:used-minus-one",
      "start:late-reserved","arena:magic","arena:unfinished","arena:pending-raw","arena:root-mismatch",
      "arena:used-mismatch","capacity:arena","capacity:workspace","capacity:output",
      "grow:old-sequence","grow:changed-root","grow:unexpected-ack","grow:preserves-required",
      "terminal:continue","terminal:restart","stream:old-sequence","stream:changed-used","stream:unexpected-ack",
      "stream:minimum-capacity"]
    for sample in("pending-zero","pending-nonzero"):
        names += [sample+":"+label for label,at,val in ACK_MUTATIONS]
        names += [sample+":continue-without-ack",sample+":old-sequence",sample+":padding",
                  sample+":wrong-numeric-sequence",sample+":real-ack-after-rejections"]
    names += ["pending-zero:wrong-zero-canonical"]
    return names

def frame_controls():
    def record(label):
        assert label not in {r["label"]for r in controls},label
        row={"label":label,"passed":True};controls.append(row);controls_stream.write(encode(row));controls_stream.flush()
    def reject(label,arena,state,code=INVALID,cap=256):
        ret,out,after=b.invoke(wire_fn,arena,state,cap,"control:"+label)
        assert ret==code,(label,ret,code)
        record(label)
    arena,root,used=samples["start"]
    initial=request(bytes(2048),root,used,1,1)
    for label,at,val in START_MUTATIONS:reject("start:"+label,arena,changed(initial,at,val))
    reject("start:root-mismatch",arena,changed(initial,32,root+8))
    reject("start:failure-root-mismatch",arena,changed(initial,40,root+8))
    reject("start:used-plus-one",arena,changed(initial,48,used+1))
    reject("start:used-minus-one",arena,changed(initial,48,used-1))
    reject("start:late-reserved",arena,changed_byte(initial,255,1))
    reject("arena:magic",changed(arena,0,0),initial)
    reject("arena:unfinished",changed(arena,40,3),initial)
    reject("arena:pending-raw",changed(arena,416,1),initial)
    reject("arena:root-mismatch",changed(arena,336,root+8),initial)
    reject("arena:used-mismatch",changed(arena,312,used-1),initial)
    reject("capacity:arena",arena[:77823],initial,CAPACITY)
    reject("capacity:workspace",arena,initial[:2047],CAPACITY)
    reject("capacity:output",arena,initial,CAPACITY,255)
    ga,gr,gu,gs,gh,unused=samples["growth"]
    cont=request(gs,gr,gu,2,gh[2]+1)
    reject("grow:old-sequence",ga,changed(cont,16,gh[2]))
    reject("grow:changed-root",ga,changed(cont,32,gr+8))
    reject("grow:unexpected-ack",ga,changed(cont,64,1))
    ret,out,after=b.invoke(wire_fn,ga,cont,256,"control:grow-preserves")
    h=struct.unpack("<8s15Q",out[:128])
    assert ret==128 and h[1]==2 and h[2]==gh[2]+1 and h[5]==gh[5]>len(after)
    assert after[:256]==cont[:256]and out[128:]==b"\xa5"*128
    record("grow:preserves-required")
    for sample in("pending-zero","pending-nonzero"):
        a,r,u,state,h,ack=samples[sample]
        for label,at,val in ACK_MUTATIONS:
            reject(sample+":"+label,a,request(state,r,u,3,h[2]+1,changed(ack,at,val)))
        reject(sample+":continue-without-ack",a,request(state,r,u,2,h[2]+1))
        reject(sample+":old-sequence",a,request(state,r,u,3,h[2],ack))
        reject(sample+":padding",a,request(state,r,u,3,h[2]+1,changed_byte(ack,127,1)))
        wrong=3 if sample=="pending-zero"else 2
        reject(sample+":wrong-numeric-sequence",a,request(state,r,u,3,h[2]+1,changed(ack,16,wrong)))
        if sample=="pending-zero":
            reject(sample+":wrong-zero-canonical",a,request(state,r,u,3,h[2]+1,changed_byte(ack,64,49)))
        good=request(state,r,u,3,h[2]+1,ack)
        ret,out,after=b.invoke(wire_fn,a,good,256,"control:"+sample+":good")
        rh=struct.unpack("<8s15Q",out[:128])
        assert 128<=ret<=256 and rh[0]==b"HREFWR01"and rh[2]==h[2]+1 and rh[1]in(0,1,2,3)
        assert out[ret:]==b"\xa5"*(256-ret)
        record(sample+":real-ack-after-rejections")
    a,r,u,state,h,unused=samples["terminal"]
    reject("terminal:continue",a,request(state,r,u,2,h[2]+1))
    reject("terminal:restart",a,request(state,r,u,1,1))
    a,r,u,state,h,unused=samples["stream"]
    cont=request(state,r,u,2,h[2]+1)
    reject("stream:old-sequence",a,changed(cont,16,h[2]))
    reject("stream:changed-used",a,changed(cont,48,u-1))
    reject("stream:unexpected-ack",a,changed(cont,64,1))
    ret,out,after=b.invoke(wire_fn,a,cont,256,"control:stream-minimum")
    rh=struct.unpack("<8s15Q",out[:128])
    assert 128<=ret<=256 and rh[1]in(0,1,2,3)and rh[2]==h[2]+1 and rh[4]==ret-128
    assert out[ret:]==b"\xa5"*(256-ret)
    record("stream:minimum-capacity")
    assert {r["label"]for r in controls}==set(control_names())

def main():
    global b,wire_fn,samples,observations,controls,rows_stream,controls_stream
    assert platform.system()=="Linux"and platform.machine()=="x86_64"and len(sys.argv)==3
    P,O=map(lambda p:Path(p).resolve(),sys.argv[1:]);O.mkdir(mode=0o700,exist_ok=False)
    baseline=(P/"qualify_rea_elf_input.py").read_bytes();assert SHA(baseline)==BASE_SHA
    b=types.ModuleType("_failure_wire_original_mechanical")
    b.__file__=str(P/"qualify_rea_elf_input.py")
    exec(compile(baseline,b.__file__,"exec"),b.__dict__)
    frozen=b.FrozenFiles();b.frozen=frozen
    assert frozen.read(P/"qualify_rea_elf_input.py")==baseline
    frozen.read(Path(__file__))
    plan=json.loads(frozen.read(P/"plan.json"))
    assert plan["schema"]=="hepta.runtime.rea-failure-wire-native-plan.v1"and plan["cases"]==1440
    assert plan["control_labels"]==control_names()and plan["paused_btree_v3_included"]is False
    assert SHA(frozen.read(P/"cases.jsonl"))==CASE_SHA and SHA(frozen.read(P/"original.stdin"))==STDIN_SHA
    cases=[json.loads(x)for x in frozen.read(P/"cases.jsonl").split(b"\n")if x]
    expected=[json.loads(x)for x in frozen.read(P/"original.stdout").split(b"\n")if x]
    assert len(cases)==len(expected)==1440
    assert frozen.read(P/"original.stdin")==b"".join(c["request_json"].encode()+b"\n"for c in cases)
    oracle=json.loads(frozen.read(P/"original-receipt.json"))
    assert oracle["exit"]==0 and oracle["cases"]==1440 and oracle["source_unchanged"]is True
    assert oracle["binary_sha256"]==plan["original_binary_sha256"]and oracle["source_files"]==plan["original_source_files"]
    assert oracle["stdout_sha256"]==SHA(frozen.read(P/"original.stdout"))and oracle["stdin_sha256"]==STDIN_SHA
    for ordinal,case in enumerate(cases):assert case["ordinal"]==ordinal
    helper_source=frozen.read(P/"hia_full_frame_capture.py");assert SHA(helper_source)==CAPTURE_SHA
    ns={"__name__":"_failure_wire_full_frame_capture","__file__":str(P/"hia_full_frame_capture.py")}
    exec(compile(helper_source,ns["__file__"],"exec"),ns)
    b.libc=ctypes.CDLL(None,use_errno=True)
    b.libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    b.libc.memcmp.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t];b.libc.memcmp.restype=ctypes.c_int
    b.CF=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
    b.maps=[];b.images=[];b.calls=b.numeric_calls=0
    b.dec=b.TimedNative(b.successor_image(frozen.folder(P/"dependencies/decode")),"decode")
    b.fin=b.TimedNative(b.finish_successor_image(frozen.folder(P/"dependencies/finish")),"finish")
    b.value=b.TimedNative(b.frozen_compile_image(P/"dependencies/number",b.NUMBER_SOURCE_SHA),"numeric")
    assert SHA(b.images[-1][1])=="6d86d4d2184b415ae7284dcebab9261ded1886a1e7fe71b9f11aeb426184edbd"
    b.helper=b.TimedNative(b.frozen_compile_image(P/"dependencies/js-number",b.JS_SOURCE_SHA),"js-number")
    assert len(b.images[-1][1])==52673 and SHA(b.images[-1][1])==b.JS_IMAGE_SHA
    wire_fn=b.TimedNative(b.frozen_compile_image(P/"build-1",SOURCE_SHA),"failure-wire")
    assert frozen.read(P/"build-1/image.bin")==frozen.read(P/"build-2/image.bin")==b.images[-1][1]
    assert SHA(frozen.read(P/"rea_failure_wire.hepta"))==SOURCE_SHA
    rawlog=(O/"full-frame-preimages.bin").open("xb");b.log=ns["FrameCaptureWriter"](rawlog)
    rows_stream=(O/"observations.jsonl").open("xb");controls_stream=(O/"controls.jsonl").open("xb")
    observations=[];controls=[];samples={};failures=[];result={};started=time.monotonic()
    funcs=[b.dec,b.fin,b.value,b.helper,wire_fn]
    try:
        for ordinal,(case,original)in enumerate(zip(cases,expected)):
            try:check_case(case,original)
            except Exception:
                fail={"ordinal":ordinal,"label":case["label"],"lane":"primary","passed":False,"traceback":traceback.format_exc()}
                failures.append(fail);rows_stream.write(encode(fail));rows_stream.flush()
            if ordinal%64==0:print(json.dumps({"completed":ordinal+1,"calls":b.calls,"failures":len(failures),"elapsed":time.monotonic()-started}),flush=True)
        for lane in plan["extra_lanes"]:
            case=cases[lane["ordinal"]];assert case["label"]==lane["label"]
            try:check_case(case,expected[case["ordinal"]],lane["chunk"],lane["output_capacity"],lane["sort_budget"],lane["lane"])
            except Exception:
                fail={"ordinal":case["ordinal"],"label":case["label"],"lane":lane["lane"],"passed":False,"traceback":traceback.format_exc()}
                failures.append(fail);rows_stream.write(encode(fail));rows_stream.flush()
        frame_controls()
        for address,image in b.images:assert ctypes.string_at(address,len(image))==image
        frozen.verify();assert not failures and len(observations)==1440+len(plan["extra_lanes"])
        result={"state":"PASS_OBSERVATIONS_PENDING_COMPLETE_READBACK","cases":1440,"observations":len(observations),
          "controls":len(controls),"calls":b.calls,"numeric_calls":b.numeric_calls,
          "all_readonly_and_canary_guards":True,"elapsed":time.monotonic()-started}
    except BaseException:
        result={"state":"FAIL","cases":1440,"observations":len(observations),"controls":len(controls),
          "calls":b.calls,"numeric_calls":b.numeric_calls,"traceback":traceback.format_exc(),"elapsed":time.monotonic()-started}
        raise
    finally:
        b.log.close();rawlog.close();rows_stream.close();controls_stream.close()
        result.update(frame_capture=b.log.receipt(),failures=failures,native_hia_qualified=False,
          public_worker_qualified=False,whole_runtime_qualified=False,paused_btree_v3_included=False,
          source_code_scope="pure Failure::wire only")
        result["native_timing"]={f.name:{"calls":f.calls,"seconds":f.nanoseconds/1e9}for f in funcs}
        try:frozen.verify();result["all_frozen_inputs_unchanged"]=True
        except BaseException:
            result["state"]="FAIL";result["all_frozen_inputs_unchanged"]=False;result["final_input_error"]=traceback.format_exc()
        (O/"loaded-inputs.json").write_text(json.dumps(frozen.records,sort_keys=True,indent=2)+"\n")
        (O/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result),flush=True)
        if result["state"]=="FAIL":raise RuntimeError("Failure wire component failed; all originals retained")

if __name__=="__main__":
    main()
