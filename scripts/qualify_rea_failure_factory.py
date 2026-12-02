# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual pure Failure factories with original full-crate expected results.
All decisions and error text are produced by HIA. Python only supplies fixed frames,
records complete buffers, and compares with the original Rust outputs.
"""
from pathlib import Path
import ctypes,hashlib,json,platform,struct,sys,time,traceback,types
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
SOURCE_SHA="b2d69aa940587b189e8b4acef742aa30fe89c8714ac4143c40edfe0ea936b778"
BASE_SHA="bab7421cd1542b62352b7ff8cf27b22192476d13d60b3a25e19e0a466f34ac42"
WIRE_QA_SHA="6d74c7fbec59bdc53a9ab6c174875deeb32886ea86152fd6efd9c111e1ed9233"
WIRE_SOURCE_SHA="da7e5461dc1888b7f0273c19c8c6bfd0eca6a2c9ee1d52fee641de43c2003c7d"
WIRE_IMAGE_SHA="d7a20679456935b3a19724fb1f5c0f89169b6766513b3fcfd6f40b00cdef61e2"
CAPTURE_SHA="df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
CASE_SHA="ca00ef89c64c72a11d3da29a102972e0382ec152daeb7dd8642b33537675201a"
STDIN_SHA="9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c"
INVALID,CAPACITY=0xffffffff,0xfffffffe

def encoded(row):
    return(json.dumps(row,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False)+"\n").encode()

def changed(raw,at,value):
    data=bytearray(raw);struct.pack_into("<Q",data,at,value);return bytes(data)

def changed_byte(raw,at,value):
    data=bytearray(raw);data[at]=value;return bytes(data)

def raw_member(arena,parent,name):
    """Mechanical retained-node lookup; leave a genuine RawValue alias unresolved."""
    parent=b.resolved(arena,parent);assert b.word(arena,parent)==6
    node=b.word(arena,parent+24);seen=set()
    while node:
        assert node not in seen;seen.add(node)
        assert node>=b.ARENA_MIN and not node%8 and node+96<=b.word(arena,312)
        at,size=b.word(arena,node+40),b.word(arena,node+48)
        assert at<=b.word(arena,312)and size<=b.word(arena,312)-at
        if arena[at:at+size]==name:return node
        node=b.word(arena,node+16)
    return 0

def typed_uint(arena,node,maximum):
    token=b.scalar(arena,node,3)
    assert token and all(48<=c<=57 for c in token)
    value=int(token);assert 0<=value<=maximum
    return value

def descriptor(arena,absent=False):
    assert arena[:8]==b"HRAVDW01"and b.word(arena,40)==4 and b.word(arena,416)==0
    root,used=b.word(arena,336),b.word(arena,312)
    mode_text=b.scalar(arena,b.object_member(arena,root,b"mode"))
    mode={b"output":1,b"parser_failure":2,b"cancelled":3}[mode_text]
    operation=reason=path=b"";failure=maximum=entries=0
    partial=raw_member(arena,root,b"partial")
    if mode==1:
        operation=b.scalar(arena,b.object_member(arena,root,b"operation"))
        reason=b.scalar(arena,b.object_member(arena,root,b"reason"))
    elif mode==2:
        failure=raw_member(arena,root,b"failure");assert failure
        inp=b.object_member(arena,root,b"input")
        path=b.scalar(arena,b.object_member(arena,inp,b"path"))
        maximum=typed_uint(arena,b.object_member(arena,inp,b"max_file_bytes"),0xffffffffffffffff)
        entries=typed_uint(arena,b.object_member(arena,inp,b"max_entries"),0xffffffff)
    else:operation=b.scalar(arena,b.object_member(arena,root,b"operation"))
    if absent:
        assert mode in(1,3)and not partial
        root=used=0
    base=(4096+len(operation)+len(reason)+len(path)+7)&~7
    words=(mode,root,failure,used,len(operation),len(reason),len(path),maximum,entries,partial,base)
    return words,operation+reason+path

def initial(words,params,extra=0):
    assert len(words)==11 and words[-1]==(4096+len(params)+7)&~7
    state=bytearray(words[-1]+extra)
    state[4096:4096+len(params)]=params
    struct.pack_into("<8s13Q",state,0,b"HREFCQ01",1,1,*words)
    return bytes(state)

def request(state,words,opcode,sequence):
    assert len(state)>=words[-1]
    frame=bytearray(state);frame[:256]=bytes(256)
    struct.pack_into("<8s13Q",frame,0,b"HREFCQ01",opcode,sequence,*words)
    return bytes(frame)

def run_factory(arena,words,params,label,cap=65664,extra=0,growth="required",collect=False):
    state=initial(words,params,extra);op=seq=1
    parts=[];total=0;events={"grow":0,"continue":0,"partial_growth_payload":0}
    if collect:
        samples.setdefault("start",(arena,words,params,state))
        if words[0]==2:samples.setdefault("parser-start",(arena,words,params,state))
    for iteration in range(100000):
        before=request(state,words,op,seq)
        ret,out,after=b.invoke(factory_fn,arena,before,cap,"factory:"+label)
        assert 128<=ret<=min(cap,65664),(label,ret,op,seq)
        h=struct.unpack("<8s15Q",out[:128])
        assert h[0]==b"HREFCR01"and h[1]in(0,2,3)and h[2]==seq and h[3]==words[0]
        assert h[4]in range(1,8)and h[5]==ret-128 and h[7]==total
        assert h[8:11]==(words[1],words[3],words[9])and h[11:]==(0,)*5
        assert after[:256]==before[:256]and after[4096:words[-1]]==before[4096:words[-1]]
        assert out[ret:]==b"\xa5"*(cap-ret)
        payload=out[128:ret];parts.append(payload);total+=len(payload)
        if h[1]==2:
            assert h[6]>len(after)
            events["grow"]+=1;events["partial_growth_payload"]+=bool(payload)
            if collect:samples.setdefault("growth",(arena,words,params,after,h))
            extent=h[6]if growth=="required"else max(h[6],len(after)+64)
            assert growth in("required","one-frame")
            state=after+bytes(extent-len(after));op,seq=2,seq+1
            continue
        if h[1]==3:
            assert payload
            events["continue"]+=1
            if collect:samples.setdefault("stream",(arena,words,params,after,h))
            state,op,seq=after,2,seq+1
            continue
        result=b"".join(parts);assert len(result)==total
        if collect:samples.setdefault("terminal",(arena,words,params,after,h))
        return result,events
    raise AssertionError(("factory progress",label,events))

def alias_request(raw,levels):
    marker=b',"partial":';at=raw.rfind(marker)
    assert at>=0 and raw.endswith(b"}")
    before=raw[:at+len(marker)];partial=raw[at+len(marker):-1]
    assert before+partial+b"}"==raw
    for unused in range(levels):
        partial=b'{"$serde_json::private::RawValue":'+json.dumps(partial.decode(),ensure_ascii=False,separators=(",",":")).encode()+b"}"
    return before+partial+b"}"

def check_case(ordinal,case,raw,expected,chunk=65536,cap=65664,sort_budget=65536,
               extra=0,growth="required",alias_levels=0,absent=False,lane="primary"):
    label=str(ordinal)+":"+lane;first=b.calls
    supplied=alias_request(raw,alias_levels)if alias_levels else raw
    arena,steps=b.decode_borrow(supplied,label,chunk,sort_budget,65536)
    assert isinstance(arena,bytes)and arena[:8]==b"HRAVDW01"
    words,params=descriptor(arena,absent)
    if alias_levels:
        node=words[9];actual_aliases=0
        while b.word(arena,node)==8:
            actual_aliases+=1;node=b.word(arena,node+24)
        assert actual_aliases==alias_levels
    borrowed=b""if absent else arena
    result,events=run_factory(borrowed,words,params,label,cap,extra,growth,True)
    assert set(expected)=={"error","error_json","wire"}
    assert result==expected["error_json"].encode(),(label,result,expected["error_json"])
    b.strict_equal(json.loads(result),expected["error"])
    produced,more=b.decode_borrow(result,label+":result",chunk,sort_budget,65536)
    assert isinstance(produced,bytes)and produced[:8]==b"HRAVDW01"
    actual,wire,wire_events=fw.run_wire(produced,label,cap)
    b.strict_equal(actual,expected["wire"])
    row={"ordinal":ordinal,"id":case["id"],"lane":lane,"passed":True,"error_bytes":len(result),
         "error_sha256":SHA(result),"wire_bytes":len(wire),"wire_sha256":SHA(wire),
         "actual_error":json.loads(result),"expected_error":expected["error"],
         "actual_wire":actual,"expected_wire":expected["wire"],"decode_finish_steps":steps+more,
         "native_calls":b.calls-first,"factory_events":events,"wire_events":wire_events}
    observations.append(row);rows_stream.write(encoded(row));rows_stream.flush()

def control_names():
    labels=["start:"+name for name in("magic","opcode0","opcode3","seq0","seq2","context")]
    labels+=["mode:"+str(mode)for mode in(0,4,0xffffffffffffffff)]
    labels+=["reserved:"+str(at)for at in range(112,256,8)]+["reserved:byte255"]
    labels+=["workspace-capacity:"+str(n)for n in(0,127,128,255,256,4095)]
    labels+=["output-capacity:"+str(n)for n in(0,127,128,255)]
    labels+=["arena:"+name for name in("short","magic","phase","raw-pending","root","used")]
    labels+=["header:root","header:used","header:entries-over-u32","parameter:padding"]
    for suffix in("80","c0af","c280f0","eda080","f4908080","f5808080","e282","c2"):
        labels+=["utf8:"+field+":"+suffix for field in("operation","reason")]
    labels+=["utf8:path:"+suffix for suffix in("80","c0af","c280f0","eda080","f4908080","f5808080","e282","c2")]
    labels+=["growth:repeat","growth:skip","growth:restart","growth:same-extent"]
    labels+=["bound-word:"+str(at)for at in range(24,112,8)]
    labels+=["stream:repeat","stream:skip"]
    labels+=["stream:capacity:"+str(cap)for cap in(256,257,263,4096,65664)]
    labels+=["terminal:continue","terminal:restart"]
    assert len(labels)==len(set(labels))==96
    return labels

def protocol_controls():
    def done(label):
        assert label not in{row["label"]for row in controls}
        row={"label":label,"passed":True};controls.append(row);controls_stream.write(encoded(row));controls_stream.flush()
    def reject(label,arena,state,code=INVALID,cap=256):
        ret,out,after=b.invoke(factory_fn,arena,state,cap,"control:"+label)
        assert ret==code,(label,ret,code);done(label)
    arena,words,params,start=samples["start"]
    for label,at,value in(("magic",0,0),("opcode0",8,0),("opcode3",8,3),("seq0",16,0),("seq2",16,2),("context",256,1)):
        reject("start:"+label,arena,changed(start,at,value))
    for mode in(0,4,0xffffffffffffffff):
        reject("mode:"+str(mode),arena,changed(start,24,mode))
    for at in range(112,256,8):
        reject("reserved:"+str(at),arena,changed(start,at,1))
    reject("reserved:byte255",arena,changed_byte(start,255,1))
    for size in(0,127,128,255,256,4095):
        reject("workspace-capacity:"+str(size),arena,start[:size],CAPACITY)
    for size in(0,127,128,255):
        reject("output-capacity:"+str(size),arena,start,CAPACITY,size)
    reject("arena:short",arena[:77919],start)
    reject("arena:magic",changed(arena,0,0),start)
    reject("arena:phase",changed(arena,40,3),start)
    reject("arena:raw-pending",changed(arena,416,1),start)
    reject("arena:root",changed(arena,336,words[1]+8),start)
    reject("arena:used",changed(arena,312,words[3]-1),start)
    reject("header:root",arena,changed(start,32,words[1]+8))
    reject("header:used",arena,changed(start,48,words[3]+1))
    reject("header:entries-over-u32",arena,changed(start,88,1<<32))
    tiny_words=(1,0,0,0,1,0,0,0,0,0,4104)
    tiny=initial(tiny_words,b"a")
    reject("parameter:padding",b"",changed_byte(tiny,4097,1))
    for suffix in("80","c0af","c280f0","eda080","f4908080","f5808080","e282","c2"):
        bad=bytes.fromhex(suffix)
        for field in("operation","reason"):
            op=bad if field=="operation"else b"ok";reason=bad if field=="reason"else b""
            w=(1,0,0,0,len(op),len(reason),0,0,0,0,(4096+len(op)+len(reason)+7)&~7)
            reject("utf8:"+field+":"+suffix,b"",initial(w,op+reason))
    pa,pw,pp,ps=samples["parser-start"]
    for suffix in("80","c0af","c280f0","eda080","f4908080","f5808080","e282","c2"):
        bad=bytes.fromhex(suffix);w=list(pw);w[6]=len(bad);w[-1]=(4096+len(bad)+7)&~7
        reject("utf8:path:"+suffix,pa,initial(tuple(w),bad))
    ga,gw,gp,gs,gh=samples["growth"]
    cont=request(gs,gw,2,gh[2]+1)
    reject("growth:repeat",ga,changed(cont,16,gh[2]))
    reject("growth:skip",ga,changed(cont,16,gh[2]+2))
    reject("growth:restart",ga,request(gs,gw,1,1))
    ret,out,after=b.invoke(factory_fn,ga,cont,256,"control:growth-same-extent")
    h=struct.unpack("<8s15Q",out[:128])
    assert ret==128 and h[1]==2 and h[2]==gh[2]+1 and h[6]==gh[6]>len(after)and h[5]==0
    assert after[:256]==cont[:256]and after[4096:gw[-1]]==cont[4096:gw[-1]]
    done("growth:same-extent")
    expanded=gs+bytes(gh[6]-len(gs))
    for at in range(24,112,8):
        frame=bytearray(request(expanded,gw,2,gh[2]+1))
        value=b.word(frame,at);b.putword(frame,at,value^1)
        code=INVALID
        if at in(56,64,72):
            required=(4096+sum(b.word(frame,x)for x in(56,64,72))+7)&~7
            if required>len(frame):frame.extend(bytes(required-len(frame)))
            b.putword(frame,104,required)
        elif at==104:code=CAPACITY
        reject("bound-word:"+str(at),ga,bytes(frame),code)
    a,w,p,s,h=samples["stream"]
    continuing=request(s,w,2,h[2]+1)
    reject("stream:repeat",a,changed(continuing,16,h[2]))
    reject("stream:skip",a,changed(continuing,16,h[2]+2))
    for cap in(256,257,263,4096,65664):
        ret,out,after=b.invoke(factory_fn,a,continuing,cap,"control:stream-cap:"+str(cap))
        rh=struct.unpack("<8s15Q",out[:128])
        assert 128<=ret<=min(cap,65664)and rh[2]==h[2]+1 and rh[5]==ret-128 and rh[1]in(0,2,3)
        assert out[ret:]==b"\xa5"*(cap-ret)and after[4096:w[-1]]==continuing[4096:w[-1]]
        done("stream:capacity:"+str(cap))
    a,w,p,s,h=samples["terminal"]
    reject("terminal:continue",a,request(s,w,2,h[2]+1))
    reject("terminal:restart",a,request(s,w,1,1))
    assert [row["label"]for row in controls]==control_names()

def main():
    global b,fw,factory_fn,samples,observations,controls,rows_stream,controls_stream
    assert platform.system()=="Linux"and platform.machine()=="x86_64"and len(sys.argv)==3
    P,O=map(lambda name:Path(name).resolve(),sys.argv[1:]);O.mkdir(mode=0o700,exist_ok=False)
    base=(P/"qualify_rea_elf_input.py").read_bytes();assert SHA(base)==BASE_SHA
    b=types.ModuleType("_failure_factory_original_mechanical");b.__file__=str(P/"qualify_rea_elf_input.py")
    exec(compile(base,b.__file__,"exec"),b.__dict__)
    frozen=b.FrozenFiles();b.frozen=frozen;assert frozen.read(P/"qualify_rea_elf_input.py")==base
    frozen.read(Path(__file__))
    wire_code=frozen.read(P/"qualify_rea_failure_wire.py");assert SHA(wire_code)==WIRE_QA_SHA
    fw=types.ModuleType("_qualified_failure_wire_mechanical");fw.__file__=str(P/"qualify_rea_failure_wire.py")
    exec(compile(wire_code,fw.__file__,"exec"),fw.__dict__);fw.b=b;fw.samples={}
    plan=json.loads(frozen.read(P/"plan.json"))
    assert plan["schema"]=="hepta.runtime.rea-failure-factory-native-plan.v1"and plan["cases"]==443 and plan["paused_btree_v3_included"]is False
    assert plan["control_labels"]==control_names()
    data=frozen.read(P/"cases.jsonl");stdin=frozen.read(P/"original.stdin")
    assert SHA(data)==CASE_SHA and SHA(stdin)==STDIN_SHA
    cases=[json.loads(line)for line in data.split(b"\n")if line]
    requests=[line for line in stdin.split(b"\n")if line]
    expected=[json.loads(line)for line in frozen.read(P/"original.stdout").split(b"\n")if line]
    assert len(cases)==len(requests)==len(expected)==443
    for case,request_raw in zip(cases,requests):b.strict_equal(json.loads(request_raw),case["payload"])
    oracle=json.loads(frozen.read(P/"original-receipt.json"))
    assert oracle["state"]=="PASS"and oracle["factory_inputs"]==443 and oracle["compatibility_inputs"]==1440
    assert oracle["source_files"]==5504 and oracle["registry_packages"]==360 and oracle["adopted"]==[]
    assert oracle["source_unchanged"]and oracle["original_root_unchanged"]and oracle["original_lock_unchanged"]
    assert oracle["compatibility_stdout_exact"]is True
    assert SHA(frozen.read(P/"original-pinned-observer"))==oracle["binary_identity"]["sha256"]==plan["original_binary_sha256"]
    original_run=json.loads(frozen.read(P/"factory-original.result.json"))
    assert original_run["exit_code"]==0 and original_run["timed_out"]is False
    assert original_run["stdout"]["sha256"]==SHA(frozen.read(P/"original.stdout"))
    capture_code=frozen.read(P/"hia_full_frame_capture.py");assert SHA(capture_code)==CAPTURE_SHA
    capture_ns={"__name__":"_factory_full_frame_capture","__file__":str(P/"hia_full_frame_capture.py")}
    exec(compile(capture_code,capture_ns["__file__"],"exec"),capture_ns)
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
    assert SHA(b.images[-1][1])==b.JS_IMAGE_SHA
    fw.wire_fn=b.TimedNative(b.frozen_compile_image(P/"dependencies/failure-wire",WIRE_SOURCE_SHA),"failure-wire")
    assert SHA(b.images[-1][1])==WIRE_IMAGE_SHA
    factory_fn=b.TimedNative(b.frozen_compile_image(P/"build-1",SOURCE_SHA),"failure-factory")
    assert frozen.read(P/"build-1/image.bin")==frozen.read(P/"build-2/image.bin")==b.images[-1][1]
    assert SHA(frozen.read(P/"rea_failure_factory.hepta"))==SOURCE_SHA
    rawlog=(O/"full-frame-preimages.bin").open("xb");b.log=capture_ns["FrameCaptureWriter"](rawlog)
    rows_stream=(O/"observations.jsonl").open("xb");controls_stream=(O/"controls.jsonl").open("xb")
    observations=[];controls=[];samples={};failures=[];result={};started=time.monotonic()
    functions=[b.dec,b.fin,b.value,b.helper,fw.wire_fn,factory_fn]
    try:
        for ordinal,(case,raw,original)in enumerate(zip(cases,requests,expected)):
            try:check_case(ordinal,case,raw,original)
            except Exception:
                fail={"ordinal":ordinal,"id":case["id"],"lane":"primary","passed":False,"traceback":traceback.format_exc()}
                failures.append(fail);rows_stream.write(encoded(fail));rows_stream.flush()
            if ordinal%32==0:print(json.dumps({"completed":ordinal+1,"calls":b.calls,"failures":len(failures),"elapsed":time.monotonic()-started}),flush=True)
        for lane in plan["extra_lanes"]:
            ordinal=lane["ordinal"];case=cases[ordinal];assert case["id"]==lane["id"]
            args={key:lane[key]for key in("chunk","cap","sort_budget","extra","growth","alias_levels","absent","lane")}
            try:check_case(ordinal,case,requests[ordinal],expected[ordinal],**args)
            except Exception:
                fail={"ordinal":ordinal,"id":case["id"],"lane":lane["lane"],"passed":False,"traceback":traceback.format_exc()}
                failures.append(fail);rows_stream.write(encoded(fail));rows_stream.flush()
        protocol_controls()
        for address,image in b.images:assert ctypes.string_at(address,len(image))==image
        frozen.verify();assert not failures and len(observations)==443+len(plan["extra_lanes"])
        result={"state":"PASS_OBSERVATIONS_PENDING_COMPLETE_READBACK","cases":443,"observations":len(observations),"controls":len(controls),"calls":b.calls,"numeric_calls":b.numeric_calls,"all_readonly_and_canary_guards":True,"elapsed":time.monotonic()-started}
    except BaseException:
        result={"state":"FAIL","cases":443,"observations":len(observations),"controls":len(controls),"calls":b.calls,"numeric_calls":b.numeric_calls,"error":traceback.format_exc(),"elapsed":time.monotonic()-started}
        raise
    finally:
        b.log.close();rawlog.close();rows_stream.close();controls_stream.close()
        result.update(frame_capture=b.log.receipt(),failures=failures,native_factory_qualified=False,public_worker_qualified=False,whole_runtime_qualified=False,paused_btree_v3_included=False,scope="pure Failure factories and independent qualified wire composition")
        result["native_timing"]={f.name:{"calls":f.calls,"seconds":f.nanoseconds/1e9}for f in functions}
        try:frozen.verify();result["all_frozen_inputs_unchanged"]=True
        except BaseException:
            result["state"]="FAIL";result["all_frozen_inputs_unchanged"]=False;result["final_input_error"]=traceback.format_exc()
        (O/"loaded-inputs.json").write_text(json.dumps(frozen.records,sort_keys=True,indent=2)+"\n")
        (O/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result),flush=True)
        if result["state"]=="FAIL":raise RuntimeError("Factory component failed; all original observations retained")

if __name__=="__main__":main()
