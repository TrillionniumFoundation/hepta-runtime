"""Exercise the actual REA gateway with actual typed, config-codec, roots and body images.

The query16 envelope is a controlled private loan of an actual original
configuration-codec arena. Public process qualification separately exercises
the real installed configuration owner and stdin/stdout transport.
"""
from pathlib import Path
import argparse, ctypes, hashlib, json, os, struct
from rea_verify_native_transport import Body
Q=lambda raw,at:struct.unpack_from("<Q",raw,at)[0]
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
CALL=0xfffffff0;GROW=0xffffffd0;DELIVERY=0xffffffcd;CANCELLED=0xfffffff7

def grow(session,kind,needed):
    key="_workspace" if kind==1 else "_output"
    capkey="workspace_capacity" if kind==1 else "output_capacity"
    old=getattr(session,capkey)
    assert needed>old
    cap=(needed+4095)&~4095
    prior=ctypes.string_at(getattr(session,key),old)
    buffer=ctypes.create_string_buffer(cap+16)
    ctypes.memmove(buffer,prior,len(prior))
    setattr(session,key,buffer);setattr(session,capkey,cap)

def main():
    p=argparse.ArgumentParser()
    for n in ("source","components","body-components","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    import sys
    sys.path.insert(0,str(a.source/"scripts"))
    from hia_native_loader import NativeModule
    rows=json.loads(a.components.read_bytes())
    modules={k:NativeModule(v["manifest"],manifest_sha256=v["manifest_sha256"]) for k,v in rows.items()}
    body=Body(a.source,a.body_components);events=[];results=[]
    files=a.output/"casefiles";files.mkdir()
    path=files/"evidence.json";path.write_bytes(b"{}")
    def native(name,session,wire):
        c,o,w=session.invoke_raw(wire)
        events.append(dict(module=name,input_bytes=len(wire),input_sha256=SHA(wire),code=c,
                           output_sha256=SHA(o),workspace_sha256=SHA(w),output_capacity=len(o),workspace_capacity=len(w)))
        return c,o,w
    def leaf(name,wire):
        with modules[name].session(output_capacity=256 if name=="params" else 64,workspace_capacity=4096) as session:
            while True:
                c,o,w=native(name,session,wire)
                if c==GROW:
                    assert o[:8]==b"HGRWS002" and Q(o,24)==0
                    grow(session,Q(o,8),Q(o,16));continue
                if name=="params":
                    assert c==256 and o[:8]==b"HRVPR001"
                    status=Q(o,8)
                    if status in (2,3):
                        grow(session,status-1,Q(o,80));continue
                    assert status in (0,1)
                    size=256+Q(o,56)+Q(o,72)
                    return c,o[:size]
                assert 64<=c<=len(o) and o[:8]==b"HRCFGM01" and Q(o,24)==c-32
                return c,o[:c]
    def config(roots):
        raw=json.dumps(dict(state_dir=str(files),hosts={},controller_workspace_roots=roots),
                       ensure_ascii=False,separators=(",",":")).encode()
        wire=b"HRCFGJ01"+struct.pack("<4Q",2,100,0,len(raw))+raw
        with modules["config_json"].session(output_capacity=1048576,workspace_capacity=1048576) as session:
            c,o,w=native("config_json",session,wire)
        assert c>=128 and c<=len(o) and o[:8]==b"HRCFGA01" and Q(o,8)==c and Q(o,24)==100
        payload=b"HRCFGI01"+struct.pack("<2Q",3,c)+o[:c]
        return b"HRCFGM01"+struct.pack("<3Q",0,0,len(payload))+payload
    def invoke(label,params,roots,cancel=False,wrong_roots_code=False,wrong_config_code=False):
        wire=b"HRVWQ002"+struct.pack("<5Q",1,len(params),0,0,0)+params
        envelope=config(roots);children=[];cache={};growths=deliveries=0
        with modules["gateway"].session(output_capacity=32,workspace_capacity=4096) as session:
            while True:
                c,o,w=native("gateway",session,wire)
                if c==GROW:
                    assert o[:8]==b"HGRWS002" and Q(o,24)==0
                    grow(session,Q(o,8),Q(o,16));growths+=1;continue
                if c!=CALL:
                    if wrong_roots_code or wrong_config_code:
                        assert c==0xffffffff,c
                        results.append(dict(label=label,code=c,children=children,growths=growths,delivery_retries=deliveries))
                        return c,b""
                    if cancel:
                        assert c==CANCELLED,c
                        results.append(dict(label=label,code=c,children=children,growths=growths,delivery_retries=deliveries))
                        return c,b""
                    assert c==32 and o[:8]==b"HRCFGM01"
                    length=32+Q(o,24);assert length<=len(o) and Q(o,16)==0
                    frame=o[:length]
                    results.append(dict(label=label,code=c,children=children,growths=growths,delivery_retries=deliveries,
                                        status=Q(frame,8),text_hex=frame[32:].hex(),frame_sha256=SHA(frame)))
                    return c,frame
                action=struct.unpack_from("<14Q",w,256)
                magic,seq,local,redelivery,inp,amount,out,capacity=action[:8]
                assert magic==int.from_bytes(b"HRVWA001","little") and redelivery in (0,1)
                assert inp>=4096 and amount<=len(w)-inp and out>=4096 and capacity<=len(w)-out
                childwire=w[inp:inp+amount]
                if not redelivery:
                    assert seq not in cache
                    children.append(local)
                    if local==0:
                        result,frame=leaf("params",childwire)
                    elif local==1:
                        assert childwire==b"HRCFGQ01"+struct.pack("<2Q",16,0)
                        result,frame=len(envelope),envelope
                        if wrong_config_code:result=32
                    elif local==2:
                        assert childwire==envelope[32:]
                        result,frame=leaf("roots",childwire)
                        if wrong_roots_code:result=32
                    elif local==3:
                        expected_path=os.fsencode(path)
                        expected_wire=b"HREAFPL1"+struct.pack("<3Q",1,len(expected_path),len(roots))+expected_path
                        expected_wire+=b"".join(struct.pack("<Q",len(r.encode()))+r.encode() for r in roots)
                        assert childwire==expected_wire
                        inpbuf=ctypes.create_string_buffer(childwire,len(childwire))
                        ctx=body.functions["create"](ctypes.addressof(inpbuf),len(childwire),ctypes.addressof(body.table))
                        assert ctx>0 and bytes(inpbuf)==childwire
                        body.live.add(ctx)
                        if cancel:
                            wake=os.eventfd(0,os.EFD_CLOEXEC|os.EFD_NONBLOCK)
                            assert body.functions["start"](ctx,wake)==0
                            assert body.functions["cancel"](ctx)==0 and body.join(ctx)==2
                            body.destroy(ctx);os.close(wake)
                            result,frame=CANCELLED,b""
                        else:
                            assert body.run(ctx) in (1,2)
                            actual,frame=body.result(ctx)
                            body.destroy(ctx);result=32
                    else:raise AssertionError(local)
                    cache[seq]=(result,frame)
                else:
                    assert seq in cache
                result,frame=cache[seq]
                new=bytearray(w)
                if len(frame)>capacity:
                    code=DELIVERY;deliveries+=1
                else:
                    code=result;new[out:out+len(frame)]=frame
                struct.pack_into("<Q",new,256+64,seq)
                struct.pack_into("<Q",new,256+72,code)
                struct.pack_into("<Q",new,256+96,len(frame))
                ctypes.memmove(session._workspace,bytes(new),len(new))
    params=json.dumps({"path":str(path)},separators=(",",":")).encode()
    _,frame=invoke("ordinary-root-query16",params,[str(files)])
    assert Q(frame,8)==1 and frame[32:]==b"REA Evidence requires field evidence_id (even when null)"
    path.write_bytes(b"{")
    _,frame=invoke("actual-invalid-json",params,[str(files)])
    assert Q(frame,8)==1 and frame[32:]==b"REA evidence must have no duplicate JSON object keys"
    path.write_bytes(b"{}")
    _,frame=invoke("513-original-root-values",params,[str(files)]+["/not-selected/"+str(i) for i in range(512)])
    assert Q(frame,8)==1 and frame[32:]==b"REA Evidence requires field evidence_id (even when null)"
    _,frame=invoke("typed-missing-path-before-config",b"{}",[str(files)])
    assert Q(frame,8)==2 and results[-1]["children"]==[0]
    _,frame=invoke("typed-wrong-type-before-config",b'{"path":7}',[str(files)])
    assert Q(frame,8)==2 and results[-1]["children"]==[0]
    invoke("actual-thread-drop",params,[str(files)],cancel=True)
    invoke("roots-complete-return-required",params,[str(files)],wrong_roots_code=True)
    invoke("config-query16-complete-return-required",params,[str(files)],wrong_config_code=True)
    assert all(r["growths"]>0 for r in results)
    assert all(r["delivery_retries"]>0 for r in results[:3])
    body.close()
    for mod in modules.values():mod.close()
    eventbytes="".join(json.dumps(row,sort_keys=True)+"\n" for row in events).encode()
    (a.output/"events.jsonl").write_bytes(eventbytes)
    report=dict(schema="hepta.runtime.rea-gateway-private-actual-chain.v1",status="PASS",cases=results,
                native_calls=len(events),events_sha256=SHA(eventbytes),actual_original_config_codec=True,
                controlled_query16_loan=True,public_process_qualified=False)
    (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)
if __name__=="__main__":main()
