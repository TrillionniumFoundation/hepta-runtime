#!/usr/bin/env python3
"""Compare complete native capture-gateway continuation frames and bounded growth."""
from __future__ import annotations
import argparse,ctypes,hashlib,importlib.util,json,struct,sys,time
from pathlib import Path
P=lambda *v:struct.pack("<"+"Q"*len(v),*v)
W=lambda b:int.from_bytes(b,"little")
GET=lambda b,off:struct.unpack_from("<Q",b,off)[0]
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
GROW,CALL,INVALID,CANCEL=0xffffffd0,0xfffffff0,0xffffffff,0xfffffff7
def need(value,message):
    if not value:raise AssertionError(message)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","manifest","output"):parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
    helper=a.runtime/"tests/hia_native/public_hia_owner_wire.py"
    spec=importlib.util.spec_from_file_location("retained_complete_gateway_buffer_helpers",helper);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
    manifest_raw=a.manifest.read_bytes();module=NativeModule(a.manifest,manifest_sha256=PIN(manifest_raw)["sha256"])
    source=(a.runtime/"native/public_hia_borrowed_gateway.hepta").read_bytes();need(module.source_path.read_bytes()==source,"complete actual new gateway source")
    rows=[]
    def run(name,version,caps,rawlen,bad=None,cancel_at=None):
        request=m.packet(name,version,caps)
        quantum=1<<20
        while quantum<rawlen+64:quantum*=2
        capture_offset=1048624+7*quantum
        state_path=b"/retained/canonical/state"
        snapshot=b"HRCFGM01"+P(0,0,48)+b"HRCFBS01"+P(1,rawlen,1,2,capture_offset)
        context=b"HRCFGM01"+P(0,0,len(state_path))+state_path
        expected_hub=b"HRLYHQ01"+P(3,len(request),rawlen,len(state_path),1,2,1,capture_offset,0,0,0)+request+state_path
        payload=b'{"content":[],"isError":false}';result=m.frame(version-1,payload)
        if bad is not None:snapshot=bad(snapshot)
        session=module.session(output_capacity=64,workspace_capacity=0);stage=0;turns=[];high=0;replays=0
        try:
            for turn in range(32):
                code,out,work=session.invoke_raw(request);high=max(high,len(work));turns.append({"return":code,"output":PIN(out),"workspace":PIN(work)})
                if code==GROW:session=m.enlarge(module,session,out,work);continue
                if code==CALL:
                    action=struct.unpack_from("<14Q",work,256)
                    need(action[0]==W(b"HRLYAC01") and action[3]in(0,1) and action[8:]==(0,)*6,"complete original child or redelivery action")
                    if action[3]==0:stage+=1
                    else:replays+=1
                    need(1<=stage<=3 and action[2]==(0 if stage<3 else 1),"exact original child order")
                    expected=(b"HRCFGQ01"+P(19,0),b"HRCFGQ01"+P(6,0),expected_hub)[stage-1]
                    actual=work[action[4]:action[4]+action[5]];need(actual==expected,"whole forwarded child frame differs")
                    response=b"" if stage==cancel_at else (snapshot,context,result)[stage-1]
                    raw_return=CANCEL if stage==cancel_at else (64 if stage==3 else len(response))
                    if len(response)>action[7]:
                        need(action[3]==0,"original redelivery did not reserve the full response")
                        raw_return=0xffffffcd
                    elif response:
                        ctypes.memmove(ctypes.addressof(session._workspace)+action[6],response,len(response))
                    for off,value in ((64,action[1]),(72,raw_return),(96,len(response))):
                        struct.pack_into("<Q",session._workspace,256+off,value)
                    continue
                if cancel_at:
                    need(stage==cancel_at and code==CANCEL and GET(work,8)==0,"real retained child cancellation completion")
                elif bad is not None:need(stage==1 and code==INVALID,"malformed capture descriptor escaped to a later child")
                else:need(stage==3 and code==64 and out[:len(result)]==result,"entire final constructor frame differs")
                rows.append({"name":name,"version":version,"capabilities":caps,"raw_capture_length":rawlen,"private_hub_request_bytes":len(expected_hub),"cancel_child":cancel_at,"malformed_descriptor":bad is not None,"maximum_workspace":high,"original_delivery_replays":replays,"turns":turns});return
            raise AssertionError("complete continuation did not terminate")
        finally:session.close()
    try:
        for name in ("hia_read","hia_rollback"):
            for version in (2,3):
                for caps in (False,True):
                    for size in (2,65537,8<<20,32<<20,(33<<20)+17,1<<40):run(name,version,caps,size)
        bad=[]
        for off,value in ((0,0),(8,1),(16,1),(24,47),(32,0),(40,0),(40,2),(48,0),(56,0),(64,0),(64,1),(72,0)):
            def mutate(raw,off=off,value=value):
                value_raw=bytearray(raw);struct.pack_into("<Q",value_raw,off,value);return bytes(value_raw)
            bad.append(mutate)
        bad.extend([lambda raw:raw[:-1],lambda raw:raw+b"x"])
        for corrupt in bad:run("hia_read",2,True,12345,bad=corrupt)
        for version in (2,3):
            for stage in (1,2,3):run("hia_read",version,True,(33<<20)+17,cancel_at=stage)
        valid=[row for row in rows if not row["malformed_descriptor"] and row["cancel_child"] is None]
        for name in ("hia_read","hia_rollback"):
            for version in (2,3):
                for caps in (False,True):
                    subset=[row for row in valid if (row["name"],row["version"],row["capabilities"])==(name,version,caps)]
                    need(len({row["maximum_workspace"]for row in subset})==1 and len({row["private_hub_request_bytes"]for row in subset})==1,"raw capture size changed gateway allocation or request size")
        need(a.manifest.read_bytes()==manifest_raw and module.source_path.read_bytes()==source,"complete admitted source/image unchanged")
        report={"schema":"hepta.runtime.borrowed-gateway.continuation-controls.v1","status":"PASS","cases":rows,"case_count":len(rows),"full_valid_frame_comparisons":len(valid),"descriptor_refusals":len(bad),"cancellation_controls":6,"raw_capture_size_does_not_allocate_or_copy":True,"private_configuration_and_result_fixtures_explicit":True,"actual_public_stdio_qualified":False,"actual_worker_business_qualified":False,"manifest":PIN(manifest_raw),"source":PIN(source),"retained_helper":PIN(helper.read_bytes()),"elapsed_seconds":time.monotonic()-start}
        (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k!="cases"},sort_keys=True),flush=True)
    finally:module.close()
if __name__=="__main__":main()
