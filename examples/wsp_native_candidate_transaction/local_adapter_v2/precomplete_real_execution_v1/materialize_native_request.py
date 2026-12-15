"""Pure serialization only: no activation, SSH, native load, admission grant or execution.

Root supplies already reviewed actual binding, transaction and admission bytes.
This helper preserves those bytes. Its output still needs publication and native GO.
"""
import argparse,hashlib,json,os,re
from pathlib import Path
KEY="wsp-local-hia-real-precomplete-window-5177-v1"
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def encode(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,"duplicate JSON key");d[k]=v
    return d
def parse(b):
    return json.loads(b,object_pairs_hook=unique,parse_constant=lambda v:(_ for _ in ()).throw(ValueError(v)))
def complete(v):
    if isinstance(v,dict):return all(complete(x) for x in v.values())
    if isinstance(v,list):return all(complete(x) for x in v)
    return v is not None and not(isinstance(v,str) and v.startswith("__"))
def read(p,cap):
    p=Path(p);need(p.is_file() and not p.is_symlink(),"regular explicit local input")
    b=p.read_bytes();need(len(b)<=cap,"bounded input")
    return b
def write(directory,name,b):
    fd=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ("source-directory","binding","transaction-request","effect-admission","publication-commit","output"):
        ap.add_argument("--"+name,required=True)
    a=ap.parse_args();os.umask(0o077)
    need(re.fullmatch("[0-9a-f]{40}",a.publication_commit) is not None,"exact published source commit")
    src=Path(a.source_directory);protocol_raw=read(src/"PROTOCOL_FROZEN.json",32768);protocol=parse(protocol_raw)
    need(protocol["schema"]=="wsp-local-hia-precomplete-execution-protocol-v1" and
         protocol["native_hard_cap"]=={"controller":11,"patch":2},"fixed protocol")
    texts={}
    for name,spec in protocol["source_files"].items():
        need(Path(name).name==name,"flat source name")
        raw=read(src/name,65536);need({"bytes":len(raw),"sha256":sha(raw)}==spec,"source identity: "+name)
        texts[name]=raw.decode()
    binding_raw=read(a.binding,32768);binding=parse(binding_raw)
    need(complete(binding) and binding["schema"]=="wsp-local-hia-precomplete-actual-binding-v1" and
         binding["status"]=="ROOT_REVIEWED_READY_AND_EFFECT_APPROVED","actual approval slots required")
    need(set(binding)=={"schema","status","metadata_authority","activation_authority","files","transaction_request","effect_admission"},"closed binding")
    slots=parse(texts["BINDING_SLOTS.json"]);need(set(binding["files"])==set(slots["files"]),"exact metadata roles")
    for role,spec in binding["files"].items():
        need(set(spec)=={"path","bytes","sha256"} and spec["path"]==slots["files"][role]["path"]
             and type(spec["bytes"]) is int and 0<spec["bytes"]<=262144 and
             re.fullmatch("[0-9a-f]{64}",spec["sha256"]) is not None,"actual bounded metadata identity")
    for role in ("metadata_authority","activation_authority"):
        r=binding[role]
        need(set(r)=={"publication_commit","request_sha256","receipt_sha256","status"} and
             r["status"]=="ROOT_REVIEWED_COMPLETE" and re.fullmatch("[0-9a-f]{40}",r["publication_commit"])
             and all(re.fullmatch("[0-9a-f]{64}",r[k]) for k in ("request_sha256","receipt_sha256")),"actual provenance")
    txraw=read(a.transaction_request,65536);adraw=read(a.effect_admission,65536)
    for role,raw in (("transaction_request",txraw),("effect_admission",adraw)):
        need(binding[role]=={"bytes":len(raw),"sha256":sha(raw)},"preserve approved exact bytes")
    tx,ad=parse(txraw),parse(adraw)
    need(tx["op"]=="patch" and tx["params"]["recipe_id"]=="q26_wsp32_current_profile","one fixed Q26 window")
    expected={"schema":"wsp-local-hia-effect-admission-v1","request_sha256":sha(txraw),
      "profile_sha256":binding["files"]["ready_profile"]["sha256"],
      "adapter_protocol_sha256":protocol["adapter_protocol_sha256"],"effect":"one_isolated_retained_transaction",
      "native_hard_cap":{"controller":11,"patch":2},"retry":0,"production_eligible":False}
    need(ad==expected,"admission must name this exact effect")
    packet={"schema":"wsp-local-hia-precomplete-execution-packet-v1",
        "remote_source":texts["remote_native.py"],"protocol":protocol_raw.decode(),
        "actual_binding":binding_raw.decode(),"transaction_request":txraw.decode(),"effect_admission":adraw.decode()}
    packet_raw=encode(packet);need(len(packet_raw)<=196608,"fixed packet ceiling")
    template=parse(texts["H_REQUEST_TEMPLATE.json"])
    need(template["idempotency_key"]==KEY and template["host"]=="mac" and
         template["executable"]=="/usr/bin/python3" and template["timeout_seconds"]==100,"fixed H transport")
    need(template["args"]==["-B","-c",texts["mac_native.py"],sha(texts["mac_native.py"].encode()),
          "__ACTUAL_EXECUTION_PACKET_SHA256__","__PUBLICATION_COMMIT__"] and
          template["stdin"]=="__EXACT_ACTUAL_EXECUTION_PACKET__","literal template slots only")
    template["args"][-2:]=[sha(packet_raw),a.publication_commit];template["stdin"]=packet_raw.decode()
    out=Path(a.output);out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,raw in (("ACTUAL_BINDING.json",binding_raw),("TRANSACTION_REQUEST.json",txraw),
        ("EFFECT_ADMISSION.json",adraw),("EXECUTION_PACKET.json",packet_raw),("H_REQUEST.json",encode(template))):
        write(out,name,raw)
    receipt={"schema":"wsp-local-hia-precomplete-materialization-v1","status":"SERIALIZED_NOT_EXECUTED",
      "publication_commit":a.publication_commit,"protocol_sha256":sha(protocol_raw),
      "binding_sha256":sha(binding_raw),"transaction_request_sha256":sha(txraw),"admission_sha256":sha(adraw),
      "packet_sha256":sha(packet_raw),"H_request_sha256":sha(encode(template)),"H_request_bytes":len(encode(template)),
      "native_GO_still_required":True,"remote_file_read_or_profile_validation_performed_here":False,
      "profile_activation_or_new_review_or_admission_claim_created":False,"dispatch_native_model_solver_DP_build_calls":0}
    write(out,"MATERIALIZATION_RECEIPT.json",encode(receipt))
    for path in (out,out.parent):
        d=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
    print(encode(receipt).decode(),end="")
if __name__=="__main__":main()
