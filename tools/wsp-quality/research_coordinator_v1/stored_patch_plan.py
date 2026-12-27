"""Stored-bit plans for the one explicitly supported Laya F32 research layout."""
import hashlib,json,math,os,re,stat,struct
from pathlib import Path
from hia_backend import INPUT_PINS,HEADER,PAYLOAD,COUNT,load_inputs
from transaction_recovery import encoded,identity,unique
PLAN_SCHEMA="hepta.wsp.stored-f32-patch-plan.v1"
LAYOUT=[
 ("model.act_head.2.A",[1,64],[0,256],"protected ACT factor A"),
 ("model.act_head.2.B",[2,1],[256,264],"protected ACT factor B"),
 ("model.scorer.1.A",[2,768],[264,6408],"stored scorer.1 factor A"),
 ("model.scorer.1.B",[4,2],[6408,6440],"stored scorer.1 factor B"),
 ("model.scorer.3.A",[1,768],[6440,9512],"stored scorer.3 factor A"),
 ("model.scorer.3.B",[1,1],[9512,9516],"stored scorer.3 factor B"),
]
ALLOWED=[x[0] for x in LAYOUT[2:]]
PROTECTED=[x[0] for x in LAYOUT[:2]]
SYMBOL="wsp_f32_laya2379_transaction"
class CoordinatorError(RuntimeError):
    def __init__(self,code,message):self.code=code;super().__init__(message)
def require(ok,code,message):
    if not ok:raise CoordinatorError(code,message)
def read_file(path,limit=1<<20):
    path=Path(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=limit,"InvalidFile","bounded independent regular file required")
        chunks=[];n=0
        while True:
            b=os.read(fd,min(65536,limit-n+1))
            if not b:break
            n+=len(b);require(n<=limit,"InvalidFile","file grew beyond bound");chunks.append(b)
        z=os.fstat(fd)
        require((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"ChangedFile","file changed while reading")
        return b"".join(chunks)
    finally:os.close(fd)
def strict_json(raw):
    try:return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
    except (ValueError,UnicodeError) as e:raise CoordinatorError("InvalidJSON","exact duplicate-free finite JSON required") from e
def u64(text):
    require(type(text) is str and re.fullmatch("0|[1-9][0-9]*",text) is not None,"InvalidGeneration","canonical decimal generation required")
    value=int(text);require(value<1<<64,"InvalidGeneration","generation outside u64");return value
def finite(word):return int.from_bytes(word,"little")&0x7f800000!=0x7f800000
def inspect_bytes(raw):
    require(8<=len(raw)<=1<<20,"InvalidModel","bounded safetensors bytes required")
    hlen=struct.unpack("<Q",raw[:8])[0];offset=8+hlen
    require(0<hlen<=65536 and offset<=len(raw),"InvalidHeader","header length invalid")
    header=strict_json(raw[8:offset])
    require(type(header) is dict,"InvalidHeader","header object required")
    payload=raw[offset:];tensors=[]
    for name,meta in header.items():
        if name=="__metadata__":
            require(type(meta) is dict and all(type(k) is str and type(v) is str for k,v in meta.items()),"InvalidHeader","metadata must map strings")
            continue
        require(type(name) is str and type(meta) is dict and set(meta)=={"dtype","shape","data_offsets"},"InvalidTensor","exact tensor descriptor required")
        require(meta["dtype"]=="F32","UnsupportedDtype","this inspector version supports F32 only")
        shape=meta["shape"];bounds=meta["data_offsets"]
        require(type(shape) is list and all(type(x) is int and x>=0 for x in shape),"InvalidTensor","nonnegative integer shape required")
        count=math.prod(shape)
        require(type(bounds) is list and len(bounds)==2 and all(type(x) is int for x in bounds),"InvalidTensor","two integer offsets required")
        lo,hi=bounds
        require(0<=lo<=hi<=len(payload) and hi-lo==4*count and lo%4==hi%4==0,"InvalidTensor","F32 bounds do not match shape")
        nonfinite=sum(not finite(payload[i:i+4]) for i in range(lo,hi,4))
        known=next((x for x in LAYOUT if x[0]==name),None)
        tensors.append({"name":name,"dtype":"F32","shape":shape,"data_offsets":bounds,
            "file_offsets":[offset+lo,offset+hi],"words":count,"nonfinite_words":nonfinite,
            "payload":identity(payload[lo:hi]),
            "semantic_mapping":known[3] if known else "unclassified tensor",
            "mapping_basis":"fixed tensor-name/layout contract; no activation or circuit inference",
            "native_plan_role":"preserve" if name in PROTECTED else "eligible_scorer" if name in ALLOWED else "unsupported"})
    tensors.sort(key=lambda t:t["data_offsets"])
    pos=0
    for t in tensors:
        require(t["data_offsets"][0]==pos,"InvalidTensor","overlapping or gapped payload")
        pos=t["data_offsets"][1]
    require(pos==len(payload),"InvalidTensor","unaccounted payload bytes")
    return {"schema":"hepta.wsp.safetensors-inspection.v1","artifact":identity(raw),
        "header_bytes":offset,"header":identity(raw[:offset]),"payload_bytes":len(payload),
        "tensor_count":len(tensors),"F32_words":len(payload)//4,"tensors":tensors,
        "quality_status":"unproved","native_calls":0,"model_forward_calls":0,
        "interpretation_limit":"Stored structure and role contract only; not an autonomous semantic solver or quality evaluation."}
def check_fixed(raw):
    info=inspect_bytes(raw)
    require(info["header_bytes"]==HEADER and info["payload_bytes"]==PAYLOAD and len(raw)==9988,"UnsupportedLayout","fixed 9988-byte Laya layout required")
    require([(x["name"],x["shape"],x["data_offsets"]) for x in info["tensors"]]==[(n,s,o) for n,s,o,r in LAYOUT],"UnsupportedLayout","tensor order/shape/range differs from native contract")
    require(all(x["nonfinite_words"]==0 for x in info["tensors"]),"NonfiniteModel","finite stored F32 words required")
    return info
def kernel_binding():
    size,sha=INPUT_PINS["PARAMETER_TRANSACTION.so"]
    return {"bytes":size,"sha256":sha,"symbol":SYMBOL,"abi":"6u64 borrowed pointer/length words -> packed u64 status",
            "required_lengths":[9988,9516,9516],"registered_mcp_tool":False}
def words_for(parent,child):
    out=[]
    for name,shape,(lo,hi),role in LAYOUT:
        for offset in range(lo,hi,4):
            old=parent[HEADER+offset:HEADER+offset+4];new=child[HEADER+offset:HEADER+offset+4]
            if old==new:continue
            flat=(offset-lo)//4
            out.append({"payload_word_index":offset//4,"tensor":name,"tensor_flat_index":flat,
                        "old_f32_le_hex":old.hex(),"new_f32_le_hex":new.hex()})
    return out
def make_plan(parent,child,workspace_id,generation,dependency_pin):
    pinfo=check_fixed(parent);cinfo=check_fixed(child)
    require(parent[:HEADER+264]==child[:HEADER+264],"ProtectedChange","header and ACT must be identical")
    patch=words_for(parent,child)
    require(len(patch)==1 and all(x["tensor"] in ALLOWED for x in patch),"WrongPair","fixed one-word engineering pair required")
    body={"schema":PLAN_SCHEMA,"workspace_id":workspace_id,"expected_generation":generation,
        "parent":identity(parent),"candidate":identity(child),"header":pinfo["header"],
        "allowed_tensors":ALLOWED,"protected_tensors":PROTECTED,"protected_payload_range":[0,264],
        "changed_words":len(patch),"changed_bytes":sum(a!=b for a,b in zip(parent,child)),
        "patch_words":patch,"dependencies":dependency_pin,"kernel":kernel_binding(),
        "expected_native_calls":{"forward":1,"inverse_on_unproved_quality":1,"quality_gate":0},
        "quality_status":"unproved","promotion_supported":False,"research_only":True,
        "target_role":"new one-fraction-bit scorer perturbation; no historical-parent or model-quality claim",
        "planner_kind":"stored-parent-child-difference; not autonomous semantic optimization"}
    return {"plan_id":hashlib.sha256(encoded(body)).hexdigest(),**body}
def validate_plan(plan,parent,child,workspace_id,generation,dependency_pin,check_generation=True):
    require(type(plan) is dict,"InvalidPlan","plan object required")
    if check_generation:
        require(plan.get("expected_generation")==generation,"StaleGeneration","plan expected generation differs from research workspace")
    require(plan.get("workspace_id")==workspace_id,"WrongWorkspace","plan belongs to another workspace")
    expected=make_plan(parent,child,workspace_id,plan.get("expected_generation"),dependency_pin)
    u64(plan.get("expected_generation"))
    require(plan==expected,"InvalidPlan","stored plan fields, exact words, permissions, dependencies or identity differ")
    rebuilt=bytearray(parent)
    for row in plan["patch_words"]:
        i=row["payload_word_index"];pos=HEADER+4*i
        require(rebuilt[pos:pos+4].hex()==row["old_f32_le_hex"],"ExpectedMismatch","stored expected word differs")
        rebuilt[pos:pos+4]=bytes.fromhex(row["new_f32_le_hex"])
    require(bytes(rebuilt)==child,"WrongPair","stored words do not produce the exact engineering target")
    return parent[HEADER:],bytes(rebuilt[HEADER:])
