"""Closed retained bytes only; this module never imports scientific or compiler code."""
from pathlib import Path
import importlib,os,struct,sys
from io_support import need,parse,sha,stable_read
KEY="wsp601614-b49-saved2288-native-belief-only-20261220-v1"
N=2288
ONE=0x3ff0000000000000
EXP64=0x7ff0000000000000
MAG64=0x7fffffffffffffff

def read_pin(pin,maximum=32<<20):
    need(set(pin)>={"path","bytes","sha256"},"complete pin")
    path=Path(pin["path"])
    need(path.is_absolute() and path.resolve()==path,"absolute canonical pin")
    need(type(pin["bytes"]) is int and 0<=pin["bytes"]<=maximum,"bounded pinned extent")
    raw=stable_read(path,pin["bytes"])
    need(len(raw)==pin["bytes"] and sha(raw)==pin["sha256"],"complete pinned bytes "+str(path))
    if "nlink" in pin:
        need(path.stat().st_nlink==pin["nlink"]==1,"original single-link host identity")
    return raw

def check_closure(p,root):
    need(p["execution_key"]==KEY and p["preparation_root"]==str(root),"one closed task")
    seen={};count=total=0
    for group in ("driver_files","retained_files","input_files"):
        for pin in p[group]:
            need(pin["path"] not in seen,"one canonical closure entry per file")
            raw=read_pin(pin)
            seen[pin["path"]]=pin["sha256"];count+=1;total+=len(raw)
    for name,pin in sorted(p["host_files"].items()):
        need(pin["path"] not in seen,"distinct host identity")
        raw=read_pin(pin);seen[pin["path"]]=pin["sha256"];count+=1;total+=len(raw)
    need(count==p["complete_pin_count"],"complete declared closure")
    return {"files":count,"bytes":total,"all_complete_bytes_verified":True}

def load_references(p):
    root=Path(p["reference_root"])
    need(root.is_absolute() and root.resolve()==root,"retained reference root")
    for pin in p["reference_modules"].values():read_pin(pin,65536)
    sys.path.insert(0,str(root))
    modules={}
    for name in ("belief_layout","belief_codec","fp_word_oracle","independent_sigmoid_interval"):
        need(name not in sys.modules,"reference imported only after full pin check")
        module=importlib.import_module(name)
        pin=p["reference_modules"][name]
        need(Path(module.__file__).resolve()==Path(pin["path"]),"exact retained reference origin")
        read_pin(pin,65536);modules[name]=module
    # belief_codec and the interval module import their retained dependencies.
    for name,module in modules.items():
        need(Path(module.__file__).resolve()==Path(p["reference_modules"][name]["path"]),"closed import origin")
    return modules

def checkpoint(raw):
    need(len(raw)==17592,"fixed full safetensors extent")
    hlen=struct.unpack_from("<Q",raw)[0]
    need(0<hlen<=4096 and 8+hlen<len(raw),"bounded original header")
    header=parse(raw[8:8+hlen]);base=8+hlen
    names={"network.w1":[48,85],"network.b1":[48],"network.w2":[4,48],"network.b2":[4]}
    need(set(header)-{"__metadata__"}==set(names),"four original tensors")
    spans={};intervals=[]
    for name,shape in names.items():
        value=header[name]
        need(set(value)=={"dtype","shape","data_offsets"} and value["dtype"]=="F32" and value["shape"]==shape,"original F32 tensor")
        lo,hi=value["data_offsets"]
        count=1
        for n in shape:count*=n
        need(type(lo) is type(hi) is int and 0<=lo<hi<=len(raw)-base and hi-lo==4*count,"complete tensor interval")
        spans[name]=(base+lo,base+hi);intervals.append((lo,hi))
    intervals.sort()
    need(intervals[0][0]==0 and intervals[-1][1]==len(raw)-base
         and all(a[1]==b[0] for a,b in zip(intervals,intervals[1:])),"complete unaliased payload")
    offsets=[spans["network.w2"][0]+(144+i)*4 for i in range(48)]+[spans["network.b2"][0]+12]
    words=[struct.unpack_from("<I",raw,offset)[0] for offset in offsets]
    need(all(w&0x7f800000!=0x7f800000 for w in words),"finite original B49")
    return {"header_bytes":base,"spans":spans,"B49_offsets":offsets,"B49_words":words}

def validate_identities(raw):
    document=parse(raw)
    need(type(document) is dict and set(document)=={"domain_codes","rows"}
         and document["domain_codes"]=={"0":"design161","1":"fresh128"},"original identity envelope")
    rows=document["rows"]
    need(type(rows) is list and len(rows)==N,"complete 2288 ordered identities")
    common={"domain","global_state","state","world_index"}
    policies={"BP4","COMPLETE_CK_V1","FORCED_WAIT_V3","SQ"}
    for i,row in enumerate(rows):
        domain="design161" if i<1387 else "fresh128"
        keys=common if domain=="design161" else common|{"source_policy","world"}
        need(type(row) is dict and set(row)==keys and row["domain"]==domain,"original domain-aware identity schema")
        need(all(type(row[k]) is int and row[k]>=0 for k in ("global_state","state","world_index")),"original integer provenance")
        if domain=="fresh128":
            world=row["world"]
            need(row["source_policy"] in policies and isinstance(world,str) and len(world)==6
                 and world[:4] in ("iid_","ood_") and world[4:].isascii() and world[4:].isdigit()
                 and 0<=int(world[4:])<=63,"original fresh provenance")
    return rows

def load_bound_data(p):
    data={name:read_pin(pin,2<<20) for name,pin in p["data"].items()}
    parent=checkpoint(data["BP4"]);candidate=checkpoint(data["CANDIDATE"])
    need(parent["header_bytes"]==candidate["header_bytes"] and parent["spans"]==candidate["spans"],"same original tensor layout")
    allowed={offset+j for offset in parent["B49_offsets"] for j in range(4)}
    need(all(a==b or i in allowed for i,(a,b) in enumerate(zip(data["BP4"],data["CANDIDATE"]))),"all non-B checkpoint bytes identical")
    ids=validate_identities(data["IDENTITIES"])
    h=data["H"];need(len(h)==N*48*8,"same saved H48 extent")
    hidden=[];augmented=bytearray()
    for i in range(N):
        row=struct.unpack_from("<48Q",h,i*384)
        need(all(w&EXP64!=EXP64 and w&MAG64<=ONE for w in row),"finite saved hidden within [-1,1]")
        hidden.append(row);augmented.extend(h[i*384:(i+1)*384]);augmented.extend(struct.pack("<Q",ONE))
    need(sha(augmented)==p["hidden49_sha256"],"exact original augmentation")
    need(len(data["MASKS"])==N*6 and len(data["LABELS"])==N,"complete masks and targets")
    masks=[]
    for i in range(N):
        values=data["MASKS"][i*6:(i+1)*6]
        need(all(v in (0,1) for v in values) and any(values),"complete legal mask")
        mask=sum(v<<j for j,v in enumerate(values));masks.append(mask)
        need(data["LABELS"][i]<6 and mask&(1<<data["LABELS"][i]),"original target remains legal")
    paired=parse(data["PAIRED_PROTOCOL"])
    need(paired["states"]==N and paired["candidate_sha256"]==p["candidate_sha256"],"original paired contract")
    same50=paired["same50_positions"]
    need(len(same50)==len(set(same50))==50 and all(type(i) is int and 0<=i<N for i in same50),"exact original same50 tuple")
    need(same50==p["same50_positions"],"no new selected rows")
    for arm,model in (("BASELINE",parent),("CANDIDATE",candidate)):
        scores=data[arm+"_Q6"];out4=data[arm+"_OUT4"];prob=data[arm+"_P"]
        actions=data[arm+"_ACTIONS"];matches=data[arm+"_MATCHES"]
        need((len(scores),len(out4),len(prob),len(actions),len(matches))==(N*48,N*32,N*8,N,N),"complete original output extents")
        for raw in (scores,out4,prob):
            need(all(w[0]&EXP64!=EXP64 for w in struct.iter_unpack("<Q",raw)),"finite saved F64 outputs")
        need(all(v in (0,1) for v in matches),"original match bytes")
        for i,a in enumerate(actions):need(a<6 and masks[i]&(1<<a),"original action is legal")
        for i in range(N):
            need(scores[i*48:i*48+8]==b"\0"*8 and scores[i*48+8:i*48+32]==out4[i*32:i*32+24],"original STOP and non-B outputs")
        wire=read_pin(p["head_inputs"][arm],1<<20)
        header=bytes.fromhex(p["head_headers_hex"][arm])
        need(len(header)==256 and wire[:256]==header and len(wire)==897544,"exact retained head wire and header")
        need(struct.unpack_from("<8Q",wire)==(int.from_bytes(b"HB49CH01","little"),1,N,392,49,8,N,0),"complete head input metadata")
        need(wire[256:648]==struct.pack("<49Q",*model["B49_words"]) and wire[648:]==augmented,"exact original B49 and H body")
        need(header[64:96]==bytes.fromhex(p["data"]["BP4" if arm=="BASELINE" else "CANDIDATE"]["sha256"])
             and header[96:128]==bytes.fromhex(p["hidden49_sha256"])
             and header[128:160]==bytes.fromhex(p["data"]["IDENTITIES"]["sha256"])
             and header[160:192]==bytes.fromhex(p["chain_profile"]["sha256"])
             and header[192:224]==bytes.fromhex(p["source_owner_binding"]["sha256"])
             and header[224:256]==bytes.fromhex(sha(wire[256:648])),"all six source bindings")
        model["wire"]=wire;model["header"]=header
    need(all(data["BASELINE_Q6"][i*48:i*48+32]==data["CANDIDATE_Q6"][i*48:i*48+32] for i in range(N)),"paired non-B score bytes unchanged")
    return data,{"BASELINE":parent,"CANDIDATE":candidate},hidden,masks,ids,same50
