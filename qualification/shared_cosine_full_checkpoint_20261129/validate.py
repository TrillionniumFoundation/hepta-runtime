"""Independent ZIP, weights-only loader and F32 shared-head qualification."""
import argparse
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import zipfile

for key in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS"):
    os.environ[key]="1"
HERE=Path(__file__).resolve().parent
P=json.loads((HERE/"PROTOCOL.json").read_text())
sys.path.insert(0,str(HERE.parent/"shared_cosine_real_source_20261129"))
from common import P as SOURCE, helper, read, save, sha, verified

def configure():
    import numpy as np
    import torch
    if np.__version__!=P["runtime"]["numpy"] or torch.__version__!=P["runtime"]["torch"]:
        raise ValueError("fixed framework version differs")
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True)
    return np,torch

def tensor_bytes(tensor,torch):
    if tensor.layout!=torch.strided or tensor.device.type!="cpu":
        raise ValueError("unsupported state tensor layout or device")
    return tensor.detach().contiguous().reshape(-1).view(torch.uint8).numpy().tobytes()

def flatten(value,torch,prefix="root",tensors=None,metadata=None):
    tensors={} if tensors is None else tensors
    metadata={} if metadata is None else metadata
    if isinstance(value,torch.Tensor):
        tensors[prefix]=value
    elif isinstance(value,dict):
        for key in sorted(value,key=lambda x:(type(x).__name__,repr(x))):
            if not isinstance(key,(str,int)):
                raise ValueError("unregistered checkpoint mapping key")
            flatten(value[key],torch,prefix+"/"+repr(key),tensors,metadata)
    elif isinstance(value,(list,tuple)):
        metadata[prefix]={"kind":type(value).__name__,"length":len(value)}
        for index,item in enumerate(value):
            flatten(item,torch,prefix+"/"+str(index),tensors,metadata)
    elif value is None or isinstance(value,(str,int,float,bool)):
        metadata[prefix]={"kind":type(value).__name__,"value":value}
    else:
        raise ValueError("unregistered weights-only metadata type: "+type(value).__name__)
    return tensors,metadata

def inspect(path,np,torch):
    payload=read(path)
    model=torch.load(io.BytesIO(payload),map_location="cpu",weights_only=True)
    tensors,metadata=flatten(model,torch)
    inventory={}
    aliases={}
    for key,tensor in tensors.items():
        raw=tensor_bytes(tensor,torch)
        inventory[key]={"shape":list(tensor.shape),"dtype":str(tensor.dtype),
                        "stride":list(tensor.stride()),"storage_offset":tensor.storage_offset(),
                        "bytes":len(raw),"sha256":sha(raw)}
        aliases.setdefault(tensor.untyped_storage().data_ptr(),[]).append(key)
    alias_groups=sorted(sorted(keys) for keys in aliases.values())
    json.dumps(metadata,sort_keys=True,allow_nan=False)
    return dict(tensors=tensors,metadata=metadata,inventory=inventory,aliases=alias_groups)

def head_key(inspection,parent_bytes,torch):
    storage=parent_bytes[2493568:2493568+96*256*4]
    expected=sha(storage)
    keys=[key for key,tensor in inspection["tensors"].items()
          if tensor.dtype==torch.float32 and list(tensor.shape)==[256,96]
          and sha(tensor_bytes(tensor,torch))==expected]
    if len(keys)!=1:
        raise ValueError("original storage does not identify exactly one loaded projection tensor")
    return keys[0]

def zip_check(original,candidate,target_name):
    changed=[]
    with zipfile.ZipFile(io.BytesIO(original)) as old,zipfile.ZipFile(io.BytesIO(candidate)) as new:
        if old.testzip() is not None or new.testzip() is not None:
            raise ValueError("framework-independent ZIP CRC failed")
        if old.namelist()!=new.namelist():
            raise ValueError("ZIP member order changed")
        fields=("filename","compress_type","flag_bits","file_size","compress_size",
                "header_offset","date_time","extra","comment","create_system","external_attr")
        for left,right in zip(old.infolist(),new.infolist()):
            if any(getattr(left,k)!=getattr(right,k) for k in fields):
                raise ValueError("ZIP metadata changed outside CRC")
            a,b=old.read(left),new.read(right)
            if a!=b:
                changed.append(left.filename)
                if left.filename!=target_name:
                    raise ValueError("non-head ZIP member changed")
            elif left.CRC!=right.CRC:
                raise ValueError("unchanged member CRC changed")
    if changed not in ([],[target_name]):
        raise ValueError("unexpected changed storage set")
    return changed

def compare_states(parent,child,key,head_bytes,np,torch):
    if (parent["metadata"]!=child["metadata"] or parent["aliases"]!=child["aliases"]
            or set(parent["tensors"])!=set(child["tensors"])):
        raise ValueError("checkpoint metadata, tensor keys or alias topology changed")
    changed=[]
    for name in parent["tensors"]:
        a,b=parent["inventory"][name],child["inventory"][name]
        if any(a[k]!=b[k] for k in ("shape","dtype","stride","storage_offset","bytes")):
            raise ValueError("tensor metadata changed")
        if a["sha256"]!=b["sha256"]:
            changed.append(name)
            if name!=key:
                raise ValueError("protected tensor bytes changed")
    loaded=child["tensors"][key].detach().numpy().T.astype("<f4").tobytes()
    if loaded!=head_bytes or changed not in ([],[key]):
        raise ValueError("loaded projection differs from selected F32 words")
    return changed

def score32(x,text,weight,np,torch):
    with torch.inference_mode():
        a=torch.nn.functional.linear(torch.from_numpy(x.astype(np.float32)),weight)
        b=torch.nn.functional.linear(torch.from_numpy(text.astype(np.float32)),weight)
        an=torch.linalg.vector_norm(a,dim=1,keepdim=True)
        bn=torch.linalg.vector_norm(b,dim=1,keepdim=True)
        if min(an.min().item(),bn.min().item())<=1e-12:
            raise ValueError("F32 normalization singularity")
        return ((12*(a/an))@(b/bn).T).numpy().astype(np.float64)

def preflight(work,out):
    np,torch=configure()
    rows={}
    for seed in P["seeds"]:
        directory=work/str(seed)
        original=read(directory/"parent.pt")
        keep=read(directory/"keep.pt")
        if original!=keep or sha(original)!=SOURCE["member_sha256"][str(seed)]["parent"]:
            raise ValueError("KEEP container did not preserve every original byte")
        parent=inspect(directory/"parent.pt",np,torch)
        key=head_key(parent,original,torch)
        with np.load(directory/"basis.npz",allow_pickle=False) as data:
            expected=data["W0"].astype("<f4").tobytes()
        if parent["tensors"][key].numpy().T.astype("<f4").tobytes()!=expected:
            raise ValueError("loaded original projection differs from basis W0")
        rows[str(seed)]={"loaded_tensor_count":len(parent["tensors"]),"head_key":key,
            "inventory_sha256":sha(json.dumps(parent["inventory"],sort_keys=True).encode()),
            "metadata_sha256":sha(json.dumps(parent["metadata"],sort_keys=True).encode()),
            "keep_byte_identical":True,"weights_only":True,"model_forwards":0}
    save(out,{"schema":"hepta.full-checkpoint.loader-preflight.v1","parents":rows,
              "framework_checkpoint_loads":3,"model_forwards":0})

def evaluate(inputs,work,seed,out):
    np,torch=configure()
    qc=helper()
    directory=work/str(seed)
    seal=json.loads(read(work/"CONTAINER_SEAL.json"))
    if set(seal["parents"])!={str(s) for s in P["seeds"]}:
        raise ValueError("all reconstructed candidates must be sealed first")
    row=seal["parents"][str(seed)]
    parent_bytes=read(directory/"parent.pt")
    candidate_bytes=read(directory/"candidate.pt")
    restored_bytes=read(directory/"restored.pt")
    selected=read(directory/"native"/"selected.f32")
    if (sha(candidate_bytes)!=row["candidate_checkpoint_sha256"]
            or sha(selected)!=P["expected"][str(seed)]["head_sha256"]
            or restored_bytes!=parent_bytes):
        raise ValueError("container or selected-head seal changed")
    writer=json.loads(read(directory/"APPLY.json"))
    changed_members=zip_check(parent_bytes,candidate_bytes,writer["zip"]["member"])
    zip_check(parent_bytes,restored_bytes,writer["zip"]["member"])
    parent=inspect(directory/"parent.pt",np,torch)
    child=inspect(directory/"candidate.pt",np,torch)
    restored=inspect(directory/"restored.pt",np,torch)
    key=head_key(parent,parent_bytes,torch)
    changed_tensors=compare_states(parent,child,key,selected,np,torch)
    original_head=parent["tensors"][key].numpy().T.astype("<f4").tobytes()
    compare_states(parent,restored,key,original_head,np,torch)
    if not qc.exact_radius(original_head,selected):
        raise ValueError("independent integer radius failed")
    archive_pin=SOURCE["archives"][str(seed)]
    archive_bytes=verified(inputs/archive_pin["file"],archive_pin)
    with tarfile.open(fileobj=io.BytesIO(archive_bytes),mode="r:") as archive:
        members=[m for m in archive.getmembers() if m.name=="held.npz"]
        if len(members)!=1 or not members[0].isfile() or members[0].size>4*1024*1024:
            raise ValueError("original held member differs")
        held_payload=archive.extractfile(members[0]).read()
    if sha(held_payload)!=SOURCE["member_sha256"][str(seed)]["held"]:
        raise ValueError("held archive hash differs")
    with np.load(directory/"basis.npz",allow_pickle=False) as data:
        basis={k:data[k] for k in data.files}
    with np.load(io.BytesIO(held_payload),allow_pickle=False) as data:
        held={k:data[k] for k in data.files}
    if (not np.array_equal(basis["text"],held["text"])
            or basis["W0"].astype("<f4").tobytes()!=original_head
            or held["W0"].astype("<f4").tobytes()!=original_head):
        raise ValueError("cached head or text identity differs")
    results={}
    all_pass=True
    for split,x,text,labels in (("dev",basis["dev"],basis["text"],basis["dev_y"]),
                                ("held",held["held"],held["text"],held["held_y"])):
        comparison={}
        for name,state in (("parent",parent),("candidate",child)):
            weight=state["tensors"][key].detach()
            a=score32(x,text,weight,np,torch)
            b=qc.score(x.astype(np.float64),text.astype(np.float64),
                       weight.numpy().T.astype(np.float64))
            ma,mb=qc.measure(a,labels),qc.measure(b,labels)
            expected=P["expected"][str(seed)][split+"_"+name]
            prior_error=max(abs(mb[g][m]-expected[g][m]) for g in ("new","old","all") for m in ("nll","top1"))
            score_error=float(np.max(np.abs(a-b)))
            nll_error=max(abs(ma[g]["nll"]-mb[g]["nll"]) for g in ("new","old","all"))
            disagreement=int(np.sum(a.argmax(axis=1)!=b.argmax(axis=1)))
            passed=(score_error<=P["tolerances"]["f32_score_max_abs"]
                    and nll_error<=P["tolerances"]["f32_mean_nll_max_abs"]
                    and disagreement==P["tolerances"]["argmax_disagreements"]
                    and prior_error<=P["tolerances"]["prior_f64_metric_max_abs"])
            all_pass=bool(all_pass and passed)
            comparison[name]={"f32_metrics":ma,"f64_metrics":mb,"max_score_abs":score_error,
                "mean_nll_max_abs":nll_error,"argmax_disagreements":disagreement,
                "prior_f64_metric_max_abs":prior_error,"parity_pass":bool(passed)}
        f32_gate=qc.gates(comparison["candidate"]["f32_metrics"],comparison["parent"]["f32_metrics"])[1]
        f64_gate=qc.gates(comparison["candidate"]["f64_metrics"],comparison["parent"]["f64_metrics"])[1]
        if f64_gate!=P["expected"][str(seed)][split+"_quality"]:
            raise ValueError("reconstructed candidate changed its original quality gate")
        results[split]={"comparisons":comparison,"f32_quality_gate":bool(f32_gate),"f64_quality_gate":bool(f64_gate)}
    save(out,{"schema":"hepta.full-checkpoint.framework-validation.v1","seed":seed,
        "head_key":key,"loaded_tensor_count":len(parent["tensors"]),
        "changed_tensor_keys":changed_tensors,"changed_zip_members":changed_members,
        "all_other_tensor_bytes_identical":True,"alias_topology_preserved":True,
        "restored_checkpoint_byte_identical":True,"weights_only_loader_pass":True,
        "f32_parity_pass":all_pass,"f32_joint_quality":bool(all(v["f32_quality_gate"] for v in results.values())),
        "f64_joint_quality":bool(all(v["f64_quality_gate"] for v in results.values())),
        "splits":results,"framework_checkpoint_loads":3,"f32_head_contexts":4,
        "f64_head_contexts":4,"encoder_forwards":0,"autograd_calls":0,
        "mcp_transaction_executed":False,"production_promotion":False})
    return all_pass

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("stage",choices=("preflight","evaluate"))
    parser.add_argument("--inputs",type=Path,required=True)
    parser.add_argument("--work",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--seed",type=int,choices=P["seeds"])
    args=parser.parse_args()
    if args.stage=="preflight":
        preflight(args.work,args.out)
    else:
        raise SystemExit(0 if evaluate(args.inputs,args.work,args.seed,args.out) else 2)
