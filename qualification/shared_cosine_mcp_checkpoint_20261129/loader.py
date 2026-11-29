#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Only ZIP/state/alias validation; reused from qualified #198, without any scoring entry point."""
import hashlib
import io
import json
import os
from pathlib import Path
import time
import zipfile
for key in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS"):
    os.environ[key]="1"
LOADS={"started":0,"completed":0}
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def read(path):
    return Path(path).read_bytes()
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
    LOADS["started"]+=1
    model=torch.load(io.BytesIO(payload),map_location="cpu",weights_only=True)
    LOADS["completed"]+=1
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


def validate(original_path,candidate_path,restored_path,selected,zip_member):
    import numpy as np
    import torch
    if np.__version__!="2.3.5" or torch.__version__!="2.6.0+cpu":
        raise RuntimeError("fixed independent framework versions differ")
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True)
    before=time.process_time()
    original=read(original_path);candidate=read(candidate_path);restored=read(restored_path)
    if restored!=original:
        raise RuntimeError("actual restored complete checkpoint differs")
    changed_members=zip_check(original,candidate,zip_member)
    zip_check(original,restored,zip_member)
    a=inspect(original_path,np,torch)
    b=inspect(candidate_path,np,torch)
    c=inspect(restored_path,np,torch)
    key=head_key(a,original,torch)
    changed=compare_states(a,b,key,selected,np,torch)
    original_head=a["tensors"][key].numpy().T.astype("<f4").tobytes()
    compare_states(a,c,key,original_head,np,torch)
    if len(a["tensors"])!=126 or key!="root/'out.1.weight'" or changed!=[key]:
        raise RuntimeError("fixed complete state inventory or edited tensor differs")
    return {"loaded_tensor_count":126,"head_key":key,"changed_tensor_keys":changed,
        "changed_zip_members":changed_members,"all_other_tensor_bytes_identical":True,
        "alias_topology_preserved":True,"metadata_preserved":True,"restored_bytes_identical":True,
        "framework_versions":{"numpy":np.__version__,"torch":torch.__version__},
        "framework_checkpoint_loads":dict(LOADS),"validation_body_cpu_seconds":time.process_time()-before,
        "validation_body_timing_excludes_imports_and_thread_setup":True,
        "model_forwards":0,"encoder_forwards":0,"head_score_contexts":0,"autograd_calls":0,
        "quality_remeasured":False,"fresh_holdout_evidence":False,"promotion":False}
