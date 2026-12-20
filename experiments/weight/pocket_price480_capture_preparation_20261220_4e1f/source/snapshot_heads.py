"""Read-only F32 word snapshots of the loaded base and original parent norm anchor."""
from __future__ import annotations
import os,re,sys
from pathlib import Path
from capture_support import need,canonical,sha,pinned,PARENT_SHA,LATEST_SHA,BASE_MANIFEST_SHA

RAW_TOTAL=2384908
TOTAL_CAP=3*1024**2
PART_CAP=1024**2
MANIFEST_CAP=65536
SHAPES={
 "parent_scorer_1":(768,768),"parent_scorer_3":(1,768),"parent_act_head_2":(2,256),
 "base_scorer_1_rows":(4,768),"base_scorer_3_rows":(1,768),"base_act_head_2":(2,256),
 "bias_scorer_1":(768,),"bias_scorer_3":(1,),"bias_act_head_2":(2,)}

def _tensors(cell):
    first=cell.adapters["scorer.1"];last=cell.adapters["scorer.3"];action=cell.adapters["act_head.2"]
    need(tuple(first.rows)==(0,1,2,3) and tuple(last.rows)==(0,)
        and tuple(action.rows)==(0,1),"EXACT_BASE_ROWS")
    return {
      "parent_scorer_1":cell.parent_effective["scorer.1"],
      "parent_scorer_3":cell.parent_effective["scorer.3"],
      "parent_act_head_2":cell.parent_effective["act_head.2"],
      "base_scorer_1_rows":first.base.weight.index_select(0,first.row_index),
      "base_scorer_3_rows":last.base.weight.index_select(0,last.row_index),
      "base_act_head_2":action.base.weight,
      "bias_scorer_1":first.base.bias,"bias_scorer_3":last.base.bias,"bias_act_head_2":action.base.bias}

def _raw(value,shape):
    import torch
    need(sys.byteorder=="little" and value is not None and value.dtype==torch.float32
         and tuple(value.shape)==shape and value.layout==torch.strided,"EXACT_SNAPSHOT_TENSOR")
    # Detach/copy/contiguous only; no forward, dtype conversion or weight assignment.
    cpu=value.detach().cpu().contiguous()
    return bytes(memoryview(cpu.numpy()).cast("B"))

def _write(path,raw):
    need(type(raw)is bytes and len(raw)<=PART_CAP,"SNAPSHOT_PART_CAP")
    with path.open("xb") as stream:
        offset=0
        while offset<len(raw):
            n=stream.write(raw[offset:])
            need(type(n)is int and n>0,"SNAPSHOT_SHORT_WRITE");offset+=n
        stream.flush();os.fsync(stream.fileno())
    path.chmod(0o400)
    _,pin=pinned(path,sha(raw),PART_CAP,False,len(raw))
    return {"name":path.name,"bytes":pin["bytes"],"sha256":pin["sha256"]}

def capture(cell,directory,adapter_pins,base_id):
    root=Path(directory);root.mkdir(mode=0o700)
    tensors=[];total=0
    for name,value in _tensors(cell).items():
        raw=_raw(value,SHAPES[name]);total+=len(raw)
        need(total<=RAW_TOTAL and total+MANIFEST_CAP<=TOTAL_CAP,"SNAPSHOT_TOTAL_CAP")
        records=[]
        for offset in range(0,len(raw),PART_CAP):
            part=raw[offset:offset+PART_CAP]
            pin=_write(root/("%s.part%02d.f32le"%(name,offset//PART_CAP)),part)
            records.append({**pin,"offset":offset})
        tensors.append({"name":name,"shape":list(SHAPES[name]),"dtype":"float32",
            "layout":"C_CONTIGUOUS_LITTLE_ENDIAN_RAW_WORDS","bytes":len(raw),"sha256":sha(raw),"parts":records,
            "basis":"ACTUAL_STORED_PARENT_EFFECTIVE_NORM_ANCHOR" if name.startswith("parent_")
                    else "ACTUAL_FROZEN_PRETRAINED_BASE_PARAMETER"})
    need(total==RAW_TOTAL and len(tensors)==9,"EXACT_SNAPSHOT_INVENTORY")
    manifest={"schema":"wsp.laya.readonly-head-snapshot.v1","base_id":base_id,
        "base_manifest_sha256":BASE_MANIFEST_SHA,"parent_adapter_sha256":PARENT_SHA,
        "latest_adapter_sha256":LATEST_SHA,"latest_factor_words":adapter_pins,
        "parent_anchor_restore_order":["restore_parent_original_scorer_only","restore_latest_trainable"],
        "effective_BA_real_arithmetic_identity_substituted_for_words":False,
        "parent_anchor_is_actual_F32_norm_reference":True,
        "scorer_1_base_rows":[0,1,2,3],"scorer_3_base_rows":[0],
        "act_head_2_base_rows":[0,1],"act_head_2_snapshot_columns":256,"act_head_2_editable_columns":64,
        "raw_bytes":total,"output_cap_bytes":TOTAL_CAP,"extra_model_forwards":0,"parameter_edits":0,
        "tensors":tensors}
    raw=canonical(manifest);need(len(raw)<=MANIFEST_CAP and total+len(raw)<=TOTAL_CAP,"SNAPSHOT_MANIFEST_CAP")
    pin=_write(root/"MANIFEST.json",raw)
    return manifest,pin

def verify_unchanged(cell,manifest):
    values=_tensors(cell);need(set(values)==set(SHAPES),"SNAPSHOT_RECHECK_SET")
    total=0
    for record in manifest["tensors"]:
        name=record["name"];raw=_raw(values[name],SHAPES[name]);total+=len(raw)
        need(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"HEAD_WORDS_CHANGED_DURING_CAPTURE:"+name)
    need(total==RAW_TOTAL,"SNAPSHOT_RECHECK_BYTES")
    return {"raw_bytes_rechecked":total,"all_nine_tensor_words_unchanged":True,"extra_model_forwards":0}
