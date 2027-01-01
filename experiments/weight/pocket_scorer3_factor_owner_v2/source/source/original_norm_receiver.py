# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Minimal receiver for unchanged original norm/full_effective_weight methods.

This is not a model or a forward substitute. No Linear/LoRA constructors, RNG,
encoder, features, labels or policy consumer are invoked. Actual original F32
snapshot bytes supply every matrix including the full parent denominator.
"""
from pathlib import Path
import sys
from types import MethodType,SimpleNamespace
from pocket_scorer3_bytes import (
 FixedPlan,FACTOR_NAMES,MODEL_SOURCE_SHA,ORACLE_SOURCE_SHA,need,digest)
RESIDENT_SOURCE_SHA="5d4c0dc65fd5b765f4f01e949220854a352ef5cb2e984e5551d2470ec4f34cdb"

def make_original_norm_receiver(torch,model_module,resident_module,oracle_module,
                                adapter_parser,plan,snapshot_tensors):
    need(type(plan) is FixedPlan,"EXACT_FROZEN_PLAN")
    need(sys.byteorder=="little" and str(torch.__version__)=="2.9.1+cpu",
         "ORIGINAL_F32LE_TORCH_CPU_RUNTIME_REQUIRES_NEW_ENVIRONMENT_ADMISSION")
    for module,expected in ((model_module,MODEL_SOURCE_SHA),
                            (resident_module,RESIDENT_SOURCE_SHA),
                            (oracle_module,ORACLE_SOURCE_SHA)):
        need(digest(Path(module.__file__).read_bytes())==expected,
             "ORIGINAL_LOADED_SOURCE_FILE")
    binding=plan.binding
    expected={
      "parent_scorer_1":binding["parent_effective_anchors"]["scorer.1"],
      "parent_scorer_3":binding["parent_effective_anchors"]["scorer.3"],
      "parent_act_head_2":binding["parent_effective_anchors"]["act_head.2"],
      **binding["base_and_bias_anchors"]}
    need(set(snapshot_tensors)==set(expected),"EXACT_NINE_SNAPSHOT_TENSORS")
    for name,d in expected.items():
        raw=snapshot_tensors[name]
        need(type(raw) is bytes and len(raw)==d["bytes"] and digest(raw)==d["sha256"],
             "ACTUAL_PARENT_BASE_BIAS_SNAPSHOT_BYTES")
    child=adapter_parser.parse(plan.before_adapter)
    need(set(child.tensors)==set(FACTOR_NAMES),"ORIGINAL_SIX_CHILD_FACTORS")
    counts={"nn_Linear_constructions":0,"LoRA_constructions":0,"explicit_RNG_calls":0,
            "original_full_effective_calls_here":0,"original_norm_calls_here":0,
            "model_forward_calls":0,"raw_bytes_to_f32_tensor_conversions":0}
    def tensor(raw,shape):
        result=torch.frombuffer(bytearray(raw),dtype=torch.float32).clone().reshape(shape)
        need(torch.isfinite(result).all().item(),"FINITE_ORIGINAL_F32_BYTES")
        need(result.device.type=="cpu" and not result.requires_grad
             and result.is_contiguous(),"CPU_F32_FIXED_STRIDES")
        counts["raw_bytes_to_f32_tensor_conversions"]+=1
        return result
    parents={};adapters={}
    for layer,suffix,rows,rank,shape in (
      ("scorer.1","scorer_1",[0,1,2,3],2,(768,768)),
      ("scorer.3","scorer_3",[0],1,(1,768))):
        parent=tensor(snapshot_tensors["parent_"+suffix],shape)
        base=parent.clone()
        # Same original frozen-row reconstruction as deployed_oracles.load_context.
        # Uneditable rows are actual parent rows, never fabricated zero entries.
        base[rows]=tensor(snapshot_tensors["base_"+suffix+"_rows"],(len(rows),768))
        a=tensor(child.tensors["model."+layer+".A"].raw,(rank,768))
        b=tensor(child.tensors["model."+layer+".B"].raw,(len(rows),rank))
        receiver=SimpleNamespace(base=SimpleNamespace(weight=base,
                 bias=tensor(snapshot_tensors["bias_"+suffix],(shape[0],))),
                 A=a,B=b,row_index=torch.tensor(rows,dtype=torch.long,device="cpu"))
        receiver.full_effective_weight=MethodType(
            model_module.RowLoRALinear.full_effective_weight,receiver)
        adapters[layer]=receiver;parents[layer]=parent
    action=SimpleNamespace(
      base=SimpleNamespace(weight=tensor(snapshot_tensors["base_act_head_2"],(2,256)),
                           bias=tensor(snapshot_tensors["bias_act_head_2"],(2,))),
      A=tensor(child.tensors["model.act_head.2.A"].raw,(1,64)),
      B=tensor(child.tensors["model.act_head.2.B"].raw,(2,1)),
      col_index=torch.arange(64,dtype=torch.long,device="cpu"))
    action.full_effective_weight=MethodType(
        resident_module.MaskedActionLinear.full_effective_weight,action)
    adapters["act_head.2"]=action
    parents["act_head.2"]=tensor(snapshot_tensors["parent_act_head_2"],(2,256))
    context={"modules":{"model":model_module,"resident_model":resident_module},
             "adapters":adapters,"parents":parents,"tensor":tensor,
             "evidence":{"sources":{"model":{"sha256":MODEL_SOURCE_SHA},
                                    "resident_model":{"sha256":RESIDENT_SOURCE_SHA},
                                    "oracle":{"sha256":ORACLE_SOURCE_SHA}},
                "scope":"ORIGINAL_UNMODIFIED_NORM_METHODS_ON_REAL_F32_SNAPSHOT_RECEIVER",
                "original_nested_forward_executed":False,
                "model_or_layer_constructors_executed":False},
             "receiver_counts":counts}
    return context
