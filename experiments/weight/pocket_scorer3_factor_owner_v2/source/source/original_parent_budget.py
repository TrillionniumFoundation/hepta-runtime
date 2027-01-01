# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original PyTorch F32 parent-budget consumer; NOT a native budget implementation.

Root supplies an already admitted private original context. No context/model is
constructed here and no forward, labels, optimizer or checkpoint open occurs.
"""
from pathlib import Path
from types import SimpleNamespace
import math
from pocket_scorer3_bytes import (
 A_NAME,FACTOR_NAMES,FixedPlan,MODEL_SOURCE_SHA,ORACLE_SOURCE_SHA,need,digest)

class OriginalParentBudgetProbe:
    def __init__(self,torch,context,oracle,plan):
        need(type(plan) is FixedPlan,"EXACT_PLAN")
        self.T=torch;self.ctx=context;self.oracle=oracle;self.plan=plan
        self.last_restore_verified=None
        self.counts={"original_norm_attempts":0,"original_norm_completed":0,
                     "factor_install_attempts":0,"factor_install_completed":0,
                     "factor_restore_attempts":0,"factor_restore_completed":0,
                     "head_forward_calls":0,"training_steps":0,"labels_read":0}
        model=context["modules"]["model"]
        # This is a consistency check after root admission, not safe import
        # permission for arbitrary source. Root must bind the whole loaded closure.
        need(digest(Path(model.__file__).read_bytes())==MODEL_SOURCE_SHA,
             "ORIGINAL_MODEL_SOURCE_BYTES")
        need(digest(Path(oracle.__file__).read_bytes())==ORACLE_SOURCE_SHA,
             "ORIGINAL_ORACLE_SOURCE_BYTES")
        need(context["evidence"]["sources"]["model"]["sha256"]==MODEL_SOURCE_SHA,
             "ORIGINAL_LOADED_MODEL_EVIDENCE")
        need(model.PROFILE["per_layer_relative_limit"]==0.005
             and model.PROFILE["global_relative_limit"]==0.0025,
             "ORIGINAL_UNRELAXED_PROFILE")
        self.adapters=context["adapters"];self.parents=context["parents"]
        need(set(self.adapters)==set(self.parents)=={"scorer.1","scorer.3","act_head.2"},
             "ALL_THREE_PARENT_LAYERS")
        self.a=self.adapters["scorer.3"].A
        need(str(self.a.dtype)=="torch.float32" and self.a.device.type=="cpu"
             and tuple(self.a.shape)==(1,768) and self.a.is_contiguous()
             and not self.a.requires_grad,"PRIVATE_CPU_INFERENCE_FACTOR")
        self.pointer=self.a.data_ptr()
        self.initial_factors=self.factor_bytes()
        need(self.initial_factors[A_NAME]==plan.before_a,"REAL_STARTING_CHILD_A")
        need(all(self._fixed_descriptor(n,self.initial_factors[n])
                 for n in FACTOR_NAMES if n!=A_NAME),"OTHER_FIVE_ORIGINAL_FACTORS")
        self.base_bytes=self.immutable_bytes()
        self._check_parent_anchors()
        self._check_original_base()
        self.model=model

    def _fixed_descriptor(self,name,raw):
        d=self.plan.binding["other_five_factors"][name]
        return len(raw)==d["bytes"] and digest(raw)==d["sha256"]

    def factor_bytes(self):
        out={}
        for n in FACTOR_NAMES:
            layer=n[len("model."):].rsplit(".",1)[0];factor=n.rsplit(".",1)[1]
            out[n]=self.oracle.tensor_bytes(getattr(self.adapters[layer],factor))
        return out

    def immutable_bytes(self):
        return {layer+"."+which:self.oracle.tensor_bytes(getattr(a.base,which))
                for layer,a in self.adapters.items() for which in ("weight","bias")}

    def _check_parent_anchors(self):
        for layer,d in self.plan.binding["parent_effective_anchors"].items():
            tensor=self.parents[layer]
            need(str(tensor.dtype)=="torch.float32" and tensor.device.type=="cpu"
                 and list(tensor.shape)==d["shape"],"REAL_PARENT_F32_SHAPE")
            raw=self.oracle.tensor_bytes(tensor)
            need(len(raw)==d["bytes"] and digest(raw)==d["sha256"],"REAL_PARENT_F32_FULL_BYTES")

    def _check_original_base(self):
        anchors=self.plan.binding["base_and_bias_anchors"]
        actual={
          "base_scorer_1_rows":self.base_bytes["scorer.1.weight"][:4*768*4],
          "base_scorer_3_rows":self.base_bytes["scorer.3.weight"],
          "base_act_head_2":self.base_bytes["act_head.2.weight"],
          "bias_scorer_1":self.base_bytes["scorer.1.bias"],
          "bias_scorer_3":self.base_bytes["scorer.3.bias"],
          "bias_act_head_2":self.base_bytes["act_head.2.bias"]}
        for name,raw in actual.items():
            d=anchors[name]
            need(len(raw)==d["bytes"] and digest(raw)==d["sha256"],
                 "ACTUAL_ORIGINAL_BASE_OR_BIAS_WORDS")
        parent=self.oracle.tensor_bytes(self.parents["scorer.1"])
        need(len(self.base_bytes["scorer.1.weight"])==len(parent)
             and self.base_bytes["scorer.1.weight"][4*768*4:]==parent[4*768*4:],
             "ORIGINAL_UNEDITABLE_BASE_ROWS_EQUAL_PARENT")

    def verify_native_a(self,native_a):
        self.last_restore_verified=False
        need(type(native_a) is bytes and native_a==self.plan.selected_a,
             "BUDGET_INPUT_IS_NATIVE_SELECTED_A")
        need(self.factor_bytes()==self.initial_factors
             and self.immutable_bytes()==self.base_bytes
             and self.a.data_ptr()==self.pointer,"UNCHANGED_PRIVATE_CONTEXT")
        self._check_parent_anchors()
        report=None
        try:
            self.counts["factor_install_attempts"]+=1
            with self.T.no_grad():
                self.a.copy_(self.ctx["tensor"](native_a,(1,768)))
            self.counts["factor_install_completed"]+=1
            need(self.oracle.tensor_bytes(self.a)==native_a
                 and self.a.data_ptr()==self.pointer,"EXACT_NATIVE_A_CONSUMPTION")
            self.counts["original_norm_attempts"]+=1
            receiver=SimpleNamespace(adapters=self.adapters,parent_effective=self.parents)
            report=self.model.TradingDecisionCell.norm_report(receiver)
            self.counts["original_norm_completed"]+=1
            need(set(report["layers"])=={"scorer.1","scorer.3","act_head.2"},
                 "FULL_ORIGINAL_NORM_DOMAIN")
            for row in report["layers"].values():
                need(all(math.isfinite(row[k]) for k in ("delta_squared","base_squared","relative_l2"))
                     and row["base_squared"]>0 and row["delta_squared"]>=0,
                     "FINITE_ORIGINAL_NORM")
            need(type(report["within_profile"]) is bool
                 and math.isfinite(report["global_relative_l2"]),"ORIGINAL_GATE_TYPE")
            # Preserve the original bool and arithmetic; no replacement sum,
            # factor-norm proxy, ideal merged formula, tolerance or new baseline.
            return {"original_norm_report":report,"candidate_a_sha256":digest(native_a),
                    "source":"ORIGINAL_TradingDecisionCell.norm_report",
                    "parent_anchor":"ORIGINAL_FULL_F32_EFFECTIVE_MATRICES",
                    "native_budget_computation":False,"forward_calls":0}
        finally:
            self.counts["factor_restore_attempts"]+=1
            with self.T.no_grad():
                self.a.copy_(self.ctx["tensor"](self.plan.before_a,(1,768)))
            self.counts["factor_restore_completed"]+=1
            need(self.a.data_ptr()==self.pointer
                 and self.factor_bytes()==self.initial_factors
                 and self.immutable_bytes()==self.base_bytes,"EXACT_PRIVATE_CONTEXT_RESTORE")
            self._check_parent_anchors()
            self.last_restore_verified=True
