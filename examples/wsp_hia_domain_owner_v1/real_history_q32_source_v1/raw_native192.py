# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read every original native192 packet/return; no ctypes, graph execution or value recurrence."""
import struct
from fractions import Fraction as F
from axis1_io import need,parse,canonical,identity,sha
from exact_q32 import rational, GROUPS
from frozen_math import error,classify,aggregate
from historical_inputs import gzip_object
WORLDS=tuple(f"{k}_{i:02d}" for k in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
OBJECTIVES=("primary","lpm_tau_A","es0")
K=1<<32
S=16

def packet_output(packet,output,actual_actions,expected_choices):
    need(type(packet) is bytes and len(packet)>=80,"complete original input")
    magic,n,na,ne,r0,r1=struct.unpack_from("<6Q",packet)
    need(magic==0x3142444e and r0==r1==0 and 1<=n<=1024 and na<=4096 and ne<=8192
         and len(packet)==48+32*n+32*na+16*ne,"original packet header/extent without truncation")
    need(len(actual_actions)==len(expected_choices)==n and len(output)==24+16*n
         and struct.unpack_from("<3Q",output)==(n,na,ne),"complete original output header")
    at_actions=48+32*n;at_edges=at_actions+32*na
    values=[];choices=[];ai=ei=0
    for i,a in enumerate(actual_actions):
        need(type(a) is int and 0<=a<=5,"fixed actual action")
        terminal,first,count,reward=struct.unpack_from("<QQQq",packet,48+32*i)
        need(terminal in (0,1) and first==ai and count==(0 if terminal else 1)
             and abs(reward)<=1<<30 and bool(terminal)==(a in (0,4,5)),
             "packet state is exactly the fixed original actual action kind")
        value,choice=struct.unpack_from("<qQ",output,24+16*i)
        need(-(1<<41)<value<(1<<41),"full signed native state value")
        if terminal:
            need(value==reward and choice==0xffffffff,"whole terminal value and full-u64 sentinel")
        else:
            need(reward==0 and ai<na,"fixed-policy nonterminal state")
            legal,first_edge,count_edge,instant=struct.unpack_from("<QQQq",packet,at_actions+32*ai)
            need(legal==1 and first_edge==ei and 1<=count_edge<=64 and abs(instant)<=1<<30,
                 "complete fixed-policy action row")
            mass=0
            for j in range(count_edge):
                need(ei+j<ne,"complete original edge extent")
                child,weight=struct.unpack_from("<QQ",packet,at_edges+16*(ei+j))
                need(i<child<n and weight<=K,"strict original DAG edge and nonnegative Q32 coefficient")
                mass+=weight
            need(mass<=K and choice==ai,"substochastic fixed row and full actual choice")
            ei+=count_edge;ai+=1
        need(type(expected_choices[i]) is int and choice==expected_choices[i],
             "every whole-u64 output choice equals pre-native original metadata")
        values.append(value);choices.append(choice)
    need(ai==na and ei==ne,"all original state/action/edge bytes consumed")
    return values,choices

def root_groups(roots,prior,objective):
    out={};atoms={"A":{},"1":{}}
    for group in GROUPS:
        split,law=group.split("/")
        tables={}
        for arm in ("A","1"):
            rows=roots[arm][group]
            need(type(rows) is list and len(rows)==16,"all16 complete original roots")
            mixture={}
            for i,row in enumerate(rows):
                aa=[];last=None
                for pair in row:
                    need(type(pair) is list and len(pair)==2,"exact original atom pair")
                    x,p=map(rational,pair)
                    need(p>0 and (last is None or last<x),"positive sorted original atom")
                    aa.append((x,p));last=x;mixture[x]=mixture.get(x,F(0))+p/16
                need(sum((p for _,p in aa),F(0))==1,"whole original root probability")
                atoms[arm][f"{split}_{i:02d}/"+law]=aa
            mass=F(0);tau=None;remaining=F(1,20);tail=F(0)
            for x,p in sorted(mixture.items()):
                mass+=p
                if arm=="A" and tau is None and mass>=F(1,20):tau=x
                take=min(remaining,p);tail+=x*take;remaining-=take
            need(mass==1 and remaining==0 and (arm!="A" or tau is not None),"same mixture quantile")
            cvar=tail*20;es=sum((-x*p for x,p in mixture.items() if x<0),F(0))
            metric=objective["mixed_metrics"][arm][group]
            need(cvar==rational(metric["lower_CVaR_5_percent"])
                 and es==rational(metric["expected_shortfall_at_zero"]),"original frozen mixture metrics")
            if arm=="A":
                lpm=sum((max(F(0),tau-x)*p for x,p in mixture.items()),F(0))
                need(tau-20*lpm==cvar,"precommitted baseline quantile dual identity")
            tables[arm]={"tau":tau,"cvar":cvar,"es0":es}
        out[group]={"tau_A":tables["A"]["tau"],"A":tables["A"],"AXIS1_exact":tables["1"]}
    return atoms,out

def native192_history(history,check):
    raw=history["native_raw"];result=history["native_result"];prior=history["prior"]
    prepared=parse(raw["PREPARED.json"]);meta=parse(raw["private/PREPARED_CALLS.json"])
    need(type(meta) is list and len(meta)==192 and prepared["native_calls_so_far"]==0
         and prepared["fixed_packet_order"]=="world, learned/independent, primary/LPM_tau_A/ES0",
         "all192 plans fixed before original first native call")
    need(prepared["actual_authority"]==result["actual_authority"]
         and prepared["actual_inputs"]==result["actual_input_report"]
         and prepared["original_inputs"]==result["original_input_report"],
         "original PREPARED and completed result share full data/owner authority")
    atoms,groups=root_groups(history["root_distributions"],prior,history["objective"])
    need(prepared["groups_tau_A"]=={g:str(groups[g]["tau_A"]) for g in GROUPS},
         "all original thresholds fixed from A before native192")
    counts=dict(prepared["counts"]);reports=[];actions={};action_records=[];total_states=0
    order=[(world,law,obj) for world in WORLDS for law in LAWS for obj in OBJECTIVES]
    for world in WORLDS:
        f=gzip_object(history["archive"]["B/private/"+world+"/ACTUAL_FORWARD.json.gz"])
        need(set(f["actions"])=={"A","0","1"} and f["all_A_word_gates_pass"] is True
             and f["independent_H_audit_calls"]==0,"actual original forward authority")
        labels=f["actions"]["1"]
        need(type(labels) is list and 1<=len(labels)<=1024
             and all(type(a) is int and 0<=a<=5 for a in labels),"whole actual action vector")
        actions[world]=labels
    for index,(world,law,obj) in enumerate(order):
        check();p=meta[index];tag=f"call_{index:03d}"
        need(p["call"]==index and p["world"]==world and p["law"]==law and p["objective"]==obj,
             "original fixed192 packet order")
        packet=raw["private/"+tag+"_input.bin"];output=raw["private/"+tag+"_output.bin"]
        need(identity(packet)==p["packet"],"PREPARED points to entire original input bytes")
        values,choices=packet_output(packet,output,actions[world],p["expected_choice_rows"])
        n=len(values);total_states+=n
        need(p["states"]==n,"complete original state count")
        ah=sha(b"".join(struct.pack("<q",a) for a in actions[world]))
        need(p["AXIS1_action_sha256"]==ah,"all packets bind original actual actions, never reference labels")
        zero=p["exact_zero_by_original_support"]
        need(type(zero) is list and len(zero)==n and all(type(x) is bool for x in zero),
             "complete source-bound pre-native structural-zero vector")
        if obj=="primary":
            need(not any(zero),"primary interval never uses nonprimary zero shortcut")
        else:
            need(all(v>=0 for v in values) and all(v==0 for v,z in zip(values,zero,strict=True) if z),
                 "all original nonnegative outputs and predeclared zero rows")
        intent=parse(raw["progress/"+tag+"_INTENT.json"])
        returned=parse(raw["progress/"+tag+"_RETURN.json"])
        certified=parse(raw["progress/"+tag+"_CERTIFIED.json"])
        cert_raw=raw["private/"+tag+"_CERTIFICATE.json"];r=parse(cert_raw)
        need(intent=={"world":world,"law":law,"objective":obj,"call":index,
              "packet":identity(packet),"output_bytes":len(output),
              "native_intent_upper_bound":index+1,"automatic_retry":False},
             "entire original durable native intent")
        expected_return={"call":index,"world":world,"law":law,"objective":obj,
          "full_uint64_status_decimal":str(len(output)),"full_uint64_status_hex":hex(len(output)),
          "expected_success_uint64":str(len(output)),"full_status_equal_to_extent":True,
          "input_before":identity(packet),"input_after":identity(packet),"input_unchanged":True,
          "mutated_input_artifact":None,"output":identity(output),
          "wrapper_attempted":index+1,"wrapper_returned":index+1,"wrapper_error_type":None}
        need(returned==expected_return,"complete64-bit status and whole original input/output return")
        counts["native_call_intents"]+=1;counts["native_call_returns"]+=1
        counts["native_output_decodes"]+=1;counts["native_output_states"]+=n
        counts[obj+"_calls"]+=1
        if obj=="primary":counts["primary_retained_containment_rows"]+=n
        elif obj=="es0":counts["es0_retained_containment_rows"]+=n
        else:counts["lpm_root_retained_containment_rows"]+=1
        need(certified=={"call":index,"world":world,"law":law,"objective":obj,
               "certificate":identity(cert_raw),"counts":counts},
             "full original certification receipt and every cumulative workload counter")
        group=world.split("_")[0]+"/"+law
        tau=groups[group]["tau_A"] if obj=="lpm_tau_A" else F(0)
        need(p["tau_exact"]==str(tau) and r["tau_exact"]==str(tau),"precommitted exact threshold")
        target=(rational(prior["candidate_evaluations"]["1"]["root_values_exact"][world+"/"+law])
                if obj=="primary" else
                sum((max(F(0),tau-x)*mass for x,mass in atoms["1"][world+"/"+law]),F(0)))
        epsilon=F(0) if zero[0] else error(6,obj)
        if zero[0]:
            need(target==0 and values[0]==0,"root zero tightening independently checked against exact original atoms")
        center=F(S*values[0],K)
        lo=center-epsilon if obj=="primary" else max(F(0),center-epsilon)
        hi=center+epsilon
        need(lo<=target<=hi,"true original exact root is inside reconstructed native bound")
        expected_fields={"world":world,"law":law,"objective":obj,"states":n,"S":S,"K":K,
          "root_value_interval_exact":[str(lo),str(hi)],"root_retained_target_exact":str(target),
          "root_native_integer":values[0],"root_error_radius_exact":str(epsilon),
          "uniform_physical_error_bound_exact":str(error(6,obj)),
          "root_structural_exact_zero":zero[0],
          "structural_zero_states":0 if obj=="primary" else sum(zero),
          "zero_support_certificate_sha256":sha(canonical(zero)),
          "zero_induction_rule":"exact terminal g==0, or all original positive-P children true; continuation0",
          "terminal_targets_sha256":p["terminal_targets_sha256"],
          "AXIS1_action_sha256":ah,"source_rows":p["source_rows"],
          "all_state_quantization_error_formula":"h=6-tick; zero iff predetermined support proof; see frozen theorem",
          "all_state_non_drop_gate":False}
        for name,value in expected_fields.items():
            need(r[name]==value,"native root certificate reconstructed field "+name)
        classes=r["primary_state_delta_classes"]
        need(type(classes) is dict and set(classes)<={"EXACT_ZERO","STRICT_POSITIVE","STRICT_NEGATIVE",
              "NONNEGATIVE","NONPOSITIVE","UNRESOLVED"} and
             all(type(x) is int and x>=0 for x in classes.values())
             and sum(classes.values())==(n if obj=="primary" else 0),
             "original full-state classification extent, not rerun scientifically")
        if obj=="primary":
            old=rational(prior["baseline_roots_exact"][world+"/"+law]);delta=(lo-old,hi-old)
            need(r["A_root_exact"]==str(old) and r["root_delta_interval_exact"]==list(map(str,delta))
                 and r["root_delta_class"]==classify(*delta),"native primary root delta from same actual A")
        reports.append(r)
        action_records.append({"call":index,"world":world,"law":law,"objective":obj,
          "packet":identity(packet),"output":identity(output),"actual_action_sha256":ah,
          "source_rows":p["source_rows"],"original_certificate":identity(cert_raw)})
    need(counts==result["counts"] and total_states==90396
         and counts["native_call_returns"]==counts["native_call_intents"]==192,
         "all fixed192 returns and90396 native output states authenticated")
    rebuilt=aggregate(reports,groups,prior,counts)
    need(rebuilt==result["certificate"],"whole original native192 certificate reaggregated exactly")
    intervals=[]
    for metric in ("primary_delta","lower_CVaR_delta","ES0_delta"):
        for group in GROUPS:
            g=rebuilt["groups"][group]
            if metric=="primary_delta":lo,hi=g["primary_delta_interval_exact"]
            elif metric=="ES0_delta":lo,hi=g["ES0_delta_interval_exact"]
            else:
                lo=g["CVaR_delta_lower_bound_exact"]
                hi=history["objective"]["group_legacy_CVaR_delta_exact"][group]
                need(rational(lo)<=rational(hi),"genuine CVaR enclosure; lower bound is not the true value")
            need(rational(lo)<=rational(hi),"ordered exact native-derived interval")
            intervals.append({"metric":metric,"group":group,"lower":lo,"upper":hi})
    proof={"schema":"wsp-original-native192-full-byte-verification-v1",
      "original_members":1155,"original_calls":192,"original_output_states":total_states,
      "all_original_inputs_and_outputs_authenticated":True,"all_full_u64_returns_authenticated":True,
      "all_original_action_choices_redecoded":True,"native_root_enclosures_reconstructed":192,
      "all_state_residual_theorem_reexecuted":False,
      "all_state_residual_authority":"unchanged root-pinned original executor, source and full result artifacts",
      "same_actual_AXIS1_reference_disagreement_preserved":1,
      "CVaR_upper_source":"independent original complete16-root-mixture exact value",
      "new_native_calls":0,"new_value_or_distribution_DP":0,"new_model_calls":0,
      "reconstructed_certificate":identity(canonical(rebuilt))}
    return {"certificate":rebuilt,"intervals":intervals,"calls":action_records,"report":proof,
            "prepared":prepared,"groups":groups}
