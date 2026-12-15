"""Bind one completed axis reference search. Never rerun or relabel it as PG3."""
from fractions import Fraction as F
from common import need,canonical,identity,parse,gunzip
from finite_pool import WORLDS,ROOTS,rational,aggregate_roots
from binary64_grid import value
from event_grid import rank,domain

def hexword(x):
    need(type(x) is str and len(x)==16 and all(c in "0123456789abcdef" for c in x),
         "canonical sixteen-character uint64 word")
    w=int(x,16);value(w);return w

def validate_points(points,result,planned,parent_words,locked_words):
    need(type(points) is list and len(points)==2 and
         points==result["selected_proposals"],"complete same two selected reference records")
    need(planned["scope"]=="reference only; not original NumPy actual verification"
         and planned["selected_count"]==2 and set(planned["by_world"])==set(WORLDS),
         "complete original reference-policy artifact")
    need(len(parent_words)==3 and len(locked_words)==2,"fixed support and lock count")
    converted=[]
    for i,p in enumerate(points):
        need(type(p["proposal_ordinal"]) is int and p["proposal_ordinal"]==i
             and type(p["axis_action"]) is int and p["axis_action"]==2,
             "original selected order and READ action")
        new=hexword(p["proposed_word_hex"]);old=hexword(p["original_word_hex"])
        need(p["proposed_word_hex"]==locked_words[i] and old==parent_words[1]
             and new!=old and p["baseline_no_change"] is False,"frozen exact endpoint word")
        delta=value(new)-value(old)
        need(abs(delta)<=F(1,16) and rational(p["actual_delta_exact"])==delta,
             "exact stored delta in original closed box")
        words=list(parent_words);words[1]=new
        need(p["bias_word_tuple_hex"]==[f"{w:016x}" for w in words],
             "exact one READ-bias word and unchanged other biases")
        lo,hi,k=p["lower_rank"],p["upper_rank"],p["representative_rank"]
        need(all(type(z) is int for z in (lo,hi,k,p["finite_word_count"]))
             and lo<=k<=hi and k==rank(new) and p["finite_word_count"]==hi-lo+1,
             "whole Python-integer reference-region rank binding")
        d=domain(old)
        need(d["lower_rank"]<=lo<=hi<=d["upper_rank"],"selected region inside same parameter domain")
        a=aggregate_roots(p["root_values_exact"])
        need(p["equal64_mean_exact"]==a["equal64_mean_exact"]
             and p["group_means_exact"]==a["group_means_exact"]
             and rational(p["equal64_delta_from_A_exact"])==
                 rational(a["equal64_mean_exact"])-rational(result["baseline"]["equal64_mean_exact"])
             and rational(p["equal64_delta_from_A_exact"])>0,"exact original positive reference objective")
        need(p["checkpoint_encoded"] is False and p["actual_NumPy_verified"] is False
             and p["risk_verified"] is False,"reference status not promoted")
        q=dict(p);q["ordinal"]=i
        q["ordinal_scope"]="fixed axis-search proposal index; neither original twelve-point nor PG3 ordinal"
        converted.append(q)
    need(points[0]["proposed_word_hex"]!=points[1]["proposed_word_hex"],"two distinct locked artifacts")
    for w in WORLDS:
        need(set(planned["by_world"][w])=={"0","1"},"complete selected actions per world")
    return converted

def load(reader,pins,cfg,parent_words,cost):
    complete=reader.get("axis_COMPLETE");manifest=reader.get("axis_MANIFEST")
    result=reader.get("axis_RESULTS");owner=reader.get("axis_OWNER_RESULT")
    points=reader.get("axis_SELECTED_POINTS")
    planned=parse(gunzip(reader.get("axis_REFERENCE_ACTIONS",False),2*1024*1024))
    authority=cfg["reference_authority"];roles=pins["roles"]
    need(complete["status"]==result["status"]=="COMPLETE_REFERENCE_PRIMARY_AXIS_UNION_OPTIMUM"
         and complete["manifest"]==roles["axis_MANIFEST"]
         and complete["results"]==roles["axis_RESULTS"]
         and manifest["files"]["RESULTS.json"]==roles["axis_RESULTS"]
         and manifest["files"]["private/SELECTED_POINTS.json"]==roles["axis_SELECTED_POINTS"]
         and manifest["files"]["private/SELECTED_REFERENCE_ACTIONS.json.gz"]==roles["axis_REFERENCE_ACTIONS"],
         "original complete manifest and exact selected artifacts")
    need(owner["status"]=="CHILD_SUCCEEDED" and owner["exit_code"]==0 and owner["reaped"] is True
         and owner["stage"]=="SWEEP" and owner["request"]==authority["request"]
         and owner["child_evidence_directory"]==authority["directory"],
         "observed original owned reference execution")
    need(result["source_seal"]==authority["source_seal"] and result["protocol"]==authority["protocol"]
         and result["reference_optimum_established"] is True
         and result["no_positive_reference_point"] is False
         and complete["counts"]["selected_reference_action_rows"]==30132
         and result["counts"]==complete["counts"],"original reference source and complete counters")
    converted=validate_points(points,result,planned,parent_words,cfg["locked_proposal_words"])
    cost["reference_metadata_root_substitutions"]=128
    link={k:roles[k] for k in pins["axis_control_roles"]}
    link["trust_scope"]="Original completed exact-H axis proof is inherited by immutable bytes; not recomputed. Original Actor actions and risk are independently measured here."
    return result,converted,planned,link
