#!/usr/bin/env python3
"""Posthoc saved-output diagnostic. No Actor, DP, RNG, model or solver imports."""
from pathlib import Path
from fractions import Fraction as F
from collections import Counter
import argparse, ast, gzip, hashlib, io, json, math, resource, struct, time, zipfile

ARMS=("parent","reference","r3","accepted_lp")
LAWS=("learned","independent")
ACTIONS=("STOP","WAIT","READ","REPAIR","SUBMIT_0","SUBMIT_1")
TERMINAL=(0,4,5)

def need(ok, message):
    if not ok:
        raise ValueError(message)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()+b"\n"

def exact(x):
    return {"numerator_hex":hex(x.numerator),"denominator_hex":hex(x.denominator),"display_float":float(x)}

def fraction(v):
    need(type(v) is list and len(v)==2,"saved fraction pair")
    n,d=(int(s,16) for s in v)
    need(d>0,"positive exact denominator")
    return F(n,d)

def encode(x):
    if isinstance(x,F): return exact(x)
    if isinstance(x,dict): return {k:encode(v) for k,v in x.items()}
    if isinstance(x,(list,tuple)): return [encode(v) for v in x]
    return x

def pinned(p):
    b=Path(p["path"]).read_bytes()
    need(len(b)==p["bytes"] and digest(b)==p["sha256"],"input identity "+p["path"])
    return b

def write_once(path,b):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as f: f.write(b)
    return {"bytes":len(b),"sha256":digest(b)}

def npy(b,expected_descr,expected_shape):
    need(b[:6]==b"\x93NUMPY","NPY magic")
    version=tuple(b[6:8])
    need(version in ((1,0),(2,0)),"bounded NPY version")
    hstart=10 if version==(1,0) else 12
    size=int.from_bytes(b[8:hstart],"little")
    h=ast.literal_eval(b[hstart:hstart+size].decode("latin1"))
    need(h=={"descr":expected_descr,"fortran_order":False,"shape":expected_shape},"NPY schema")
    payload=b[hstart+size:]
    formats={"<f8":("<d",8),"<i8":("<q",8),"|b1":("?",1)}
    fmt,width=formats[expected_descr]
    need(len(payload)==math.prod(expected_shape)*width,"NPY payload extent")
    values=tuple(v[0] for v in struct.iter_unpack(fmt,payload))
    if expected_descr=="<f8": need(all(math.isfinite(v) for v in values),"finite saved forward")
    return values,payload

def forward(b,n):
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        need(set(z.namelist())=={"q.npy","actions.npy","legal_masks.npy","belief.npy","logit.npy","mass.npy","bank.npy"},"complete original NPZ members")
        q,qwords=npy(z.read("q.npy"),"<f8",(n,6))
        action,_=npy(z.read("actions.npy"),"<i8",(n,))
        masks,_=npy(z.read("legal_masks.npy"),"|b1",(n,6))
        belief,bwords=npy(z.read("belief.npy"),"<f8",(n,))
    return {"q":q,"qwords":qwords,"actions":action,"masks":masks,"belief":belief,"belief_words":bwords}

def word(row,index):
    return row["qwords"][8*index:8*(index+1)]

def summarize(rows):
    negatives=[r for r in rows if r["delta"]<0]
    losses=[-r["delta"] for r in negatives]
    return {"states":len(rows),"negative_states":len(negatives),
            "loss_positive_part_sum":sum(losses,F(0)),
            "maximum_pointwise_loss":max(losses,default=F(0)),
            "minimum_delta":min((r["delta"] for r in rows),default=F(0)),
            "negative_action_pairs":dict(sorted(Counter(ACTIONS[r["parent_action"]]+" -> "+ACTIONS[r["r3_action"]] for r in negatives).items()))}

def main(args):
    start=time.monotonic();cpu=time.process_time()
    resource.setrlimit(resource.RLIMIT_CPU,(60,60))
    resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
    pb=Path(args.protocol).read_bytes()
    need(digest(pb)==args.expected_protocol_sha256,"posthoc protocol identity")
    p=json.loads(pb)
    need(p["status"]=="POSTHOC_SAVED_OUTPUTS_ONLY" and p["new_scientific_calls_allowed"]==0,"scope")
    source=Path(__file__).read_bytes()
    need(digest(source)==p["diagnostic_source_sha256"],"diagnostic source identity")
    out=Path(args.output)
    need(not out.exists(),"one new diagnostic output directory")
    out.mkdir(parents=True)
    evidence={}
    def save(rel,obj):
        b=canonical(encode(obj));evidence[rel]=write_once(out/rel,b)
    save("STARTED.json",{"protocol_sha256":args.expected_protocol_sha256,"posthoc":True,"exposure_count":4096})
    try:
        manifest=json.loads(pinned(p["input_manifest"]))
        files={}
        for pin in manifest["files"]:
            files[pin["key"]]=pinned(pin)
        need(digest(pinned(p["completed_private_packet"]))==p["completed_private_packet"]["sha256"],"completed packet identity")
        # Establish exact correspondence to the already saved scientific packet.
        with zipfile.ZipFile(p["completed_private_packet"]["path"]) as z:
            for pin in manifest["files"]:
                need(z.read(pin["archive_member"])==files[pin["key"]],"completed archive exact match "+pin["key"])
        runmanifest=json.loads(files["run/MANIFEST.json"])
        for key,b in files.items():
            if key.startswith("run/private/"):
                old=runmanifest["files"][key[len("run/"):]]
                need(old=={"bytes":len(b),"sha256":digest(b)},"original runtime manifest "+key)
        mainresult=json.loads(files["run/RESULT.json"])
        supervisor=json.loads(files["SUPERVISOR_RESULT.json"])
        lp_analysis=json.loads(files["analysis_lp_minus_r3/RESULT.json"])
        need(supervisor["status"]=="COMPLETE","completed original event")
        need(lp_analysis["status"]=="COMPLETE","completed preregistered LP-minus-R3 analysis")
        counters={"worlds_read":0,"states_read":0,"saved_forward_files_read":0,
                  "saved_actions_checked":0,"exact_saved_values_decoded":0,
                  "terminal_reward_substitutions_checked":0,"terminal_score_words_r3_lp_checked":0,
                  "belief_words_r3_lp_checked":0,"original_model_calls":0,"Actor_calls":0,
                  "DP_calls":0,"new_worlds":0,"RNG_calls":0,"optimizer_calls":0}
        worldreports=[];private_rows=[];per_endpoint={}
        for wi in range(16):
            need(time.monotonic()-start<90,"posthoc wall cap")
            prefix="run/private/world_"+format(wi,"02d")+"/"
            inputs=json.loads(gzip.decompress(files[prefix+"INPUTS.json.gz"]))
            saved=json.loads(gzip.decompress(files[prefix+"ALL_EXACT_VALUES.json.gz"]))
            receipt=json.loads(files[prefix+"WORLD_COMPLETE.json"])
            states=inputs["states"];masks=inputs["masks"];n=len(states)
            need(receipt["states"]==n and len(masks)==n,"complete state/mask extent")
            need(receipt["root"]==inputs["root"],"root binding")
            arrays={arm:forward(files[prefix+arm+"_ORIGINAL_FORWARD.npz"],n) for arm in ARMS}
            counters["saved_forward_files_read"]+=4
            values={law:{arm:[fraction(v) for v in saved["values"][law][arm]] for arm in ARMS} for law in LAWS}
            need(all(len(v)==n for byarm in values.values() for v in byarm.values()),"complete exact values")
            counters["exact_saved_values_decoded"]+=8*n
            locked=[]
            for i,(state,mask) in enumerate(zip(states,masks)):
                need(type(mask) is list and len(mask)==6 and all(type(v) is bool for v in mask) and any(mask),"legal saved mask")
                for arm,row in arrays.items():
                    need(tuple(mask)==row["masks"][i*6:(i+1)*6],"NPZ/input mask identity")
                    a=row["actions"][i]
                    need(a in range(6) and mask[a],"saved legal action")
                    # Re-select from saved six scores, never recompute model output.
                    selected=max((a for a in range(6) if mask[a]),key=lambda a:row["q"][i*6+a])
                    need(a==selected,"saved first-index argmax")
                    counters["saved_actions_checked"]+=1
                for a in TERMINAL:
                    need(word(arrays["r3"],i*6+a)==word(arrays["accepted_lp"],i*6+a),"R3/LP fixed terminal score words")
                    counters["terminal_score_words_r3_lp_checked"]+=1
                need(arrays["r3"]["belief_words"][8*i:8*i+8]==arrays["accepted_lp"]["belief_words"][8*i:8*i+8],"R3/LP belief word identity")
                counters["belief_words_r3_lp_checked"]+=1
                if not any(mask[1:4]):
                    need(mask==[True,False,False,False,True,True],"only three terminal actions eligible")
                    need(state["tick"]==6 and state["terminal"] is False,"original deadline state")
                    locked.append(i)
                    need(arrays["r3"]["actions"][i]==arrays["accepted_lp"]["actions"][i],"Q-only pointwise action invariant")
                    for law in LAWS:
                        raw=inputs["raw_laws"][law]
                        need(raw["edges"][i]==[[],[],[]],"no continuation edges at locked state")
                        for arm in ARMS:
                            a=arrays[arm]["actions"][i]
                            need(a in TERMINAL,"locked saved action terminal")
                            reward=F(float(raw["terminal_rewards"][i][a]))
                            need(values[law][arm][i]==reward,"saved terminal value direct substitution")
                            counters["terminal_reward_substitutions_checked"]+=1
                        need(values[law]["r3"][i]==values[law]["accepted_lp"][i],"locked R3/LP exact value invariant")
            reports={}
            for law in LAWS:
                allrows=[{"delta":values[law]["r3"][i]-values[law]["parent"][i],
                          "parent_action":arrays["parent"]["actions"][i],
                          "r3_action":arrays["r3"]["actions"][i]} for i in range(n)]
                lockedrows=[allrows[i] for i in locked]
                allsummary=summarize(allrows);locksummary=summarize(lockedrows)
                reports[law]={"all_states":allsummary,"q_locked_states":locksummary,
                              "root_delta":allrows[inputs["root"]]["delta"],
                              "root_q_locked":inputs["root"] in locked}
                ep=per_endpoint.setdefault((receipt["split"],law),{"worlds":[],"all":[],"locked":[],"world_loss_sums":[]})
                ep["worlds"].append(wi);ep["all"].extend(allrows);ep["locked"].extend(lockedrows)
                ep["world_loss_sums"].append(locksummary["loss_positive_part_sum"])
                for i in locked:
                    d=allrows[i]["delta"]
                    if d<0:
                        private_rows.append({"world":wi,"split":receipt["split"],"law":law,"state_index":i,
                            "state_sha256":digest(canonical(states[i])),"tick":states[i]["tick"],"mask":masks[i],
                            "actions":{a:arrays[a]["actions"][i] for a in ARMS},
                            "r3_minus_parent":d,"fixed_positive_loss":-d,
                            "terminal_q_words":{a:[word(arrays[a],i*6+j).hex() for j in TERMINAL] for a in ARMS}})
            worldreports.append({"world":wi,"split":receipt["split"],"states":n,"q_locked_states":len(locked),
                                 "root":inputs["root"],"laws":reports})
            counters["worlds_read"]+=1;counters["states_read"]+=n
        need(counters["states_read"]==mainresult["counts"]["states_total"]==6197,"all original states read")
        aggregates={}
        for (split,law),v in per_endpoint.items():
            need(len(v["worlds"])==8,"fixed eight-world endpoint")
            aggregates[split+"/"+law]={"worlds":v["worlds"],"all_states":summarize(v["all"]),
                "q_locked_states":summarize(v["locked"]),
                "worlds_with_q_locked_loss":sum(x>0 for x in v["world_loss_sums"]),
                "equal_world_mean_of_q_locked_positive_loss_sum":sum(v["world_loss_sums"],F(0))/8,
                "pointwise_lower_bound_only_not_root_or_expected_occupancy_bound":True}
        rowbytes=gzip.compress(canonical(encode({"posthoc":True,"negative_q_locked_state_law_rows":private_rows})),mtime=0)
        evidence["private/NEGATIVE_Q_LOCKED_ROWS.private.json.gz"]=write_once(out/"private/NEGATIVE_Q_LOCKED_ROWS.private.json.gz",rowbytes)
        result={"status":"COMPLETE","posthoc":True,"protocol_sha256":args.expected_protocol_sha256,
            "original_event_key":"wsp4e1f-joint196-fresh16-final-r4-v1",
            "original_main_result_sha256":digest(files["run/RESULT.json"]),
            "original_completed_packet_sha256":p["completed_private_packet"]["sha256"],
            "exposure_count_before_this_diagnostic":4096,"counters":counters,
            "worlds":worldreports,"endpoints":aggregates,
            "negative_q_locked_state_law_pairs":len(private_rows),
            "distinct_negative_q_locked_world_state_pairs":len({(r["world"],r["state_index"]) for r in private_rows}),
            "q147_only_invariance_scope":"Finite continuation-output edits with fixed upstream/Belief/task/masks and deterministic first-index argmax. At masked-out continuation states, terminal action and its immediate exact value remain unchanged.",
            "limits":"Posthoc descriptive saved-simulation diagnosis. Does not identify representation versus Belief causality, prove root-value impossibility, evaluate new edits, or establish Trader future performance.",
            "quality_admission":False,"sample_unit":"world; laws and states are correlated",
            "inner_wall_seconds_before_final_writes":time.monotonic()-start,
            "inner_cpu_seconds_before_final_writes":time.process_time()-cpu}
        save("RESULT.json",result)
        save("MANIFEST.json",{"files":dict(evidence),"self_excluded":True})
        return 0
    except BaseException as e:
        save("FAILURE.json",{"status":"FAILED","posthoc":True,"type":type(e).__name__,"message":str(e),"no_new_scientific_calls":True})
        raise

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--protocol",required=True)
    ap.add_argument("--expected-protocol-sha256",required=True)
    ap.add_argument("--output",required=True)
    raise SystemExit(main(ap.parse_args()))

