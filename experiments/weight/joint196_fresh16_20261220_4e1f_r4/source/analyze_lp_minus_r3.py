"""Predeclared derived comparison. Read saved exact values; never call Actor/DP."""
import argparse,gzip,io,json,math,os,resource,signal,struct,time,traceback
from pathlib import Path
from fractions import Fraction as F
from fresh16_support import ROOT,need,canonical,parse,sha,read_pin,Evidence,exact,release_gate
WALL_SECONDS=90
CPU_SECONDS=60
RSS_BYTES=536870912
AS_BYTES=1073741824
OUTPUT_BYTES=67108864

def identity(p):
    b=p.read_bytes()
    return {"path":str(p),"bytes":len(b),"sha256":sha(b)}

def bounded_json(p,cap=2097152):
    pin=identity(p);return parse(read_pin(pin,cap)),pin

def fraction_pair(pair):
    need(type(pair)is list and len(pair)==2 and all(type(x)is str for x in pair),"saved exact pair")
    n,d=(int(x,16) for x in pair);need(d>0,"positive denominator")
    return F(n,d)

def inflate(b,cap):
    with gzip.GzipFile(fileobj=io.BytesIO(b))as f:out=f.read(cap+1)
    need(len(out)<=cap,"bounded decoded saved evidence");return out

def check_q_only(p):
    models={}
    for name in ("r3","accepted_lp"):
        models[name]=parse(inflate(read_pin(p["models"][name]),2097152))
    def stable_view(m):
        n=m["network"]
        need(set(n)=={"w1","b1","w2","b2"},"original full network")
        need(len(n["w2"])==4 and all(len(x)==48 for x in n["w2"]) and len(n["b2"])==4,"Q147/Belief49")
        return {**{k:v for k,v in m.items() if k!="network"},"network":{
          "w1":n["w1"],"b1":n["b1"],"belief_w2":n["w2"][3],"belief_b2":n["b2"][3]}}
    need(canonical(stable_view(models["r3"]))==canonical(stable_view(models["accepted_lp"])),"same upstream, Belief, core and metadata")
    word=lambda x:struct.pack(">d",float(x))
    a=models["r3"]["network"];b=models["accepted_lp"]["network"]
    aw=[x for row in a["w2"][:3] for x in row]+a["b2"][:3]
    bw=[x for row in b["w2"][:3] for x in row]+b["b2"][:3]
    need(all(math.isfinite(float(x)) for x in aw+bw),"finite stored Q words")
    return {"candidate_sha256":p["models"]["accepted_lp"]["sha256"],"r3_sha256":p["models"]["r3"]["sha256"],
      "only_allowed_changed_words":147,"changed_Q_binary64_words":sum(word(x)!=word(y) for x,y in zip(aw,bw)),
      "other_artifact_values_and_Belief_unchanged":True,"no_forward_used_for_this_identity_check":True}

def main(a):
    started=time.monotonic()
    resource.setrlimit(resource.RLIMIT_AS,(AS_BYTES,AS_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU,(CPU_SECONDS-2,CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE,(OUTPUT_BYTES,OUTPUT_BYTES))
    def timed_out(_s,_f):raise TimeoutError("predeclared derived-analysis budget")
    signal.signal(signal.SIGALRM,timed_out);signal.signal(signal.SIGXCPU,timed_out)
    signal.alarm(WALL_SECONDS)
    def budget():
        need(time.monotonic()-started<=WALL_SECONDS and time.process_time()<=CPU_SECONDS,"analysis time cap")
        need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024<=RSS_BYTES,"analysis observed RSS cap")
    raw=Path(a.protocol).read_bytes();need(sha(raw)==a.expected_protocol_sha256,"final protocol identity")
    p=parse(raw);arms=release_gate(p,ROOT)
    need(p["analysis_lp_minus_r3_pin"]["sha256"]==sha(Path(__file__).read_bytes()),"script frozen before scientific entropy")
    plan=parse(read_pin(p["analysis_lp_minus_r3_plan_pin"]))
    need(plan["comparison"]=="accepted_lp_minus_r3" and plan["new_Actor_DP_RNG_calls"]==0,"predeclared comparison")
    need(plan["limits"]=={"CPU_seconds":CPU_SECONDS,"wall_seconds":WALL_SECONDS,"address_space_bytes":AS_BYTES,
      "observed_RSS_bytes":RSS_BYTES,"output_bytes":OUTPUT_BYTES},"frozen analysis limits")
    output=ROOT/"analysis_lp_minus_r3"
    e=Evidence(output,OUTPUT_BYTES)
    c={"worlds":0,"paired_world_law_roots":0,"states_total":0,"saved_fraction_values_decoded":0,
      "exact_state_value_differences":0,"aggregate_domain_law_endpoints":0,"Actor_calls":0,"DP_calls":0,
      "optimizer_calls":0,"scientific_entropy_calls":0,"new_worlds":0,"model_artifacts_read_for_identity":0}
    try:
        for role in ("source_manifest_pin","input_manifest_pin"):
            for pin in parse(read_pin(p[role]))["files"]:read_pin(pin)
        supervisor,spin=bounded_json(ROOT/"SUPERVISOR_RESULT.json")
        worker,wpin=bounded_json(ROOT/"run/RESULT.json",8388608)
        manifest,mpin=bounded_json(ROOT/"run/MANIFEST.json",8388608)
        need(supervisor["status"]=="COMPLETE" and worker["status"]=="COMPLETE_WORKER_PENDING_SUPERVISOR_ACCOUNTING","complete original frozen evaluation")
        need(supervisor["protocol_sha256"]==worker["protocol_sha256"]==a.expected_protocol_sha256,"same event")
        need(supervisor["worker_result_sha256"]==wpin["sha256"] and worker["arms"]==arms,"original full arm output")
        need(manifest["files"]["RESULT.json"]["sha256"]==wpin["sha256"],"saved worker manifest")
        receipts={"supervisor":spin,"worker":wpin,"manifest":mpin}
        e.save("INPUTS_BEFORE_ANALYSIS.json",{"protocol_sha256":a.expected_protocol_sha256,"inputs":receipts,
          "plan":p["analysis_lp_minus_r3_plan_pin"],"model_pins":p["models"],"counts":dict(c)})
        if "accepted_lp" not in arms:
            e.save("RESULT.json",{"status":"NOT_APPLICABLE_THREE_ARMS","reason":"No strictly admitted LP arm; no substitute comparison selected",
              "protocol_sha256":a.expected_protocol_sha256,"counts":c,"quality_admission":False},final=True)
            e.save("MANIFEST.json",{"files":dict(e.files),"self_excluded":True},final=True)
            return 0
        q_identity=check_q_only(p);c["model_artifacts_read_for_identity"]=2
        def saved(rel,cap):
            pin={"path":str(ROOT/"run"/rel),**manifest["files"][rel]}
            b=read_pin(pin,cap);return b,pin
        worlds=[];input_files=[]
        for wi,(split,index) in enumerate([(s,i)for s in ("iid","ood")for i in range(8)]):
            budget();prefix="private/world_"+format(wi,"02d")+"/"
            b,ipin=saved(prefix+"WORLD_COMPLETE.json",2097152);info=parse(b)
            need(info["split"]==split and info["index"]==index,"all predeclared worlds in order")
            n=info["states"];root=info["root"]
            need(type(n)is int and 0<n<=5461 and type(root)is int and 0<=root<n,"complete state/root extent")
            b,vpin=saved(prefix+"ALL_EXACT_VALUES.json.gz",33554432)
            enc=parse(inflate(b,67108864));need(enc["encoding"]=="signed numerator hex, positive denominator hex","original exact encoding")
            need(set(enc["values"])=={"learned","independent"},"both original laws")
            row={"split":split,"index":index,"states":n,"laws":{}};private={"split":split,"index":index,"root":root,"states":n,"laws":{}}
            for law in ("learned","independent"):
                byarm=enc["values"][law]
                need(set(byarm)==set(arms) and all(len(v)==n for v in byarm.values()),"all original arms and states retained")
                lv=list(map(fraction_pair,byarm["accepted_lp"]));rv=list(map(fraction_pair,byarm["r3"]))
                c["saved_fraction_values_decoded"]+=2*n
                ds=[x-y for x,y in zip(lv,rv)];c["exact_state_value_differences"]+=n
                total=sum(ds,F(0));mean=total/n
                out={"root":ds[root],"positive":sum(x>0 for x in ds),"negative":sum(x<0 for x in ds),
                  "equal":sum(x==0 for x in ds),"worst":min(ds),"mean":mean,"total":total}
                need(out["positive"]+out["negative"]+out["equal"]==n,"all states counted")
                row["laws"][law]=out;c["paired_world_law_roots"]+=1
                private["laws"][law]={"root_delta":exact(ds[root]),"all_state_deltas":[[hex(v.numerator),hex(v.denominator)]for v in ds]}
            e.raw("private/world_"+format(wi,"02d")+"_LP_MINUS_R3.json.gz",gzip.compress(canonical(private),mtime=0))
            c["worlds"]+=1;c["states_total"]+=n;worlds.append(row);input_files.extend([ipin,vpin])
            need(c["states_total"]<=87376,"original total state cap")
            e.save("private/world_"+format(wi,"02d")+"_ANALYSIS_COMPLETE.json",{"counts":dict(c),"input_pins":[ipin,vpin]})
            budget()
        need(c["worlds"]==16 and c["paired_world_law_roots"]==32 and c["exact_state_value_differences"]==2*c["states_total"],"complete comparison")
        aggregates={}
        per_world=[]
        for split in ("iid","ood"):
            selected=[w for w in worlds if w["split"]==split];need(len(selected)==8,"eight complete world units")
            aggregates[split]={}
            for law in ("learned","independent"):
                q=[w["laws"][law]for w in selected];ds=[x["root"]for x in q];n=sum(w["states"]for w in selected)
                aggregates[split][law]={"n_worlds":8,"mean_root_delta":exact(sum(ds,F(0))/8),
                  "positive_worlds":sum(x>0 for x in ds),"negative_worlds":sum(x<0 for x in ds),"equal_worlds":sum(x==0 for x in ds),
                  "worst_root_delta":exact(min(ds)),"mean_of_world_mean_all_state_delta":exact(sum((x["mean"]for x in q),F(0))/8),
                  "pooled_state_mean_delta_descriptive_only":exact(sum((x["total"]for x in q),F(0))/n),
                  "all_state_positive_count":sum(x["positive"]for x in q),"all_state_negative_count":sum(x["negative"]for x in q),
                  "all_state_equal_count":sum(x["equal"]for x in q),"worst_all_state_delta":exact(min(x["worst"]for x in q)),
                  "states_total_not_sample_size":n}
                c["aggregate_domain_law_endpoints"]+=1
        for row in worlds:
            per_world.append({"split":row["split"],"index":row["index"],"states":row["states"],"laws":{
              name:{"root_delta":exact(q["root"]),"all_state_mean_delta":exact(q["mean"]),"worst_all_state_delta":exact(q["worst"]),
              "positive_states":q["positive"],"negative_states":q["negative"],"equal_states":q["equal"]}for name,q in row["laws"].items()}})
        for pin in input_files+[spin,wpin,mpin]:read_pin(pin,33554432)
        need(sha(Path(a.protocol).read_bytes())==a.expected_protocol_sha256,"frozen protocol unchanged")
        budget();result={"status":"COMPLETE","comparison":"accepted_lp_minus_r3","protocol_sha256":a.expected_protocol_sha256,
          "plan_sha256":p["analysis_lp_minus_r3_plan_pin"]["sha256"],"Q_only_artifact_identity":q_identity,"aggregate":aggregates,
          "per_world":per_world,"counts":c,"CPU_seconds":time.process_time(),"wall_seconds":time.monotonic()-started,
          "maxRSS_bytes":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,"quality_admission":False,
          "scope":"Derived analysis of saved full evaluation. World is n; correlated states/laws are not independent samples. Parent/reference comparisons remain unchanged."}
        e.save("RESULT.json",result,final=True);e.save("MANIFEST.json",{"files":dict(e.files),"self_excluded":True},final=True)
        return 0
    except BaseException as error:
        e.save("FAILURE.json",{"status":"INCOMPLETE","type":type(error).__name__,"message":str(error)[:4096],
          "traceback":traceback.format_exc()[-10000:],"counts":c,"no_retry_or_comparison_reselection":True},final=True)
        e.save("PARTIAL_MANIFEST.json",{"files":dict(e.files),"self_excluded":True},final=True)
        raise
    finally:signal.alarm(0)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--expected-protocol-sha256",required=True)
    raise SystemExit(main(ap.parse_args()))
