"""Only new threshold/memo boundary fixtures; no original data or value DP."""
from pathlib import Path
from fractions import Fraction as F
import argparse,hashlib,json,os,platform,resource,signal,sys,time,traceback
import critical_split as cs
from action_mask_memo import ActionMaskMemo,encode_actions
from wordbox import (word,key,from_key,value,round_word,possible_actions,SIGN,MAX_FINITE)
from common import need,canonical,identity,syncdir
from limits import WORLD_ORDER,LAWS,EXTRA_CAPS

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--out",required=True);a=ap.parse_args()
    begin=time.monotonic();cpu=time.process_time()
    for which,soft,hard in ((resource.RLIMIT_AS,256<<20,256<<20),
                            (resource.RLIMIT_CPU,10,11)):
        old=resource.getrlimit(which)
        need((old[0]==resource.RLIM_INFINITY or old[0]>=soft) and
             (old[1]==resource.RLIM_INFINITY or old[1]>=hard),"inherited pure-fixture limits")
        resource.setrlimit(which,(soft,hard))
    signal.alarm(20);aff=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{aff[0]})
    out=Path(a.out);out.mkdir(mode=0o700,parents=False,exist_ok=False);syncdir(out.parent)
    ledger={};cases=[];here=Path(__file__).resolve().parent
    sources={p.name:identity(p.read_bytes()) for p in sorted(here.glob("*.py"))}
    def save(name,obj):
        b=canonical(obj)+b"\n"
        with (out/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
        syncdir(out)
    def account(k,n=1):
        need(type(n) is int and n>0 and k in EXTRA_CAPS,"fixture counter")
        ledger[k]=ledger.get(k,0)+n
        need(ledger[k]<=EXTRA_CAPS[k],"production operation cap still applies")
        need(ledger.get("critical_RNE_intent_upper",0)<=4096,"pure qualification RNE cap")
    def check():
        need(time.monotonic()-begin<=18,"pure qualification observation deadline")
    def test(name,fn):
        before=dict(ledger)
        try:
            fn()
            r={"index":len(cases)+1,"name":name,"PASS":True,
               "before":before,"after":dict(ledger)}
            cases.append(r);save(f"CASE_{len(cases):02d}.json",r)
        except BaseException as exc:
            save("FAILURE.json",{"case":name,"completed":len(cases),
                 "type":type(exc).__name__,"message":str(exc),"counts":ledger,
                 "traceback":traceback.format_exc(),"sources":sources,
                 "new_DP":0,"actual_inputs":0,"retry":False})
            raise
    def kw(x):return key(round_word(F(x)))
    def transition(t,lo,hi,rival,strict):
        return cs._first_winning_key(t,lo,hi,F(rival),strict,account,check)
    def case1():
        k=kw(1);cut,rec=transition(0,k-1,k+1,1,False)
        need(cut==k-1 and rec["first_winning_key"]==str(k),"weak earlier-action equality")
    def case2():
        k=kw(1);cut,rec=transition(0,k-1,k+1,1,True)
        need(cut==k and rec["first_winning_key"]==str(k+1),"strict lower-index rival")
    def case3():
        k=kw(-1);cut,_=transition(0,k-1,k+1,-1,True)
        need(cut==k,"negative ordered-word strict boundary")
    def case4():
        k=kw(F(1,1<<53));cut,_=transition(round_word(F(1)),k-1,k+1,1,True)
        need(cut==k,"even lower significand rounds exact midpoint downward")
    def case5():
        t=word("3ff0000000000001");k=kw(F(1,1<<53))
        cut,_=transition(t,k-1,k+1,value(t),True)
        need(cut==k-1,"odd lower significand midpoint rounds upward")
    def case6():
        lo,hi=key(SIGN),key(0);cut,rec=transition(SIGN,lo,hi,0,True)
        need(cut is None and not rec["low_wins"] and not rec["high_wins"],
             "signed zeros preserved without numeric comparison transition")
    def case7():
        lo,hi=key(SIGN|1),key(1)
        weak,_=transition(0,lo,hi,0,False);strict,_=transition(0,lo,hi,0,True)
        need(weak==key(SIGN)-1 and strict==key(0),"subnormal and both signed-zero boundaries")
    def case8():
        k=kw(1);cut,rec=transition(0,k,k+1,0,True)
        need(cut is None and rec["low_wins"] and rec["high_wins"],"always-winning no cut")
    def case9():
        k=kw(-1);cut,rec=transition(0,k-1,k,0,False)
        need(cut is None and not rec["low_wins"] and not rec["high_wins"],"always-losing no cut")
    def case10():
        k=key(word("7fefffffffffffff"));b=ledger.get("critical_RNE_completed",0)
        try:transition(word("7fefffffffffffff"),k,k,0,False)
        except OverflowError:pass
        else:raise ValueError("overflow must be rejected")
        need(ledger.get("critical_RNE_completed",0)==b,"failed RNE never completed")
    def case11():
        box=((key(SIGN|1),key(1)),(key(0),key(0)),(key(0),key(0)))
        view={"t3":["0000000000000000"]*3,
              "fixed":{"0":"0000000000000000","4":"0000000000000000","5":"0000000000000000"},
              "mask":[True,True,False,False,False,False]}
        account("critical_RNE_intent_upper",6)
        aa=possible_actions(view,box)
        account("critical_RNE_completed",6)
        row={"world":"synthetic","state":0,"view":view,"allowed":aa,
             "axis":0,"action":1,"rival":0}
        z=cs.split_critical(box,[row],account,check)
        need(z["axis"]==0 and z["cut"]==key(0),"first-legal STOP wins equality")
        old=set(range(box[0][0],box[0][1]+1))
        left=set(range(z["left"][0][0],z["left"][0][1]+1))
        right=set(range(z["right"][0][0],z["right"][0][1]+1))
        need(left|right==old and not left&right and key(SIGN) in left and key(0) in left,
             "whole finite grid including signed zeros partitions once")
    def case12():
        box=((key(SIGN),key(0)),(key(0),key(0)),(key(0),key(0)))
        before=ledger.get("critical_RNE_intent_upper",0)
        z=cs.split_critical(box,[],account,check)
        need(z["cut"]==key(SIGN) and "FALLBACK" in z["diagnostic"]["reason"]
             and ledger.get("critical_RNE_intent_upper",0)==before,"empty shortlist exact fallback")
    def case13():
        worlds={};allowed={};oracles={};low={}
        view={"t3":["0000000000000000"]*3,"fixed":{
              "0":"0000000000000000","4":"0000000000000000","5":"0000000000000000"},
              "mask":[True,True,True,False,False,False]}
        for i,w in enumerate(WORLD_ORDER):
            worlds[w]={"views":[view]};allowed[w]=((0,1,2),)
            oracles[w]={l:{"root_exact":str(i),"relaxed_witness_actions":[1 if l==LAWS[0] else 2]}
                        for l in LAWS}
            for l in LAWS:low[w+"/"+l]="0"
        k=kw(0);rows=cs.select_rows(worlds,allowed,oracles,low,
                                  ((k,k+1),(k,k+1),(k,k)),account,check)
        need([x["world"] for x in rows]==list(reversed(WORLD_ORDER[-8:]))
             and len({x["world"] for x in rows})==8,"fixed highest-excess one-row-per-world order")
    def newmemo(n=1):
        m=ActionMaskMemo(account);m.register("toy","law",n,{"input":"fixed","target":"toy"})
        return m
    def toyvalue(n=1):
        return {"values_exact":["1"]*n,"relaxed_witness_actions":[0]*n,
                "root_exact":"1","counts":{"DP_completed":0},
                "witness_actions_are_deployable_weights":False}
    def case14():
        m=newmemo();a=((0,1),);token,v,_=m.lookup("toy","law",a)
        need(v is None,"empty cache")
        obj=toyvalue();m.insert(token,obj,{"path":"already_persisted","identity":{"bytes":1,"sha256":"0"*64}})
        obj["values_exact"][0]="-99"
        _,got,meta=m.lookup("toy","law",a)
        need(meta["hit"] and got["values_exact"]==["1"],"source object mutation cannot alter cached bytes")
        got["values_exact"][0]="-88"
        need(m.lookup("toy","law",a)[1]["values_exact"]==["1"],"returned object mutation isolated")
    def case15():
        m=newmemo(2);a=((0,),(0,1));t,_,_=m.lookup("toy","law",a)
        m.insert(t,toyvalue(2),{"path":"p","identity":{"bytes":1,"sha256":"0"*64}})
        need(m.lookup("toy","law",((0,1),(0,)))[1] is None,
             "same action histogram in different state order is a cache miss")
    def case16():
        m=newmemo();t,_,_=m.lookup("toy","law",((0,),))
        m.insert(t,toyvalue(),{"path":"p","identity":{"bytes":1,"sha256":"0"*64}})
        m.register("toy","other_law",1,{"input":"different","target":"toy"})
        need(m.lookup("toy","other_law",((0,),))[1] is None,"distinct law namespace never aliases")
        try:m.register("toy","law",1,{"input":"changed"})
        except ValueError:pass
        else:raise ValueError("namespace rebinding must reject")
    def case17():
        for aa in (((1,0),),((0,0),),((True,),),((),)):
            try:encode_actions(aa,1)
            except ValueError:pass
            else:raise ValueError("malformed mask accepted")
    def case18():
        all_optimal={(0,0),(0,1),(1,0),(1,1)}
        common_weight_possible={(0,0),(1,1)}
        one_relaxed_witness=(0,1)
        need(one_relaxed_witness not in common_weight_possible and
             bool(all_optimal&common_weight_possible),
             "one impossible maximizing witness does not exclude co-optimal feasible alternatives")
    functions=[case1,case2,case3,case4,case5,case6,case7,case8,case9,case10,
               case11,case12,case13,case14,case15,case16,case17,case18]
    names=["weak_first_tie","strict_first_tie","negative_order","RNE_even_midpoint",
           "RNE_odd_midpoint","signed_zero_no_transition","subnormal_zero_pair",
           "always_true_no_cut","always_false_no_cut","overflow_rejected",
           "critical_partition_and_STOP_tie","fallback_zero_pair",
           "deterministic_shortlist","memo_immutable_bytes","memo_complete_state_order",
           "memo_law_and_namespace_identity","reject_malformed_masks","cooptimal_counterexample"]
    save("STARTED.json",{"sources":sources,"fixtures":18,"real_inputs":0,"DP":0})
    for name,fn in zip(names,functions):check();test(name,fn)
    need(len(cases)==18 and all(x["PASS"] for x in cases),"whole new fixture matrix")
    after={p.name:identity(p.read_bytes()) for p in sorted(here.glob("*.py"))}
    need(after==sources,"source bytes unchanged by pure fixtures")
    exe=Path(sys.executable).resolve();raw=exe.read_bytes()
    result={"status":"PASS_NEW_CRITICAL_AND_MEMO_SYNTHETIC_BOUNDARIES",
        "cases":18,"counts":ledger,"sources_before_and_after":sources,
        "python":{"version":platform.python_version(),"path":str(exe),**identity(raw)},
        "affinity":sorted(os.sched_getaffinity(0)),
        "wall_seconds":time.monotonic()-begin,"CPU_seconds":time.process_time()-cpu,
        "new_DP":0,"models":0,"original_arrays":0,"actual_worlds":0,"native":0,
        "candidate_writes":0,"old24_or12_repeated":0,"no_H_or_ref_changes":True}
    save("RESULT.json",result);signal.alarm(0)
    print(json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":main()
