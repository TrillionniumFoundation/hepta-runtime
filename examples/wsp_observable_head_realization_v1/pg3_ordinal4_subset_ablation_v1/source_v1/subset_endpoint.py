"""Six fixed stored-word subsets of the already completed PG3 ordinal4 endpoint."""
from pathlib import Path
from fractions import Fraction as F
import copy,struct
from common import need,read,parse,canonical,identity,gunzip
from data import word
from binary64_grid import value
MASKS=tuple(range(1,7))
BITS=((1,"WAIT",0),(2,"READ",1),(4,"REPAIR",2))
RADIUS=F(1,16)

def point(parent,full,mask):
    need(type(mask) is int and 0<=mask<=7,"exact subset mask")
    need(parent["schema"]==full["schema"]=="joint-policy-v1" and
         parent["head_dimensions"]==full["head_dimensions"]==[85,48,4],"fixed head architecture")
    restored=copy.deepcopy(full)
    restored["network"]["b2"][:3]=parent["network"]["b2"][:3]
    need(canonical(restored)==canonical(parent),"PG4 only changes original three Q bias words")
    old=tuple(word(x) for x in parent["network"]["b2"][:3])
    end=tuple(word(x) for x in full["network"]["b2"][:3])
    need(all(abs(value(b)-value(a))<=RADIUS for a,b in zip(old,end,strict=True)),
         "original actual stored-word radius")
    selected=tuple(end[j] if mask&(1<<j) else old[j] for j in range(3))
    delta=tuple(value(b)-value(a) for a,b in zip(old,selected,strict=True))
    return dict(ordinal=mask,subset_mask=mask,
       coordinates=[name for bit,name,j in BITS if mask&bit],
       original_bias_word_tuple_hex=[f"{b:016x}" for b in old],
       bias_word_tuple_hex=[f"{b:016x}" for b in selected],
       actual_delta_exact=list(map(str,delta)),actual_Linf_exact=str(max(map(abs,delta))),
       baseline_no_change=selected==old,
       source_endpoint_ordinal=4,source_endpoint_not_reselected=True)

class Endpoint:
    def __init__(self,binding,pins,cost,check):
        need(set(binding["endpoint_paths"])==set(pins["roles"]),"exact frozen endpoint role set")
        self.binding=binding;self.pins=pins;self.cost=cost;self.check=check;self.seen=set()
    def get(self,k,decode=True):
        self.check();need(k in self.pins["roles"] and k not in self.seen,"fixed endpoint role once")
        self.cost["endpoint_role_reads_started"]=self.cost.get("endpoint_role_reads_started",0)+1
        self.cost["last_endpoint_role"]=k
        b=read(self.binding["endpoint_paths"][k],self.pins["roles"][k])
        self.seen.add(k)
        self.cost["endpoint_role_reads_completed"]=len(self.seen)
        self.cost["endpoint_role_bytes"]=self.cost.get("endpoint_role_bytes",0)+len(b)
        return parse(b) if decode else b
    def load(self,parent):
        c=self.get("B_COMPLETE");m=self.get("B_MANIFEST");r=self.get("B_RESULTS")
        owner=self.get("B_OWNER_RESULT");ids=self.get("B_CHECKPOINT_IDENTITIES")
        need(c["status"]==r["status"]=="COMPLETE_ACTUAL_PG3_POINTS"
             and c["results"]==self.pins["roles"]["B_RESULTS"]
             and c["manifest"]==self.pins["roles"]["B_MANIFEST"]
             and m["files"]["RESULTS.json"]==c["results"],"complete original physical PG3 B")
        need(owner["status"]=="CHILD_SUCCEEDED" and owner["reaped"] is True
             and owner["exit_code"]==0 and owner["stage"]=="B","authoritative original B owner")
        need(r["source_seal"]==self.pins["original_science_source_seal"],"original PG3 complete source seal")
        need(r["selected_ordinals"]==[4,5] and r["accepted_pool_ordinal"] is None
             and r["PG3_is_A_alias"] is True,"preserved original complete rejected endpoint selection")
        need(r["candidate_evaluations"]["4"]["status"]=="REJECT_RETAIN_A"
             and r["candidate_evaluations"]["4"]["reference_action_disagreements"]==0,
             "frozen ordinal4 original result, no replacement by5")
        need(ids["4"]["canonical"]==self.pins["PG4_canonical"]
             and ids["4"]["gzip"]==self.pins["roles"]["PG4_GZIP"]
             and r["checkpoint_identities"]["4"]==ids["4"]
             and m["files"]["private/candidate_04.json.gz"]==ids["4"]["gzip"],
             "complete original PG4 checkpoint identity chain")
        raw=self.get("PG4_GZIP",False);full=parse(gunzip(raw))
        need(identity(canonical(full))==self.pins["PG4_canonical"],"PG4 canonical model")
        points=[point(parent,full,k) for k in MASKS]
        old=point(parent,full,0);end=point(parent,full,7)
        need(all(a!=b for a,b in zip(old["bias_word_tuple_hex"],end["bias_word_tuple_hex"],strict=True)),
             "all three frozen PG4 coordinates genuinely differ")
        need(len({tuple(p["bias_word_tuple_hex"]) for p in [old,*points,end]})==8,
             "all eight frozen stored-word tuples unique; no refill")
        need(end["actual_delta_exact"]==ids["4"]["actual_delta_exact"]
             and end["actual_Linf_exact"]==ids["4"]["actual_Linf_exact"],"same exact original PG4 deltas")
        self.result=r;self.manifest=m;self.identities=ids
        return points,full,raw
    def world(self,w):
        r=self.get("B_WORLD/"+w)
        need(r["world"]==w,"fixed old B world")
        return r
    def finish(self):
        need(self.seen==set(self.pins["roles"]) and
             len(self.seen)==self.pins["summary"]["roles"] and
             self.cost["endpoint_role_bytes"]==self.pins["summary"]["bytes"],
             "all original endpoint roles read exactly once")
