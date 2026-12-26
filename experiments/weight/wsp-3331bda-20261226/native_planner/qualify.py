"""Reference/native agreement, boundary tests and frozen E6 candidate replays."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import json
import random
import time

import build_source
from planner import (CORE, EMPTY, FIXTURE, HERE, MAX, SCALE, SHARED, SOURCE,
                     Native, canonical, choose, decode, digest, pack, score)


def check(value,label):
    if not value:
        raise RuntimeError(label)


class CrossCheck:
    def __init__(self,native):
        self.native=native
        self.count=Counter()
        self.trace=sha256()

    def call(self,group,name,args,oracle):
        if self.native:
            got=self.native.call(name,args)
            check(got==oracle,f"{group}/{name} mismatch")
        else:
            got=oracle
        self.count[(group,name)]+=1
        self.trace.update(canonical([name,args,got])+b"\n")
        return got

    def panel(self,mode,budget,rows,group):
        keys=[]
        for i,row in enumerate(rows,1):
            expected=pack(score(i,mode,budget,row))
            keys.append(self.call(group,"wsp_rank",[i,mode,budget,*row],expected))
        expected=choose(mode,budget,rows)
        observed=self.call(group,"wsp_choose4",[mode,budget]+sum(rows,[]),expected)
        check(observed==max(keys),"joint selector differs from individual ranks")
        return decode(observed),[decode(k)["robust_units"] for k in keys]


def normalized(groups):
    return {f"{g}/{n}":v for (g,n),v in sorted(groups.items())}


def mcp():
    d=json.loads((HERE/"mcp.json").read_bytes())
    check([d["assembly_sha256"],d["core_sha256"],d["elf_sha256"]]==[SOURCE,CORE,SHARED],"MCP identity")
    check(sha256(json.dumps(d["work"],separators=(",",":")).encode()).hexdigest()==d["work_sha256"],"MCP workload")
    check(len(d["observations"])==len(d["work"]["cases"])==4 and not d["adopted"],"MCP count")
    for row,case in zip(d["observations"],d["work"]["cases"],strict=True):
        check(len(row)==4 and all(y==case["expected"]["values"] for y in row.values()),"MCP result")


def controls(c):
    rng=random.Random(8908366)
    good=[255,2,0,100,-3,-1,0,1,101,-2,-1,0,1]
    # Mutate a single candidate, and exclude all others.
    def isolated(row,mode=0,budget=147):
        return c.panel(mode,budget,[row]+[EMPTY]*3,"control")[0]["index"]
    check(isolated(good)==1,"valid strict synthetic candidate")
    for flags in range(257):
        check(isolated([flags]+good[1:])==int(flags==255),"missing evidence")
    for i,invalid in {1:(-1,148),2:(-1,1),3:(-1,MAX+1),4:(1,-MAX-1),5:(1,-MAX-1),
                      6:(-1,1),7:(-1,MAX+1),8:(-1,MAX+1),9:(1,-MAX-1),
                      10:(1,-MAX-1),11:(-1,1),12:(-1,MAX+1)}.items():
        for x in (*invalid,-(1<<63),(1<<63)-1):
            row=good.copy()
            row[i]=x
            check(isolated(row)==0,f"malformed column {i}")
    for scope in (-1,1,2,3,(1<<63)-1):
        check(isolated(good,scope)==0,"illegal scope or evidence")
    for cap in (-1,0,1,148,(1<<63)-1):
        check(isolated(good,0,cap)==0,"edit limit")
    flat=[255,0,0]+[0]*10
    check(isolated(flat)==0,"zero is not an improvement")
    tied=[flat[:3]+[5,0,0,0,0]*2 for _ in range(4)]
    check(c.panel(0,147,tied,"control")[0]["index"]==1,"stable ID")
    tied[0][1]=1
    check(c.panel(0,147,tied,"control")[0]["index"]==2,"sparse tie")
    tied[3][3]=MAX
    check(c.panel(0,147,tied,"control")[0]["index"]==2,"no averaging away a weak law")
    tied[3][8]=6
    check(c.panel(0,147,tied,"control")[0]["index"]==4,"better worst law")
    check(isolated([255,0,0]+[MAX,-MAX,-MAX,0,0]*2)==1,"largest score")
    for _ in range(5000):
        mode=rng.randrange(3)
        budget=rng.randrange(148)
        rows=[]
        for _ in range(4):
            row=[255 if mode==0 else 31,rng.randrange(148),0]
            for _ in range(2):
                row.extend([rng.randrange(MAX+1),-rng.randrange(MAX+1),-rng.randrange(MAX+1),
                            0,-1 if mode==1 else rng.randrange(MAX+1)])
            if rng.randrange(2):
                row[rng.randrange(13)]=rng.randrange(-(1<<63),1<<63)
            rows.append(row)
        c.panel(mode,budget,rows,"random")


def replay(panel,c):
    names=["e6"]+panel["methods"]
    rows=panel["rows"]
    scenarios={}
    def run(label,mode,arms,budget=147):
        result,unit=c.panel(mode,budget,arms,"E6")
        result["winner"]=names[result["index"]]
        result["eligible_robust_units"]=unit
        scenarios[label]=result
        return result
    strict=run("strict",0,rows)
    gross=run("declared_J_only",1,rows)
    run("zero_changed_words",1,rows,0)
    run("exclude_decoder_control",1,rows[:3]+[EMPTY])
    direct=[row if name in ("selected","static","full_bias") else EMPTY
            for row,name in zip(rows,names[1:],strict=True)]
    direct_result=run("static_changes_only",1,direct)
    check(strict["index"]==direct_result["index"]==0 and gross["winner"]=="decoder_only",
          "public E6 reference changed")
    # Only in stress mode. No such cost was measured on these cohorts.
    def cost(prices):
        modified=[r.copy() for r in rows]
        for arm,price in zip(modified,prices,strict=True):
            arm[7]=arm[12]=price
        return modified
    top=gross["robust_units"]
    first_failure=(top+99)//100
    last=run("uniform_last_positive",2,cost([first_failure-1]*4))
    none=run("uniform_first_nonpositive",2,cost([first_failure]*4))
    check(last["index"]==4 and none["index"]==0,"uniform cost boundary")
    gap=top-gross["eligible_robust_units"][2]
    last_preferred=gap//100
    cheap=run("decoder_last_preferred",2,cost([0,0,0,last_preferred]))
    costly=run("decoder_first_displaced",2,cost([0,0,0,last_preferred+1]))
    check(cheap["index"]==4 and costly["index"]==3,"method switch")
    return dict(source=panel["source"],worlds=panel["worlds"],methods=names,
                uniform_first_nonpositive_ticks=first_failure,
                decoder_last_preferred_ticks=last_preferred,scenarios=scenarios)


def exercise(native):
    check(digest(HERE/"cohorts.json")==FIXTURE,"fixture digest")
    check((HERE/"select.hia").read_bytes()==build_source.generate().encode(),"source generation")
    check(digest(HERE/"select.hia")==SOURCE,"source digest")
    mcp()
    data=json.loads((HERE/"cohorts.json").read_bytes())
    compare=CrossCheck(native)
    controls(compare)
    panels=[replay(d,compare) for d in data["cohorts"]]
    return dict(calls=normalized(compare.count),total=sum(compare.count.values()),
                trace_sha256=compare.trace.hexdigest(),reports=panels,
                value_denominator=100*SCALE,price_denominator=SCALE,
                production_adopted=False,new_forward_calls=0)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--hepta",type=Path)
    p.add_argument("--study-root",type=Path)
    p.add_argument("--check",action="store_true")
    args=p.parse_args()
    if args.study_root:
        import fixture
        check(canonical(fixture.extract(args.study_root))==canonical(json.loads(
            (HERE/"cohorts.json").read_bytes())),"source records differ")
    start=time.perf_counter()
    with TemporaryDirectory(prefix="e6-selector-") as tmp:
        native=Native(args.hepta,Path(tmp)) if args.hepta else None
        result=exercise(native)
    if args.check:
        saved=json.loads((HERE/"result.json").read_bytes())
        check(saved["result"]==result,"reference replay differs")
    payload={"result":result,"execution":dict(native=bool(native),elapsed_s=time.perf_counter()-start,
             source_sha256=SOURCE,core_sha256=CORE if native else None,
             elf_sha256=SHARED if native else None,
             inputs={f:digest(HERE/f) for f in ("qualify.py","planner.py","build_source.py",
                                               "cohorts.json","mcp.json")})}
    print(json.dumps(payload,sort_keys=True,indent=2))
