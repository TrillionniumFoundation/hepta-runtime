"""Exhaust all lattice decisions on development, freeze one index, then audit later data."""
import sys,json
from pathlib import Path
import numpy as np
from engine import Panel,bind,digest,simplex,choose,require,C,L,Q
SAMPLE="d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a"

def load(path):
    require(digest(path.read_bytes())==SAMPLE,"wrong frozen panel digest")
    return np.load(path)

def panel(call,z,name):
    key="A" if name in ("N","D")else name
    times,idx,cost,logits,pay=(z[key+"_"+k]for k in ("t","ix","cost","z","pay"))
    keep=np.ones(len(times),bool)
    if name in ("N","D"):keep=(times//86400000<20788)==(name=="N")
    require(np.all(keep.reshape(-1,4)==keep[::4,None]),"split episode")
    take=keep[idx]
    price=z["M"]
    v=z["V"]*15/16
    adv=np.stack([np.clip(sign*price-cost[:,None,None]-.1+v[idx%4,:2,None],-4,4)-
                  v[idx%4,1:,None]for sign in (1,-1)],axis=2)
    prob=np.exp(logits-logits.max(1,keepdims=True))
    prob/=prob.sum(1,keepdims=True)
    return Panel(call,(keep.cumsum()[idx]-1)[take],adv[take],prob[take],times[keep],pay[keep])

def lines(z):
    a=float(z["alpha"])
    left=np.r_[a,z["beta"]]
    b=left[1:]/(1-a)
    yield "raw",left,np.r_[1.,np.zeros(7)]
    for prior,w in (("symmetric",(b+b[::-1])/2),("mirror",b[::-1]),("uniform",np.full(7,1/7))):
        for gain in (a,.1,.25,.5):
            yield f"{prior}_{gain:.5f}",left,np.r_[gain,(1-gain)*w]

def main(root,source,out):
    call=bind(root)
    z=load(source)
    t=panel(call,z,"T")
    laws={};reports={};rows=[]
    for k,left,right in lines(z):
        law=laws[k]=simplex(np.stack([left,right]),C)
        starts=t.line(law)
        batch=[]
        for a,b in zip(starts,starts[1:]):
            row=t.eval(int(a));row.update(line=k,end=int(b-1))
            batch.append(row)
        rows+=batch
        win,target,valid=choose(call,batch)
        size=np.diff(starts)
        complete=np.array([r["missing"]==0 for r in batch])
        reports[k]=dict(cells=len(batch),unique_paths=len(set(r["hash"]for r in batch)),
                        target=int(size[target].sum()),complete=int(size[complete].sum()),
                        both_complete=int(size[complete&target].sum()),passed=int(size[valid].sum()),
                        min_target_missing=min((r["worst"] for r,x in zip(batch,target)if x),default=None),
                        nearest=next((r["u"] for r,x in zip(batch,target) if x),None),
                        diagnostic=batch[win[2]] if win[2]>=0 else None)
        print(k,len(batch),reports[k]["unique_paths"],reports[k]["target"],reports[k]["both_complete"],
              reports[k]["min_target_missing"],reports[k]["passed"],flush=True)
    winner,target,valid=choose(call,rows)
    require(winner[2]>=0,"no behavior repair")
    pick=winner[0] if winner[0]>=0 else winner[2]
    selected=rows[pick]
    law=laws[selected["line"]]
    u=selected["u"]
    commitment=dict(line=selected["line"],u=u,weight_digest=digest(((L-u)*law[0]+u*law[1]).tobytes()),
                    strict=winner[0]>=0,rule="max min delete-two lower NDU then line order then smallest dose")
    out.mkdir(parents=True,exist_ok=True)
    (out/"development.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n")
    (out/"commitment.json").write_text(json.dumps(commitment,sort_keys=True,indent=2)+"\n")
    print("development",selected,"policy comparisons",t.previews,"disagreements",t.float_diff,flush=True)
    later={}
    for name in ("N","D","W","X","Y","Z"):
        p=panel(call,z,name)
        p.line(law)
        base=p.eval(0);test=p.eval(u)
        result,behavior,strict=choose(call,[test])
        later[name]=dict(base=base,edited=test,behavior=bool(behavior[0]),strict=bool(strict[0]))
    report=dict(sample_sha256=SAMPLE,development_sha256=digest((out/"development.json").read_bytes()),
            commitment=commitment,baseline=rows[0],diagnostic=selected,lines=reports,
            development=dict(total_points=(L+1)*len(laws),cells=len(rows),policies=t.policies,
                            comparisons=t.n*t.previews,different=t.float_diff,
                            target_cells=int(target.sum()),strict_cells=int(valid.sum())),audit=later)
    (out/"summary.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print("later panels",sum(row["strict"]for row in later.values()),"passed")

if __name__=="__main__":main(*map(Path,sys.argv[1:]))
