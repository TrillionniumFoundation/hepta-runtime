"""One conversion of bound exact coefficients; no model/graph construction."""
from fractions import Fraction as F
import math
from common import need

CONVERSION_CAP=336160

def proposal_world(key,d,cost,maxima):
    import numpy as np
    def cv(q,kind):
        need(type(q) is F,"original exact coefficient")
        cost["proposal_number_conversions_started"]=cost.get("proposal_number_conversions_started",0)+1
        need(cost["proposal_number_conversions_started"]<=CONVERSION_CAP,"fixed conversion budget")
        v=float(q);need(math.isfinite(v),"finite proposal conversion")
        err=abs(F(v)-q);maxima[kind]=max(maxima.get(kind,F(0)),err)
        if q and v==0.:cost["nonzero_proposal_underflows"]=cost.get("nonzero_proposal_underflows",0)+1
        cost["proposal_number_conversions_completed"]=cost.get("proposal_number_conversions_completed",0)+1
        return v
    masks=np.asarray(d["masks"],dtype=bool)
    scores=np.asarray([[cv(F(x),"score") for x in row] for row in d["reference_scores"]],dtype=np.float64)
    need(scores.shape==masks.shape and scores.shape[1]==6,"complete fixed score/mask")
    laws={}
    for law_name in ("learned","independent"):
        original=d["laws"][law_name];n=original["n"]
        need(n==len(scores) and original["masks"]==d["masks"],"same original masks")
        rewards=tuple(tuple(cv(F(x),"reward") for x in row) for row in original["rewards"])
        edges=[]
        for i,rows in enumerate(original["edges"]):
            need(len(rows)==6,"six original action slots")
            out=[]
            for a,row in enumerate(rows):
                if row is None:
                    need(a not in (1,2,3) or not masks[i,a],"no omitted legal continuation")
                    out.append(None);continue
                need(a in (1,2,3) and masks[i,a] and 0<len(row)<=64,"legal continuation row")
                exact=tuple((F(p),ch,F(fee)) for p,ch,fee in row)
                need(sum((p for p,_,_ in exact),F(0))==1 and
                     all(p>=0 and type(ch) is int and i<ch<n and fee>=0 for p,ch,fee in exact),
                     "complete exact normalized fixed forward edges")
                converted=tuple((cv(p,"probability"),ch,cv(fee,"fee")) for p,ch,fee in exact)
                need(math.fsum(p for p,_,_ in converted)>0,"positive converted row mass")
                residual=abs(sum((F(p) for p,_,_ in converted),F(0))-1)
                maxima["probability_row_sum"]=max(maxima.get("probability_row_sum",F(0)),residual)
                out.append(converted)
            edges.append(tuple(out))
        laws[law_name]=dict(n=n,masks=tuple(tuple(bool(b) for b in row) for row in masks),
                           rewards=rewards,edges=tuple(edges),
                           edge_count=sum(len(r) for row in edges for r in row if r is not None))
    return dict(key=key,reference_scores_f64=scores,masks=masks,laws=laws)
