"""Exact fixed whole-trajectory law mixtures; no graph or model code."""
from fractions import Fraction as F
from common import need
ALPHA=F(1,20)
RAW_CAP=186624
PREFIX_CAP=186624
QUERY_CAP=373248
COMPARE_CAP=5971968

def rational(x):
    need(type(x) is str and 0<len(x)<=65536,"bounded canonical rational")
    q=F(x);need(str(q)==x,"canonical rational text")
    return q

def count(cost,key,n,cap):
    cost[key]=cost.get(key,0)+n
    need(cost[key]<=cap,"fixed "+key+" cap")

def grouped(distributions,cost,check):
    need(type(distributions) is list and len(distributions)==16,"exact16 retained roots")
    mixed={};terms=0
    for dist in distributions:
        check();need(type(dist) is list and 0<len(dist)<=1458,"complete bounded root")
        one={}
        for item in dist:
            need(type(item) is list and len(item)==2,"stored payoff-mass pair")
            x,p=map(rational,item)
            need(p>0 and x not in one,"positive unique root atoms")
            one[x]=p;terms+=1;count(cost,"root_atoms_decoded",1,RAW_CAP)
        need(sum(one.values(),F(0))==1,"complete original root probability")
        for x,p in one.items():mixed[x]=mixed.get(x,F(0))+p/16
        count(cost,"root_distributions_checked",1,128)
    need(terms<=23328 and sum(mixed.values(),F(0))==1,"equal16 group before risk")
    mean=F(0);second=F(0);neg=F(0);es=F(0);remaining=ALPHA;tail=F(0)
    for j,(x,p) in enumerate(sorted(mixed.items())):
        if j%32==0:check()
        count(cost,"endpoint_metric_atoms",1,RAW_CAP)
        mean+=x*p;second+=x*x*p
        if x<0:neg+=p;es-=x*p
        if remaining:
            take=min(remaining,p);tail+=x*take;remaining-=take
            count(cost,"endpoint_tail_atoms",1,RAW_CAP)
    need(remaining==0,"endpoint complete lower tail")
    metrics={"mean":str(mean),"variance":str(second-mean*mean),
       "negative_probability":str(neg),"expected_shortfall_at_zero":str(es),
       "lower_CVaR_5_percent":str(tail/ALPHA),"mixture_input_terms":terms,"mixture_atoms":len(mixed)}
    return mixed,metrics

class Curve:
    def __init__(self,independent,learned,cost,check):
        need(independent and learned and all(type(x) is F and type(p) is F and p>0
             for d in (independent,learned) for x,p in d.items()),"exact positive endpoint laws")
        need(sum(independent.values(),F(0))==sum(learned.values(),F(0))==1,"endpoint normalized mass")
        self.x=sorted(set(independent)|set(learned))
        need(len(self.x)<=46656,"bounded two-law union")
        self.c0=[F(0)];self.c1=[F(0)];self.w0=[F(0)];self.w1=[F(0)]
        for j,x in enumerate(self.x):
            if j%32==0:check()
            p0=independent.get(x,F(0));p1=learned.get(x,F(0))
            count(cost,"prefix_atoms",1,PREFIX_CAP)
            self.c0.append(self.c0[-1]+p0);self.c1.append(self.c1[-1]+p1)
            self.w0.append(self.w0[-1]+x*p0);self.w1.append(self.w1[-1]+x*p1)
        need(self.c0[-1]==self.c1[-1]==1,"complete CDF prefixes")

    def breaks(self,policy,cost,check):
        out=[];flat=0
        for i,x in enumerate(self.x):
            if i%32==0:check()
            count(cost,"CDF_rows_checked",1,PREFIX_CAP)
            a=self.c0[i+1];s=self.c1[i+1]-a
            if not s:
                if a==ALPHA:flat+=1
                continue
            lam=(ALPHA-a)/s
            if 0<lam<1:
                out.append({"lambda_exact":str(lam),"policy":policy,"atom_index":i,
                    "atom_exact":str(x),"CDF_independent_exact":str(a),
                    "CDF_learned_exact":str(self.c1[i+1])})
        return out,flat

    def cvar(self,lam,cost,check):
        need(type(lam) is F and 0<=lam<=1,"closed latent-law parameter")
        count(cost,"CVaR_queries",1,QUERY_CAP);check()
        lo=0;hi=len(self.x);steps=0
        while lo<hi:
            mid=(lo+hi)//2
            c=self.c0[mid+1]+lam*(self.c1[mid+1]-self.c0[mid+1])
            count(cost,"CDF_binary_search_comparisons",1,COMPARE_CAP);steps+=1
            if c>=ALPHA:hi=mid
            else:lo=mid+1
        need(steps<=16 and lo<len(self.x),"bounded complete quantile index")
        before=self.c0[lo]+lam*(self.c1[lo]-self.c0[lo])
        after=self.c0[lo+1]+lam*(self.c1[lo+1]-self.c0[lo+1])
        need(before<=ALPHA<=after,"lower-tail boundary mass")
        weighted=self.w0[lo]+lam*(self.w1[lo]-self.w0[lo])
        return (weighted+self.x[lo]*(ALPHA-before))/ALPHA

    def certificate(self):
        return {"atoms_exact":list(map(str,self.x)),
            "CDF_independent_exact":list(map(str,self.c0[1:])),
            "CDF_learned_exact":list(map(str,self.c1[1:])),
            "weighted_prefix_independent_exact":list(map(str,self.w0[1:])),
            "weighted_prefix_learned_exact":list(map(str,self.w1[1:]))}

def analyze(a,b,primary,es_reduction,cost,check):
    origins={};flats={}
    for name,curve in (("A",a),("4",b)):
        rows,flat=curve.breaks(name,cost,check);flats[name]=flat
        for row in rows:origins.setdefault(F(row["lambda_exact"]),[]).append(row)
    points=sorted({F(0),F(1),*origins})
    need(len(points)<=93312,"one-split complete breakpoint cap")
    count(cost,"lambda_breakpoints_evaluated",len(points),186624)
    rows=[];mins={}
    for j,lam in enumerate(points):
        if j%16==0:check()
        ca=a.cvar(lam,cost,check);cb=b.cvar(lam,cost,check)
        pg=primary[0]+lam*(primary[1]-primary[0])
        eg=es_reduction[0]+lam*(es_reduction[1]-es_reduction[0])
        vals={"primary_gain":pg,"ES0_reduction":eg,"CVaR_gain":cb-ca}
        row={"lambda_exact":str(lam),"A_CVaR_exact":str(ca),"B4_CVaR_exact":str(cb),
             **{k+"_exact":str(v) for k,v in vals.items()},"CDF_crossing_origins":origins.get(lam,[])}
        rows.append(row)
        for key,val in vals.items():
            if key not in mins or val<mins[key][0]:mins[key]=(val,row)
    need(mins["primary_gain"][0]==min(primary) and mins["ES0_reduction"][0]==min(es_reduction),
         "affine primary/ES0 endpoint minimum")
    intervals=[]
    for left,right in zip(rows,rows[1:]):
        l=F(left["lambda_exact"]);r=F(right["lambda_exact"])
        lv=F(left["CVaR_gain_exact"]);rv=F(right["CVaR_gain_exact"])
        slope=(rv-lv)/(r-l)
        intervals.append({"left_lambda_exact":str(l),"right_lambda_exact":str(r),
            "CVaR_gain_intercept_exact":str(lv-slope*l),"CVaR_gain_slope_exact":str(slope)})
        count(cost,"affine_interval_certificates",1,186622)
    summary={key:{"minimum_signed_improvement_exact":str(v),
         "first_minimizer_lambda_exact":row["lambda_exact"],
         "strict_improvement_all_lambda":v>0,"non_worsening_all_lambda":v>=0,
         "negative_witness":{k:x for k,x in row.items() if k!="CDF_crossing_origins"} if v<0 else None} for key,(v,row) in mins.items()}
    summary.update(breakpoint_count=len(points),internal_CDF_crossing_rows=sum(map(len,origins.values())),
         distinct_internal_breakpoints=len(points)-2,flat_CDF_alpha_rows=flats,
         all_three_non_worsening_for_all_lambda=all(v>=0 for v,_ in mins.values()),
         all_three_strictly_improving_for_all_lambda=all(v>0 for v,_ in mins.values()))
    return summary,{"points":rows,"intervals":intervals,
        "affine_between_breakpoints_from_complete_CDF_crossing_proof":True}
