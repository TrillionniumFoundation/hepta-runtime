#!/usr/bin/env python3
"""Exact finite-distribution examples; no model, graph, optimizer or network."""
from fractions import Fraction as F
import json, pathlib
def dist(rows):
 d={}
 for x,p in rows:
  x,p=F(x),F(p);assert p>=0
  d[x]=d.get(x,F(0))+p
 assert sum(d.values(),F(0))==1
 return sorted(d.items())
def mean(d):return sum((x*p for x,p in d),F(0))
def cvar(d,a):
 need=F(a);value=F(0)
 for x,p in d:
  take=min(need,p);value+=take*x;need-=take
  if not need:break
 assert not need
 return value/F(a)
def mix(d1,d2,p):
 return dist([(x,w*p) for x,w in d1]+[(x,w*(1-p)) for x,w in d2])
def lpm(d,z):return sum((p*max(F(0),z-x) for x,p in d),F(0))
def cdf(d,z):return sum((p for x,p in d if x<=z),F(0))
def checks(new,old):
 points=sorted({x for x,_ in new+old})
 rows=[{"z":str(z),"new_lpm":str(lpm(new,z)),"old_lpm":str(lpm(old,z)),
        "new_cdf":str(cdf(new,z)),"old_cdf":str(cdf(old,z))} for z in points]
 return {"points":rows,"LPM_dominates":all(lpm(new,z)<=lpm(old,z) for z in points),
         "FOSD_dominates":all(cdf(new,z)<=cdf(old,z) for z in points)}
alpha=F(1,20);p=F(99,100)
a1=dist([(0,1)]);b1=dist([(-1,F(1,40)),(1,F(39,40))]);a2=dist([(-2,1)])
a=mix(a1,a2,p);b=mix(b1,a2,p)
assert cvar(a1,alpha)==cvar(b1,alpha)==0
assert cvar(a2,alpha)==-2
assert cvar(a,alpha)==F(-2,5) and cvar(b,alpha)==F(-59,100)
assert mean(b)-mean(a)==F(1881,2000)
assert not checks(b1,a1)["LPM_dominates"]
spread=dist([(-1,F(1,2)),(1,F(1,2))]);flat=dist([(0,1)])
oldmix=mix(spread,a2,p);newmix=mix(flat,a2,p)
assert checks(flat,spread)["LPM_dominates"] and not checks(flat,spread)["FOSD_dominates"]
assert checks(newmix,oldmix)["LPM_dominates"]
out={"schema":"antichain-risk-contract-exact-examples-v1","alpha":str(alpha),"prefix_probability":str(p),
"fixed_alpha_counterexample":{"local_A_CVaR":str(cvar(a1,alpha)),"local_B_CVaR":str(cvar(b1,alpha)),
"root_A_CVaR":str(cvar(a,alpha)),"root_B_CVaR":str(cvar(b,alpha)),
"root_CVaR_difference":str(cvar(b,alpha)-cvar(a,alpha)),"root_mean_gain":str(mean(b)-mean(a)),
"local_comparison":checks(b1,a1),"root_comparison":checks(b,a)},
"LPM_less_restrictive_than_FOSD":{"local":checks(flat,spread),"root":checks(newmix,oldmix),
"root_old_CVaR":str(cvar(oldmix,alpha)),"root_new_CVaR":str(cvar(newmix,alpha)),
"root_mean_difference":str(mean(newmix)-mean(oldmix))},
"scope":"Exact mathematical examples, not Hepta checkpoint experiments.",
"model_forward":0,"solver":0,"value_DP":0,"native_calls":0,"training_steps":0,"cloud_calls":0}
path=pathlib.Path(__file__).with_name("RESULTS.json")
with path.open("x") as f:json.dump(out,f,sort_keys=True,indent=2);f.write("\n")
print(json.dumps(out,sort_keys=True))
