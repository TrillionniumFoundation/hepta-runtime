# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Verify the retained finite-state certificate; no neural or linear-system solve."""
from fractions import Fraction
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import time

START=time.process_time()
ROOT=Path(__file__).resolve().parent
EXPECTED={
    "exact_certificate.py":"f0dccfd3dc2eeef17926def790f730fc52bbd95787713cfbcb21df70edcac972",
    "EXACT_CERTIFICATE.json":"67be407cff8bb260f6c3aeadbe161468e40c169ef3f2b7e9a5db78db5a3ee618",
    "RESULT.json":"12212372ed1c031942c285c11fd7107abe54bdb71c262f86ae7c060516b128c4",
    "ORIGINAL_INDUCED_POLICY.drn":"22d7057a1f148570792fc69214f705ebeefa4eaf2dedf108a4565e7fac8ecbf6",
    "AUTHOR_RESULT.json":"24a9016e0082a39d9cb9d1900b5939d792347cd0edc7a26987f9e9761f42d918",
    "ORIGINAL_PARAMETER_WORDS.json":"5e89e89bc811c5f0673a6e025fe28d33c51c6f078b649f0ba312be0d59c2e768",
    "FINAL_PARAMETER_WORDS.json":"5e89e89bc811c5f0673a6e025fe28d33c51c6f078b649f0ba312be0d59c2e768",
}
def require(condition,message):
    if not condition:raise ValueError(message)
def read(name):
    raw=(ROOT/name).read_bytes()
    require(hashlib.sha256(raw).hexdigest()==EXPECTED[name],"retained file SHA: "+name)
    return raw
def rational(obj):
    require(type(obj) is dict and set(obj)=={"numerator","denominator"},"fraction fields")
    require(all(type(obj[k]) is str for k in obj),"fraction strings")
    n,d=int(obj["numerator"]),int(obj["denominator"])
    require(d>0,"positive denominator")
    value=Fraction(n,d)
    require(value.numerator==n and value.denominator==d,"canonical fraction")
    return value
def distinct_map(rows,key,value):
    result={}
    for row in rows:
        i=row[key]
        require(type(i) is int and i not in result,"unique integer certificate key")
        result[i]=value(row)
    return result
def main():
    require(len(sys.argv)==2,"one externally fetched original PRISM file required")
    source=read("exact_certificate.py")
    prism_raw=Path(sys.argv[1]).read_bytes()
    require(len(prism_raw)==9804 and hashlib.sha256(prism_raw).hexdigest()=="a97f5696c37902719da16570576ba9b1eee6ca8394a960eb008614817d2d556a","exact original PRISM")
    spec=importlib.util.spec_from_file_location("retained_exact_source",ROOT/"exact_certificate.py")
    require(spec is not None and spec.loader is not None,"source loader")
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    prism,commands=module.parse_prism(prism_raw)
    chain,pos,labels,initial,target=module.parse_drn(read("ORIGINAL_INDUCED_POLICY.drn"))
    author=json.loads(read("AUTHOR_RESULT.json"))
    require(read("ORIGINAL_PARAMETER_WORDS.json")==read("FINAL_PARAMETER_WORDS.json"),"original words unchanged")
    result=json.loads(read("RESULT.json"))
    certificate=json.loads(read("EXACT_CERTIFICATE.json"))
    values=distinct_map(certificate["policy_values"],"drn_state",lambda row:rational(row["value"]))
    proper=distinct_map(certificate["positive_absorption_witness"],"drn_state",lambda row:rational(row["expected_steps"]))
    full=distinct_map(certificate["full_mdp_values"],"pos",lambda row:rational(row["value"]))
    require(set(values)==set(chain) and set(full)==set(prism),"complete value domains")
    require(values[target]==1 and all(0<=v<=1 for v in values.values()),"probability boundaries")
    observed={int(row["state"][0]):row["action_index"] for row in author["raw_selected_actions_observed_by_author_agent"]}
    require(len(observed)==13 and set(observed)==set(pos.values())-{15},"observed action positions")
    bad={i for i,row in chain.items() if i!=target and row=={i:Fraction(1)}}
    require(bad and all(pos[i]==16 and values[i]==0 for i in bad),"failure boundary")
    transient=set(chain)-bad-{target}
    require(set(proper)==transient,"complete absorption witness")
    for i,row in chain.items():
        require(full[pos[i]]==values[i],"export to full value mapping")
        if i==target:continue
        require(labels[i]==module.ACTIONS[observed[pos[i]]],"author action witness")
        require({pos[j]:p for j,p in row.items()}==prism[pos[i]][labels[i]],"source command relation")
    for i in transient:
        require(values[i]==sum((p*values[j] for j,p in chain[i].items()),Fraction(0)),"exact policy residual")
        require(proper[i]>0 and proper[i]-sum((p*proper[j] for j,p in chain[i].items() if j in transient),Fraction(0))==1,"positive properness residual")
    reaches={15}
    while True:
        updated=reaches|{i for i,actions in prism.items() if any(any(p>0 and j in reaches for j,p in row.items()) for row in actions.values())}
        if updated==reaches:break
        reaches=updated
    missing=set(prism)-set(pos.values())
    require(not(missing&reaches) and all(full[i]==0 for i in missing),"unobserved positions cannot reach goal")
    slacks={}
    for row in certificate["all_action_bellman_slacks"]:
        key=(row["pos"],row["action"])
        require(key not in slacks,"unique Bellman key")
        slacks[key]=rational(row["slack"])
    expected_keys={(i,a) for i,actions in prism.items() if i!=15 for a in actions}
    require(set(slacks)==expected_keys and len(slacks)==64,"all original actions")
    for key,saved in slacks.items():
        i,a=key
        exact=full[i]-sum((p*full[j] for j,p in prism[i][a].items()),Fraction(0))
        require(saved==exact and exact>=0,"exact Bellman inequality")
    require(values[initial]==Fraction(68523329,83337029)==rational(result["initial_probability"]),"claimed exact optimum")
    out={"schema":"hepta-coolmc-retained-certificate-verifier-v1","status":"PASS","original_commands":commands,"full_states":len(prism),"full_choices":sum(len(x) for x in prism.values()),"policy_residuals":len(transient),"properness_residuals":len(transient),"bellman_inequalities":len(slacks),"exact_initial_probability":"68523329/83337029","new_neural_forwards":0,"new_linear_solves":0,"new_llm_calls":0,"new_worlds":0,"cpu_seconds":time.process_time()-START,"source_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    print(json.dumps(out,sort_keys=True,separators=(",",":")))
if __name__=="__main__":main()
