"""Decode exactly the already fixed A/LP/PG carriers; never make a candidate."""
import copy,gzip,io,math,struct
from fractions import Fraction as F
from pathlib import Path
from common import canonical,need,sha
from io_contract import ARMS,raw_read,parse,record
def words(values):return struct.pack("<"+"d"*len(values),*values)
def head(model):
    n=model["network"];w=n["w2"];b=n["b2"]
    need(type(w) is list and len(w)==4 and type(b) is list and len(b)==4,"head4")
    need(all(type(row) is list and len(row)==48 for row in w),"head49")
    rows=[[float(x) for x in row]+[float(b[j])] for j,row in enumerate(w)]
    need(all(math.isfinite(x) for row in rows for x in row),"finite head")
    return rows
def without_Q(model):
    z=copy.deepcopy(model)
    for j in range(3):z["network"]["w2"][j]=None;z["network"]["b2"][j]=None
    return canonical(z)
def load(binding,pins,c):
    need(set(binding)=={"A",*ARMS},"exact three checkpoint paths")
    models={};reports={}
    for arm in ("A",*ARMS):
        c["checkpoint_file_reads_started"]+=1
        raw=raw_read(Path(binding[arm]),pins["identities"][arm]["gzip"],2*1024**2)
        c["checkpoint_file_reads_completed"]+=1
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:decoded=stream.read(1024**2+1)
        need(len(decoded)<=1024**2,"bounded decompression")
        model=parse(decoded);c["checkpoint_JSON_decodes"]+=1
        encoded=canonical(model).encode()
        need(record(encoded)==pins["identities"][arm]["canonical"],"complete canonical checkpoint")
        need(model["schema"]=="joint-policy-v1" and model["family"]=="renewal"
             and model["public_dimensions"]==43 and model["head_dimensions"]==[85,48,4],
             "original exported architecture")
        hs=head(model)
        reports[arm]={"gzip":record(raw),"canonical":record(encoded),
            "head_binary64_sha256":sha(words(sum(hs,[])))}
        models[arm]=model
    base=head(models["A"]);scope=without_Q(models["A"])
    R=F(pins["support"]["R0_exact"]);cap=F(pins["support"]["earlier_frobenius_cap_exact"])
    for arm in ARMS:
        hh=head(models[arm]);need(without_Q(models[arm])==scope,"all outside Q canonical content")
        need(words(hh[3])==words(base[3]),"all49 B words fixed")
        old=sum(base[:3],[]);new=sum(hh[:3],[])
        delta=[F(y)-F(x) for x,y in zip(old,new,strict=True)]
        need(max(map(abs,delta))<=R and sum((x*x for x in delta),F(0))<=cap*cap,
             "actual stored-word Q domain")
        reports[arm].update(actual_changed_Q_words=sum(words([x])!=words([y])
             for x,y in zip(old,new,strict=True)),outside_Q_canonical_unchanged=True,
             Belief49_words_unchanged=True,actual_delta_Linf_exact=str(max(map(abs,delta))),
             actual_delta_L2_squared_exact=str(sum((x*x for x in delta),F(0))),
             original_lp_worker_success=False if arm=="direct_lp" else None)
    return models,reports
