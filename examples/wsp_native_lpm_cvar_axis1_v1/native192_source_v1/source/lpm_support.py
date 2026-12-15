# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded existing-byte input and counters for one AXIS1 native192 attempt."""
from pathlib import Path
from fractions import Fraction as F
import gzip,io,os,stat,time
import common as old
from common import need,record,parse,canonical,sha,encoded,regular_bytes,stable_id

WORLDS=old.WORLDS
LAWS=old.LAWS
GROUPS=tuple(s+"/"+l for s in ("iid","ood") for l in LAWS)
OBJECTIVES=("primary","lpm_tau_A","es0")
K=1<<32
S=16
ALPHA=F(1,20)
CAPS={"worlds":32,"states":15066,"law_graphs":64,"law_states":30132,
 "all_original_edges":32486,"primary_A_residual_rows":30132,
 "primary_AXIS1_residual_rows":30132,"AXIS1_fee_reward_identity_rows":30132,
 "AXIS1_first_tie_rows":15066,"packet_encodes":192,
 "native_call_intents":192,"native_call_returns":192,"native_output_decodes":192,
 "native_output_states":90396,"primary_calls":64,"lpm_tau_A_calls":64,"es0_calls":64,
 "primary_retained_containment_rows":30132,"es0_retained_containment_rows":30132,
 "lpm_root_retained_containment_rows":64,"root_atom_terms_A":93312,
 "root_atom_terms_AXIS1":93312,"zero_case_boolean_rows":60264,"native_retries":0}
ZERO=("model_forward_calls","feature_or_H_decodes","checkpoint_decodes","weight_edits",
 "optimizer_calls","host_value_DP_calls","host_distribution_DP_calls",
 "graph_generation_calls","new_schedule_calls","kernel_builds","qualification_calls",
 "candidate_search_calls","threshold_search_calls","scale_search_calls")
def fresh():
    return {**{k:0 for k in CAPS},**{k:0 for k in ZERO}}
def bump(c,k,n=1):
    need(k in c and type(n) is int and n>=0,"declared counter")
    c[k]+=n
    if k in CAPS:need(c[k]<=CAPS[k],"work cap "+k)
    if k in ZERO:need(c[k]==0,"forbidden scientific operation "+k)
def exact(s):
    need(type(s) is str and 0<len(s)<=65536,"bounded rational text")
    x=F(s)
    need(str(x)==s and max(x.numerator.bit_length(),x.denominator.bit_length())<=65536,
         "canonical bounded exact rational")
    return x
def bound(x):
    need(type(x) is F and max(x.numerator.bit_length(),x.denominator.bit_length())<=65536,
         "bounded derived exact rational")
    return x
def checked(path,pin,cap=16<<20):
    p=Path(path)
    need(p.is_absolute() and p.resolve(strict=True)==p,"real absolute frozen input")
    before=p.lstat()
    raw=regular_bytes(p,pin,cap)
    need(stable_id(before)==stable_id(p.lstat()),"path identity stable across read")
    return raw
def source_verify(here,seal):
    raw=checked(here/"SOURCE_SEAL.json",seal,1<<20);obj=parse(raw)
    need(set(p.name for p in here.iterdir())==set(obj["files"])|{"SOURCE_SEAL.json"},
         "exact source directory")
    for n,pin in obj["files"].items():
        need(Path(n).name==n and n not in (".",".."),"source basename")
        checked(here/n,pin,1<<20)
    return record(raw)
def unzip_json(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
        data=g.read((16<<20)+1)
    need(len(data)<=16<<20,"bounded gzip logical payload")
    return parse(data)
class BInputs:
    def __init__(self,path,selection,check):
        self.path=Path(path)
        need(self.path.is_absolute() and self.path.resolve(strict=True)==self.path,
             "real B evidence root")
        st=self.path.lstat();need(stat.S_ISDIR(st.st_mode),"B evidence directory")
        self.root_id=(st.st_dev,st.st_ino,st.st_mode)
        self.selection=selection;self.check=check;self.seen=set();self.bytes=0
    def read(self,name):
        self.check()
        need(name in self.selection["files"] and name not in self.seen,"one bound B role read")
        old.relative(name)
        st=self.path.lstat()
        need((st.st_dev,st.st_ino,st.st_mode)==self.root_id,"B root identity")
        raw=checked(self.path/name,self.selection["files"][name])
        self.seen.add(name);self.bytes+=len(raw);self.check()
        return unzip_json(raw) if name.endswith(".gz") else parse(raw)
    def finish(self):
        need(self.seen==set(self.selection["files"]) and
             len(self.seen)==self.selection["roles"]==103 and
             self.bytes==self.selection["compressed_original_bytes"]==9819402,
             "all103 original B roles read")
        return {"roles":len(self.seen),"original_bytes":self.bytes,
                "logical_gzip_cap_per_role":16<<20,"proposal0_data_not_evaluated":True}
class Output(old.Output):
    """Original durable writer, additionally restricted to 16MiB total."""
    def raw(self,name,raw):
        need(self.bytes+len(raw)<=16<<20,"native192 total evidence cap")
        return super().raw(name,raw)
def elapsed_guard(start):
    def check():
        need(time.monotonic()-start<=60,"60s scientific acceptance deadline")
    return check
