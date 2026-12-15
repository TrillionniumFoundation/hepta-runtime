"""Bounded raw input and create-only output accounting; no model imports."""
from pathlib import Path, PurePosixPath
import hashlib,json,os,stat,time
from common import need,sha,encode,write,save

ARMS=("direct_lp","projected_supergradient")
LAWS=("learned","independent")
WORLDS=tuple(f"{split}_{i:02d}" for split in ("iid","ood") for i in range(16))
GLOBAL=("CANDIDATES_FROZEN.json","COMPLETE.json","FRESH_SCHEDULES.json",
        "NUMERIC_PROFILE.json","PROGRESS.json","RESEARCH_READBACK.json",
        "RESULTS.json","RUN_STARTED.json")
PRIVATE=("INPUTS.json","FORWARD.json","learned_VALUES.json","independent_VALUES.json",
         "learned_RISK.json","independent_RISK.json")
def parse(raw):
    def pairs(items):
        d={}
        for k,v in items:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(value):raise ValueError("nonfinite JSON constant "+value)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def relative(name):
    p=PurePosixPath(name)
    need(type(name) is str and not p.is_absolute() and ".." not in p.parts
         and str(p)==name,"relative path")
    return p
def raw_read(path,record,limit):
    path=Path(path)
    need(path.is_absolute(),"absolute input")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode),"regular input")
        need(before.st_size==record["bytes"] and before.st_size<=limit,"input size")
        with os.fdopen(os.dup(fd),"rb") as stream:data=stream.read(limit+1)
        after=os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
             ==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
             "input mutated during read")
        need(len(data)==record["bytes"] and sha(data)==record["sha256"],"input identity")
        return data
    finally:os.close(fd)
def record(raw):return {"bytes":len(raw),"sha256":sha(raw)}
class OriginalInputs:
    def __init__(self,root,manifest,counters):
        self.root=Path(root);self.files=manifest["files"];self.c=counters;self.seen=set()
        required=set(GLOBAL)
        for world in WORLDS:
            required.add("worlds/"+world+".json")
            required.update("private/"+world+"/"+name for name in PRIVATE)
        need(set(self.files)==required and len(required)==232,"fixed232 original input roles")
        need(manifest["original_result_sha256"]==self.files["RESULTS.json"]["sha256"],
             "original result owner")
        need(sum(v["bytes"] for v in self.files.values())<=256*1024**2,"bounded original bytes")
    def read(self,name):
        relative(name);need(name in self.files and name not in self.seen,"one original role read")
        self.c["original_file_reads_started"]+=1
        raw=raw_read(self.root/name,self.files[name],16*1024**2)
        value=parse(raw)
        self.seen.add(name);self.c["original_file_reads_completed"]+=1
        self.c["original_file_bytes_read"]+=len(raw)
        return value
    def finish(self):
        need(set(self.files)==self.seen,"all fixed original evidence consumed")
class Output:
    def __init__(self,root,counters):
        self.root=Path(root);self.c=counters;self.files={}
    def save(self,name,value):
        relative(name);need(name not in self.files,"one output role")
        raw=encode(value)
        need(self.c["output_bytes"]+len(raw)<=128*1024**2,"output budget")
        self.c["output_files_started"]+=1
        r=write(self.root/name,raw)
        self.files[name]=r;self.c["output_files_completed"]+=1
        self.c["output_bytes"]+=r["bytes"]
        return r
def fresh_counts():
    return dict(original_file_reads_started=0,original_file_reads_completed=0,
        original_file_bytes_read=0,checkpoint_file_reads_started=0,
        checkpoint_file_reads_completed=0,checkpoint_JSON_decodes=0,
        source_file_hash_reads=0,profile_file_hash_reads=0,
        worlds_started=0,worlds_completed=0,states_loaded=0,legal_mask_checks=0,
        actual_predict_calls_started=0,actual_predict_calls_returned=0,
        exact_normalized_value_passes_started=0,exact_normalized_value_passes_completed=0,
        exact_normalized_value_state_updates_completed=0,
        exact_normalized_occupancy_passes_started=0,exact_normalized_occupancy_passes_completed=0,
        risk_distribution_passes=0,risk_distribution_passes_completed=0,risk_mixture_terms=0,
        output_files_started=0,output_files_completed=0,output_bytes=0,
        original_A_forward_calls=0,original_A_DP_passes=0,
        graph_generations=0,schedule_generations=0,state_enumerations=0,
        new_candidate_files=0,gradient_steps=0,LP_QP_calls=0,native_calls=0,
        separate_hidden_audit_forwards=0,raw_word_DP_passes=0,original_float_DP_passes=0,
        context_initializations_started=0,context_initializations_completed=0)
