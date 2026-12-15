"""Static source audit only. Never import or call a scientific module."""
import ast,hashlib,json,os,resource,signal,sys,time
from pathlib import Path
start=time.perf_counter();cpu=time.process_time()
resource.setrlimit(resource.RLIMIT_AS,(128*1024*1024,)*2)
resource.setrlimit(resource.RLIMIT_CPU,(10,)*2)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});signal.alarm(10)
root=Path(sys.argv[1]).resolve()
names=("run_once.py","retained_cache.py","physical_words.py","geometry.py",
       "lp_proposal.py","certificate.py","capture_io.py","highs_adapter_v2.py")
jsons=("PLAN.json","INPUT_PINS.json","CACHE_BINDING.json","EXECUTION_PROFILE.json",
       "FUTURE_FORWARD_PROTOCOL.json","SOURCE_PROVENANCE.json")
records={};trees={}
for name in names:
    raw=(root/name).read_bytes()
    assert len(raw)<128*1024
    records[name]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
    trees[name]=ast.parse(raw.decode(),filename=name)
for name in jsons:
    raw=(root/name).read_bytes()
    assert len(raw)<128*1024 and isinstance(json.loads(raw),dict)
    records[name]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
driver=trees["run_once.py"]
counter_function=next(n for n in driver.body if isinstance(n,ast.FunctionDef) and n.name=="counters")
literals=[n.value for n in ast.walk(counter_function) if isinstance(n,ast.Constant) and isinstance(n.value,str)]
counter_names=set(next(s for s in literals if "whole_ZIP_hashes_started" in s).split())
literal_counter_uses=set()
for name,tree in trees.items():
    if name=="highs_adapter_v2.py":continue
    for n in ast.walk(tree):
        if isinstance(n,ast.Subscript) and isinstance(n.value,ast.Name) and n.value.id in ("c","counts") and isinstance(n.slice,ast.Constant) and isinstance(n.slice.value,str):
            literal_counter_uses.add(n.slice.value)
assert literal_counter_uses<=counter_names
result={"schema":"Q147-static-source-audit-v1","status":"PASS_AST_JSON_COUNTER_NAMES_ONLY",
        "Python_AST_files":len(names),"JSON_parse_files":len(jsons),
        "literal_counter_keys_checked":len(literal_counter_uses),
        "files":records,"numeric_modules_imported":False,
        "H_numeric_reads":0,"collision_scans":0,"solver_calls":0,"candidate_encodings":0,
        "Actor_calls":0,"new_DP_graph_or_training":0,
        "wall_seconds":time.perf_counter()-start,"CPU_seconds":time.process_time()-cpu,
        "does_not_prove":"Runtime science behavior, mathematical completeness or model quality."}
signal.alarm(0)
print(json.dumps(result,sort_keys=True,separators=(",",":")))
