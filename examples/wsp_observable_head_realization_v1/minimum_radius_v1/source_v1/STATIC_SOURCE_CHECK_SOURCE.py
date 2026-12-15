import ast,hashlib,json,os,resource,time
from pathlib import Path
root=Path("/dev/shm/wsp_5177_q147_minradius_v1/source_v1")
t=time.perf_counter();c=time.process_time()
resource.setrlimit(resource.RLIMIT_AS,(128*1024*1024,)*2)
resource.setrlimit(resource.RLIMIT_CPU,(10,)*2)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
names=("run_minradius.py","cached_problem.py","minimum_radius_lp.py","radius_certificate.py","parameter_words.py","execution_profile.py","capture_io.py","highs_adapter_v2.py")
records={}
for name in names:
    b=(root/name).read_bytes();ast.parse(b.decode(),filename=name)
    records[name]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
for name in ("PLAN.json","INPUT_PINS.json","EXECUTION_PROFILE.json","SOURCE_PROVENANCE.json"):
    b=(root/name).read_bytes();assert isinstance(json.loads(b),dict)
    records[name]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
print(json.dumps({"status":"PASS_AST_AND_JSON_ONLY","Python_AST_files":8,"JSON_files":4,"files":records,"scientific_functions_executed":0,"numpy_scipy_imports":0,"actual_data_reads":0,"solver_model_DP_calls":0,"wall_seconds":time.perf_counter()-t,"CPU_seconds":time.process_time()-c},sort_keys=True))
