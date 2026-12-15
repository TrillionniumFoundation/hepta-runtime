"""Execute the frozen DAG qualification once, without rebuilding."""
import hashlib,json,os,resource,signal,stat,sys
from pathlib import Path
PY="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
ARGV=["/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12","-I","-B","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/runtime/examples/wsp_ndu_q32_branch_dag/qualify.py","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/native_build_v1","--source-protocol","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/runtime/examples/wsp_ndu_q32_branch_dag/SOURCE_PROTOCOL.json","--protocol-sha256","c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2","--build-binding","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/native_build_v1/BUILD_BINDING.json","--binding-sha256","74319fa4c9df85de6d83e56953e1dd37f9a0f069a82aef4212fa18307ba185f9","--out","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/native_qualification_v1"]
def need(ok,msg):
    if not ok:raise ValueError(msg)
need(sys.platform=="linux" and os.getuid()==1000,"fixed ROG platform/uid")
signal.signal(signal.SIGALRM,signal.SIG_DFL)
signal.setitimer(signal.ITIMER_REAL,60)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_CPU,(30,30))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
fd=os.open(PY,os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd,"rb") as f:
    st=os.fstat(f.fileno())
    need(stat.S_ISREG(st.st_mode) and st.st_size==21233840,"fixed Python ELF extent")
    raw=f.read(33554433)
    need(len(raw)==21233840 and hashlib.sha256(raw).hexdigest()=="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff","fixed Python ELF SHA")
del raw
need(not os.path.lexists(ARGV[-1]),"qualification output must be new")
v=os.statvfs("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1")
need(v.f_bavail*v.f_frsize>=67108864,"64 MiB free-space admission")
need(sys.stdin.buffer.read(2)==b"\n","single transport marker")
print(json.dumps({"event":"FROZEN_DAG_QUALIFICATION_EXEC_INTENT","native_upper_bound":78,"reference_DP_upper_bound":66,"host_refusals":10,"build_calls":0,"model_calls":0,"solver_calls":0,"checkpoint_reads":0,"no_retry":True},sort_keys=True),flush=True)
os.execv(PY,ARGV)
