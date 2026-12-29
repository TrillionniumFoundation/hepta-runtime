"""Explicit local resource bounds and small durable receipt mirror; no HIA calls."""
import os,platform,resource,sys,sysconfig
from pathlib import Path
import COMMON as C
MIRROR_NAMES=frozenset({'NATIVE_PROTOCOL.json','SOURCE_CLOSURE_BEFORE.json','SOURCE_CLOSURE_AFTER.json','WORKLOAD.json','CORE_VERIFICATION.json','BUILD.json','ENCODING.json','BUILD_RECEIPT.json','F64_LINEAR_PROGRAM.so','EVALUATION_INTENT.json','EVALUATION_ENVELOPE.json','EVALUATION.json','MEASUREMENTS.json','EXTENT_ACTUAL_OBSERVATIONS.json','COST_LEDGER.json','RESULT.json'})
def configure(p):
 r=p['resources'];C.need(sys.flags.isolated and sys.flags.no_site and __debug__,'isolated local interpreter')
 C.need(platform.machine()==p['machine']['architecture'] and sys.byteorder==p['machine']['byteorder'],'local machine ABI')
 C.need(sysconfig.get_config_var('SOABI')==p['python']['SOABI'],'local CPython ABI')
 C.read(p['python']['executable'],p['python']['identity'],cap=32*1024*1024)
 cpu=p['machine']['cpu_affinity_one_id'];C.need(cpu in os.sched_getaffinity(0),'declared CPU remains available')
 model=next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name'))
 C.need(model==p['machine']['cpu_model'],'recorded local CPU model')
 os.sched_setaffinity(0,{cpu})
 current=os.getpriority(os.PRIO_PROCESS,0)
 if current<r['nice']:os.nice(r['nice']-current)
 resource.setrlimit(resource.RLIMIT_CPU,(r['CPU_soft_seconds'],r['CPU_hard_seconds']))
 resource.setrlimit(resource.RLIMIT_AS,(r['address_space_bytes'],r['address_space_bytes']))
 resource.setrlimit(resource.RLIMIT_FSIZE,(r['maximum_single_file_bytes'],r['maximum_single_file_bytes']))
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def readback(p,output):
 r=p['resources'];mem={s.split(':',1)[0]:int(s.split()[1])*1024 for s in Path('/proc/meminfo').read_text().splitlines() if ':' in s}
 C.need(mem['MemAvailable']>=r['minimum_host_memory_bytes'],'local host memory gate')
 spaces={}
 for name,path,minimum in [('ephemeral',output,r['minimum_task_disk_free_bytes']),('durable',Path(p['durable_root']),r['minimum_durable_disk_free_bytes'])]:
  s=os.statvfs(path);free=s.f_bavail*s.f_frsize;C.need(free>=minimum,'local '+name+' free-space gate');C.need(not s.f_flag & os.ST_NOEXEC,'executable local '+name+' mount');spaces[name]={'path':str(path),'free_bytes':free,'mount_flags':s.f_flag}
 actual={'CPU':list(resource.getrlimit(resource.RLIMIT_CPU)),'AS':list(resource.getrlimit(resource.RLIMIT_AS)),'FSIZE':list(resource.getrlimit(resource.RLIMIT_FSIZE)),'affinity':sorted(os.sched_getaffinity(0)),'nice':os.getpriority(os.PRIO_PROCESS,0)}
 C.need(actual=={'CPU':[r['CPU_soft_seconds'],r['CPU_hard_seconds']],'AS':[r['address_space_bytes']]*2,'FSIZE':[r['maximum_single_file_bytes']]*2,'affinity':[p['machine']['cpu_affinity_one_id']],'nice':r['nice']},'local limits readback')
 return {'actual':actual,'spaces':spaces,'MemAvailable_bytes':mem['MemAvailable'],'limits_scope':'per-process POSIX limits and inherited single-CPU affinity; no aggregate memory cgroup claimed','pid':os.getpid()}
def mirror(p,name,raw):
 if name not in MIRROR_NAMES:return
 root=Path(p['durable_root'])/'mirror';C.need(root.resolve(strict=True)==root and root.is_dir(),'original durable mirror directory')
 C.need(name==Path(name).name and len(raw)<=p['resources']['durable_mirror_bytes_max'],'bounded fixed receipt name/size')
 used=sum(x.stat().st_size for x in root.iterdir());C.need(used+len(raw)<=p['resources']['durable_mirror_bytes_max'],'bounded cumulative durable mirror')
 C.write(root/name,raw)
