import os,resource,sys
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CPU,(15,16))
resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
a=os.sched_getaffinity(0)
os.sched_setaffinity(0,{min(a)})
p=Path('/home/qian-qi/wsp_car_metadata_4e1f_20261220_v1')
p.mkdir(exist_ok=False)
sys.argv=['runtime_metadata_probe.py',str(p/'METADATA.json')]
exec(compile(sys.stdin.read(),'runtime_metadata_probe.py','exec'),{'__name__':'__main__'})
