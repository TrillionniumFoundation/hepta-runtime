"""Read-only bounded filesystem metadata; no model or source writes."""
import json,os
from pathlib import Path
PATHS=[
 '/home/qian-qi',
 '/home/qian-qi/.local/state/hepta-runtime-mac-worker',
 '/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs',
 '/home/qian-qi/.local/state/hepta-runtime-mac-worker/terminals',
 '/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery',
 '/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1',
 '/tmp']
COUNT=set(PATHS[2:5]);mounts=[]
for line in Path('/proc/self/mountinfo').read_text().splitlines():
 left,right=line.split(' - ',1);a=left.split();b=right.split()
 mounts.append((a[4],b[0],a[2],[x for x in (a[5]+','+b[2]).split(',') if 'quota' in x]))
answer=[]
for path in PATHS:
 row={'path':path}
 try:
  p=Path(path);st=p.stat();v=os.statvfs(path);resolved=str(p.resolve())
  eligible=[m for m in mounts if resolved==m[0] or resolved.startswith(m[0].rstrip('/')+'/')]
  m=max(eligible,key=lambda m:len(m[0]))
  row.update(resolved=resolved,device=st.st_dev,inode=st.st_ino,directory_links=st.st_nlink,
   directory_bytes=st.st_size,filesystem=m[1],mount_device=m[2],quota_options=m[3],
   fragment_bytes=v.f_frsize,total_blocks=v.f_blocks,free_blocks=v.f_bfree,available_blocks=v.f_bavail,
   total_file_nodes=v.f_files,free_file_nodes=v.f_ffree,available_file_nodes=v.f_favail,
   free_bytes=v.f_bfree*v.f_frsize,available_bytes=v.f_bavail*v.f_frsize)
  if path in COUNT:
   count=0;ended=True
   with os.scandir(path) as entries:
    for entry in entries:
     if count>=10000:ended=False;break
     count+=1
   row.update(immediate_entries_observed=count,directory_count_complete=ended,
    file_contents_or_names_not_returned=True,recursive_scan=False)
 except OSError as e:row.update(error_type=type(e).__name__,errno=e.errno)
 answer.append(row)
print(json.dumps(dict(schema='bounded-readonly-ROG-filesystem-capacity-v1',paths=answer,
 mutation_calls=0,create_probes=0,process_signals=0,model_or_solver_calls=0),sort_keys=True),flush=True)
