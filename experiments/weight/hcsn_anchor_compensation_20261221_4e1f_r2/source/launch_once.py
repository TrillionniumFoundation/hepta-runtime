"""One new bounded desktop unit for frozen anchor compensation; no retry."""
from pathlib import Path
import hashlib
import json
import os
import stat
import subprocess
import sys
import time

def need(ok, reason):
    if not ok: raise ValueError(reason)

def main():
    started=time.monotonic();cpu_before=time.process_time()
    need(len(sys.argv)==3,'protocol path and SHA')
    path=Path(sys.argv[1]);raw=path.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==sys.argv[2],'protocol SHA')
    p=json.loads(raw)
    need(p.get('scientific_execution_authorized') is True,'prepared protocol cannot run')
    need(p['event_key']=='wsp4e1f-hcsn-anchor-compensation-20261221-v1','fixed event key')
    root=Path(p['event_root']);need(root.resolve(strict=True)==root,'canonical root')
    need(p['unit_name']=='hepta-'+p['event_key']+'.service','unique unit identity')
    need(p['outer_cgroup']=={'CPUQuotaPercent':100,'MemoryMax':1073741824,'RuntimeMax_seconds':160,
                           'KillMode':'control-group','KillSignal':'SIGKILL','Restart':'no'},'fixed cgroup resources')
    mine=Path(__file__).resolve();pins=[x for x in p['pins'] if Path(x['path'])==mine]
    need(len(pins)==1,'launcher source pin')
    for source,identity in [(mine,pins[0]),(root/'source/bounded_support.py',p['support_identity'])]:
        need(stat.S_ISREG(source.lstat().st_mode),'regular pinned source')
        b=source.read_bytes();need(len(b)==identity['bytes'] and hashlib.sha256(b).hexdigest()==identity['sha256'],'launcher/support bytes')
    sys.path.insert(0,str(root/'source'));import bounded_support as support
    output=root/'launch';output.mkdir()
    unit=p['unit_name']
    argv=['/usr/bin/systemd-run','--user','--quiet','--wait','--pipe','--collect','--unit='+unit,
          '-p','CPUQuota=100%','-p','MemoryMax=1073741824','-p','RuntimeMaxSec=160s',
          '-p','KillMode=control-group','-p','KillSignal=SIGKILL','-p','TimeoutStopSec=5s',
          '-p','Restart=no','-p','Nice=15','/usr/bin/python3.12','-I','-B',
          str(root/'source/anchor_owner.py'),str(path),sys.argv[2]]
    env=dict(os.environ);env['XDG_RUNTIME_DIR']='/run/user/'+str(os.getuid())
    env['DBUS_SESSION_BUS_ADDRESS']='unix:path='+env['XDG_RUNTIME_DIR']+'/bus'
    outer=dict(p);outer['environment']=env;outer['driver_wall_seconds']=170
    cpu_start=support.cgroup_cpu_usecs()
    record={'schema':'hcsn.anchor-compensation.outer.v1','event_key':p['event_key'],'unit':unit,
            'protocol_sha256':sys.argv[2],'argv':argv,'current_uid':os.getuid(),'automatic_retry':False,
            'scope':'one systemd client; separate bounded model service 90 CPU/150 wall/one core/one GiB'}
    support.put(output/'INTENT.json',record)
    command={'label':'one_bounded_systemd_service'}
    support.run_command(outer,{'argv':argv,'wall_seconds':170},output,command,started,cpu_start)
    record['command']=command
    good=command.get('exit_code')==0 and command.get('error') is None and command.get('all_logs_retained') is True and command.get('complete_pipe_eof') is True
    if not good:
        try:
            stopped=subprocess.run(['/usr/bin/systemctl','--user','kill','--kill-whom=all','--signal=SIGKILL',unit],
                                   env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3,check=False)
            record['own_unit_cleanup_returncode']=stopped.returncode
        except BaseException as error:record['own_unit_cleanup_error']=repr(error)
    record['outer_CPU_seconds']=time.process_time()-cpu_before
    record['outer_wall_seconds']=time.monotonic()-started
    record['timing_scope']='wrapper through command/cleanup; service CPU separately recorded; final JSON excluded'
    record['h_process_deadline_required_seconds']=200
    record['passed']=good and record['outer_wall_seconds']<=175
    support.put(output/'TERMINAL.json',record)
    print(json.dumps(record,sort_keys=True,allow_nan=False))
    return 0 if record['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
