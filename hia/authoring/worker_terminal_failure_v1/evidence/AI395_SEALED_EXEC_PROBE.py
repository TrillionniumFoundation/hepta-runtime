# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
# Retained AI395 diagnostic body; successful probe completion is not Worker admission.
import pathlib
probe_root=pathlib.Path.home()/'hia-terminal-worker-a205-kernel-probe'
assert pathlib.Path.home()==pathlib.Path('/home/qq')
probe_root.mkdir(mode=0o700,exist_ok=False)

import pathlib,subprocess,json,uuid,os
probe = r'''
import os,struct,subprocess,fcntl,json
body=b'\xb8\x3c\x00\x00\x00\xbf\x00\x00\x00\x00\x0f\x05'
n=176+len(body)
raw=(b'\x7fELF\x02\x01\x01\x00'+bytes(8)+struct.pack('<HHIQQQIHHHHHH',2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)+struct.pack('<IIQQQQQQ',1,5,0,0x400000,0x400000,n,n,4096)+struct.pack('<IIQQQQQQ',0x6474e551,6,0,0,0,0,0,16)+body)
report={'uid':os.geteuid(),'gid':os.getegid(),'groups':os.getgroups(),'kernel':os.uname().release,'cases':[]}
for name in ('/proc/self/uid_map','/proc/self/gid_map','/proc/self/attr/current','/proc/sys/vm/memfd_noexec'):
    try:report[name]=open(name).read()
    except OSError as e:report[name]={'errno':e.errno}
for flags in (3,19):
    for kind in ('proc_path','fd_execve'):
        row={'flags':flags,'kind':kind}
        image=None
        try:
            image=os.memfd_create('a205-fixed-sealed-exec-diagnostic',flags)
            os.fchmod(image,0o500);os.write(image,raw)
            fcntl.fcntl(image,fcntl.F_ADD_SEALS,15)
            st=os.fstat(image);row.update(uid=st.st_uid,gid=st.st_gid,mode=st.st_mode,seals=fcntl.fcntl(image,fcntl.F_GET_SEALS))
            if kind=='proc_path':
                def before():fcntl.fcntl(image,fcntl.F_SETFD,fcntl.FD_CLOEXEC)
                child=subprocess.run(['/proc/self/fd/'+str(image)],pass_fds=(image,),preexec_fn=before,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3)
                row.update(exit=child.returncode,stdout=child.stdout.hex(),stderr=child.stderr.decode(errors='replace'))
            else:
                reader,writer=os.pipe2(os.O_CLOEXEC)
                pid=os.fork()
                if pid==0:
                    os.close(reader)
                    try:os.execve(image,['a205-fixture'],dict(os.environ))
                    except OSError as e:os.write(writer,json.dumps({'errno':e.errno,'message':str(e)}).encode());os._exit(127)
                os.close(writer);wire=os.read(reader,4096);os.close(reader)
                waited,status=os.waitpid(pid,0);row.update(exit=os.waitstatus_to_exitcode(status),error=wire.decode())
        except OSError as e:row.update(errno=e.errno,message=str(e))
        finally:
            if image is not None:os.close(image)
        report['cases'].append(row)
print(json.dumps(report,sort_keys=True),flush=True)
'''
unit='hia-a205-sealed-exec-diagnostic-'+uuid.uuid4().hex[:12]
props=['KillMode=control-group','TimeoutStopSec=10s','RemainAfterExit=no','Restart=no','ProtectControlGroups=yes','NoNewPrivileges=yes','Delegate=no']
cmd=['/usr/bin/systemd-run','--user','--wait','--pipe','--collect','--unit',unit]
for prop in props:cmd+=['--property',prop]
cmd+=['--','/usr/bin/python3','-I','-S','-B','-u','-c',probe]
env=os.environ.copy();env.setdefault('XDG_RUNTIME_DIR','/run/user/'+str(os.getuid()));env.setdefault('DBUS_SESSION_BUS_ADDRESS','unix:path='+env['XDG_RUNTIME_DIR']+'/bus')
child=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=45)
report={'unit':unit,'properties':props,'terminal_lifetime_only_diagnostic':True,'exit':child.returncode,'stdout':child.stdout.decode(errors='replace'),'stderr':child.stderr.decode(errors='replace')}
path=probe_root/'sealed-exec-diagnostic-v1.json'
with path.open('x') as f:json.dump(report,f,sort_keys=True);f.flush();os.fsync(f.fileno())
print(json.dumps(report),flush=True)
