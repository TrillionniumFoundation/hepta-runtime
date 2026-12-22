#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Owned diagnostic fixtures only; never change host policy or claim Worker qualification."""
import argparse
import ast
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
import uuid

PIN=lambda raw:{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
ENTRY={'bytes':976,'sha256':'9bb1185652c42dbfb941d2b1a770d7efd11da11ec4f6d9cc5ebd07452c16e395'}
CAPTURE={'bytes':41555,'sha256':'b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1'}
PROPERTIES={'RemainAfterExit':'yes','Restart':'no','ProtectControlGroups':'yes',
            'NoNewPrivileges':'yes','Delegate':'no','KillMode':'control-group',
            'TimeoutStopSec':'10s','CPUQuota':'100%','MemoryMax':'268435456','Nice':'10'}

def require(value,message):
    if not value:raise ValueError(message)

def observe(path):
    try:return {'status':'observed','text':Path(path).read_text()[:16384]}
    except OSError as error:return {'status':'unavailable','errno':error.errno}

def context():
    fields={}
    for line in Path('/proc/self/status').read_text().splitlines():
        key,_,value=line.partition(':')
        if key in ('Uid','Gid','NoNewPrivs','CapEff','Seccomp'):fields[key]=value.strip()
    return {'uid':os.getuid(),'euid':os.geteuid(),'kernel':os.uname().release,
            'python':sys.version,'os_release':observe('/etc/os-release'),
            'lsm':observe('/proc/self/attr/current'),'process_status':fields,
            'memfd_noexec':observe('/proc/sys/vm/memfd_noexec'),
            'userns_restriction':observe('/proc/sys/kernel/apparmor_restrict_unprivileged_userns'),
            'namespaces':{n:os.readlink('/proc/self/ns/'+n) for n in ('user','mnt','cgroup','pid')}}

def fs_type(fd):
    libc=ctypes.CDLL(None,use_errno=True);buffer=ctypes.create_string_buffer(256)
    libc.fstatfs.argtypes=[ctypes.c_int,ctypes.c_void_p];libc.fstatfs.restype=ctypes.c_int
    if libc.fstatfs(fd,buffer)!=0:raise OSError(ctypes.get_errno(),'fstatfs')
    return hex(struct.unpack_from('<Q',buffer.raw)[0])

def execute(fd,deadline):
    def close_at_exec():fcntl.fcntl(fd,fcntl.F_SETFD,fcntl.FD_CLOEXEC)
    remaining=deadline-time.monotonic();require(remaining>0,'original 8-second diagnostic budget expired')
    try:
        child=subprocess.run(['/proc/self/fd/'+str(fd)],pass_fds=(fd,),preexec_fn=close_at_exec,
                             capture_output=True,timeout=remaining,start_new_session=True)
        return {'status':'returned','exit_code':child.returncode,'stdout':PIN(child.stdout),'stderr':PIN(child.stderr)}
    except OSError as error:return {'status':'exec-refused','errno':error.errno,'error':str(error)}

def inspect_inside(root,output):
    started=time.monotonic();deadline=started+8
    raw=(root/'original-entry.elf').read_bytes();source=(root/'hia_worker_entry.py').read_bytes()
    require(PIN(raw)==ENTRY and PIN(source)==CAPTURE,'original artifact/source changed')
    tree=ast.parse(source);function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='_hr_seal')
    def fail(message):raise ValueError(message)
    scope={'_hr_os':os,'_hr_fcntl':fcntl,'_hr_reject':fail}
    exec(compile(ast.Module(body=[function],type_ignores=[]),'<exact-current-seal>','exec'),scope)
    fixture=root/('owned-'+uuid.uuid4().hex);fixture.mkdir(mode=0o700)
    result={'schema':'hepta.worker.immutable-exec-host-capability-diagnostic.v1',
            'context':context(),'entry':ENTRY,'capture_source':CAPTURE,
            'original_isolation_properties':PROPERTIES,'security_policy_changed':False,
            'formal_worker_qualified':False,'ordinary_file_is_not_immutable':True,
            'budget_seconds':8,'cases':{}}
    descriptors=[]
    try:
        path=fixture/'ordinary';path.write_bytes(raw);path.chmod(0o500)
        ordinary=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);descriptors.append(ordinary)
        result['filesystem_type']=fs_type(ordinary)
        result['cases']['ordinary-connected-control']=execute(ordinary,deadline)
        sealed=scope['_hr_seal'](raw);descriptors.append(sealed)
        result['cases']['original-sealed-memfd']={'seals':fcntl.fcntl(sealed,fcntl.F_GET_SEALS),
            'mode':stat.S_IMODE(os.fstat(sealed).st_mode),'link':os.readlink('/proc/self/fd/'+str(sealed)),
            'bytes':PIN(os.pread(sealed,len(raw)+1,0)),**execute(sealed,deadline)}
        path=fixture/'verity-candidate';path.write_bytes(raw);path.chmod(0o600)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);descriptors.append(fd)
        argument=struct.pack('<4I',1,1,4096,0)+bytes(112)
        candidate={'status':'PENDING','original_bytes':ENTRY,'ioctl':0x40806685,'argument_hex':argument.hex()}
        try:
            require(time.monotonic()<deadline,'diagnostic deadline expired before per-file ioctl')
            fcntl.ioctl(fd,0x40806685,argument)
            flags=struct.unpack('<Q',fcntl.ioctl(fd,0x80086601,bytes(8)))[0]
            require(flags&0x100000!=0,'FS_VERITY_FL absent after enable')
            require(os.pread(fd,len(raw)+1,0)==raw,'actual verity bytes differ')
            mutations=[]
            for name in ('open-write','truncate'):
                try:
                    if name=='open-write':
                        writable=os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC);os.close(writable)
                    else:os.truncate(path,len(raw)-1)
                except OSError as error:mutations.append({'operation':name,'errno':error.errno})
                else:raise ValueError('verity inode admitted mutation: '+name)
            path.chmod(0o500)
            candidate.update(status='IMMUTABLE_FILE_CREATED',inode_flags=flags,
                             mutation_refusals=mutations,execution=execute(fd,deadline))
        except OSError as error:
            candidate.update(status='UNAVAILABLE',errno=error.errno,error=str(error),
                             bytes_unchanged=os.pread(fd,len(raw)+1,0)==raw)
        result['cases']['fs-verity-connected-candidate']=candidate
        result['elapsed_seconds']=time.monotonic()-started
        require(PIN((root/'original-entry.elf').read_bytes())==ENTRY
                and PIN((root/'hia_worker_entry.py').read_bytes())==CAPTURE,'terminal source changed')
    finally:
        for fd in reversed(descriptors):os.close(fd)
        for path in fixture.iterdir():path.unlink()
        fixture.rmdir()
    result['all_owned_fixtures_removed']=True
    output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'DIAGNOSTIC_RETAINED','report':str(output),'cases':result['cases'],
                      'formal_worker_qualified':False},sort_keys=True),flush=True)

def systemd_probe(root):
    env=os.environ.copy();uid=os.getuid()
    env.setdefault('XDG_RUNTIME_DIR','/run/user/'+str(uid))
    env.setdefault('DBUS_SESSION_BUS_ADDRESS','unix:path=/run/user/'+str(uid)+'/bus')
    nonce=uuid.uuid4().hex
    unit='hia-worker-compatibility-'+nonce
    description='Hepta immutable-exec diagnostic '+nonce
    command=['systemd-run','--user','--quiet','--collect','--unit',unit,
             '--description',description]
    for name,value in PROPERTIES.items():command+=['--property',name+'='+value]
    command+=['--property','RuntimeMaxSec=8s','--','/usr/bin/python3','-I','-S','-B',
              str(Path(__file__).resolve()),'--inside',str(root)]
    output={'schema':'hepta.worker.systemd-compatibility-diagnostic.v1','context':context(),
            'command':command,'formal_worker_qualified':False,'host_policy_changed':False,
            'unit':unit+'.service','description':description}
    properties='Id,Description,InvocationID,LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,ProtectControlGroups,NoNewPrivileges,Delegate,ControlGroup'
    def show():
        check=subprocess.run(['systemctl','--user','show',unit,'--no-pager',
            '--property='+properties],env=env,capture_output=True,timeout=3)
        require(len(check.stdout)<=16384 and len(check.stderr)<=4096,'unit observation exceeds bound')
        value={'exit':check.returncode,'stdout':check.stdout.decode(errors='replace'),
               'stderr':check.stderr.decode(errors='replace')}
        fields=dict(line.split('=',1) for line in value['stdout'].splitlines() if '=' in line)
        return value,fields
    def owned(fields):
        return fields.get('Id')==unit+'.service' and fields.get('Description')==description
    observations=[]
    try:
        before,before_fields=show();output['before_launch']=before
        require(before_fields.get('LoadState') in ('not-found',None),'diagnostic unit already exists')
        launch=subprocess.run(command,env=env,capture_output=True,timeout=10)
        require(len(launch.stdout)<=16384 and len(launch.stderr)<=4096,'launch output exceeds bound')
        output['launch']={'exit':launch.returncode,'stdout':launch.stdout.decode(errors='replace'),
                          'stderr':launch.stderr.decode(errors='replace')}
        if launch.returncode==0:
            deadline=time.monotonic()+12
            while time.monotonic()<deadline:
                value,fields=show();observations.append(value)
                require(owned(fields),'new diagnostic unit identity differs')
                if fields.get('SubState') in ('exited','failed','dead') or fields.get('ActiveState')=='failed':break
                time.sleep(0.05)
            else:raise TimeoutError('diagnostic unit did not reach its bounded terminal state')
            if (root/'inside.json').is_file():
                raw=bounded_file(root/'inside.json',65536)
                output['inside']=json.loads(raw);output['inside_report']=PIN(raw)
            else:output['inside']='NO_COMPLETE_DIAGNOSTIC'
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        output['observation_error']=type(error).__name__+': '+str(error)
    finally:
        output['observations']=observations
        try:
            value,fields=show();output['before_cleanup']=value
            if owned(fields):
                stop=subprocess.run(['systemctl','--user','stop',unit],env=env,capture_output=True,timeout=12)
                output['owned_unit_stop']={'exit':stop.returncode,'stderr':stop.stderr.decode(errors='replace')[:4096]}
                final,final_fields=show();output['after_cleanup']=final
                output['owned_unit_absent']=final_fields.get('LoadState')=='not-found'
            else:
                output['no_foreign_unit_changed']=True
                output['owned_unit_absent']=fields.get('LoadState')=='not-found'
        except (OSError,ValueError,subprocess.SubprocessError) as error:
            output['cleanup_observation_error']=type(error).__name__+': '+str(error)
    (root/'SYSTEMD.json').write_text(json.dumps(output,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'SYSTEMD_DIAGNOSTIC_RETAINED','unit':unit,'launch_exit':output.get('launch',{}).get('exit'),
                      'inside_complete':isinstance(output.get('inside'),dict)},sort_keys=True),flush=True)

def bounded_file(path,maximum):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0<=before.st_size<=maximum,'input is not a bounded ordinary file')
        chunks=[];seen=0
        while seen<=maximum:
            block=os.read(fd,min(65536,maximum+1-seen))
            if not block:break
            chunks.append(block);seen+=len(block)
        after=os.fstat(fd);raw=b''.join(chunks)
        fields=('st_dev','st_ino','st_size','st_mode','st_mtime_ns','st_ctime_ns')
        require(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in fields),
                'input changed while captured')
        return raw
    finally:os.close(fd)

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inside',type=Path)
    parser.add_argument('--runtime',type=Path)
    parser.add_argument('--qualification',type=Path)
    parser.add_argument('--expected-runtime')
    parser.add_argument('--output',type=Path)
    args=parser.parse_args(argv)
    if args.inside is not None:
        require(all(v is None for v in (args.runtime,args.qualification,args.expected_runtime,args.output)),
                'inside mode does not accept outer inputs')
        root=args.inside.resolve(strict=True)
        inspect_inside(root,root/'inside.json');return 0
    require(all(v is not None for v in (args.runtime,args.qualification,args.expected_runtime,args.output)),
            'runtime, qualification, expected runtime and fresh output are required')
    require(len(args.expected_runtime)==40 and all(c in '0123456789abcdef' for c in args.expected_runtime),
            'complete runtime commit required')
    root=args.output.absolute();root.mkdir(mode=0o700,parents=False,exist_ok=False)
    report={'schema':'hepta.worker.immutable-exec-compatibility-observation.v1',
            'status':'INPUT_UNAVAILABLE','formal_worker_qualified':False,
            'original_worker_result_rewritten':False,'host_security_policy_changed':False,
            'original_runtime_expected':args.expected_runtime,
            'execution_scope':'fresh-owned-diagnostic-unit-not-original-worker',
            'retained_report_is_not_new_host_qualification':True}
    original_paths={}
    try:
        qualification=args.qualification.resolve(strict=True);runtime=args.runtime.resolve(strict=True)
        report_path=qualification/'REPORT.json'
        report_raw=bounded_file(report_path,1048576);original=json.loads(report_raw)
        require(original.get('schema')=='hepta.runtime.worker-hosted-qualification.v1'
                and original.get('runtime',{}).get('commit')==args.expected_runtime,
                'original qualification report runtime differs')
        original_paths[report_path]=PIN(report_raw)
        entry_path=qualification/'formal/failed/installation/hia-agent-worker'
        source_path=runtime/'src/mcp/runtime/hia_worker_entry.py'
        entry=bounded_file(entry_path,ENTRY['bytes']);source=bounded_file(source_path,CAPTURE['bytes'])
        require(PIN(entry)==ENTRY and PIN(source)==CAPTURE,'reviewed original failed-case fixture or source differs')
        original_paths[entry_path]=ENTRY;original_paths[source_path]=CAPTURE
        report['original_report']={'pin':PIN(report_raw),'status':original.get('status'),
                                   'runtime':original['runtime'],'hepta':original.get('hepta')}
        report['inputs']={str(path):pin for path,pin in original_paths.items()}
        (root/'original-entry.elf').write_bytes(entry);(root/'hia_worker_entry.py').write_bytes(source)
        for path in (root/'original-entry.elf',root/'hia_worker_entry.py'):path.chmod(0o400)
        systemd_probe(root)
        systemd_raw=bounded_file(root/'SYSTEMD.json',131072);systemd=json.loads(systemd_raw)
        report['systemd_report']=PIN(systemd_raw)
        report['status']='OBSERVATION_RETAINED' if isinstance(systemd.get('inside'),dict) else 'DIAGNOSTIC_INCOMPLETE'
        require(all(PIN(bounded_file(path,pin['bytes']))==pin for path,pin in original_paths.items()),
                'original inputs changed during independent diagnostic')
        report['original_inputs_unchanged']=True
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        report['status']='DIAGNOSTIC_ERROR' if 'inputs' in report else 'INPUT_UNAVAILABLE'
        report['error']=type(error).__name__+': '+str(error)
    (root/'COMPATIBILITY.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'report':str(root/'COMPATIBILITY.json'),
                      'formal_worker_qualified':False},sort_keys=True),flush=True)
    return 0

if __name__=='__main__':
    raise SystemExit(main())
