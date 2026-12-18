#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Finite new-file fs-verity mechanism probe; never an installed-Worker fallback."""
import argparse,errno,fcntl,hashlib,json,os,pathlib,stat,struct,subprocess,sys,uuid
ENABLE=(1<<30)|(128<<16)|(ord('f')<<8)|133
MEASURE=(3<<30)|(4<<16)|(ord('f')<<8)|134
def sha(raw):return hashlib.sha256(raw).hexdigest()
def measure(fd):
    b=bytearray(struct.pack('<HH',0,64)+bytes(64))
    fcntl.ioctl(fd,MEASURE,b,True)
    alg,size=struct.unpack_from('<HH',b)
    if (alg,size)!=(1,32):raise ValueError('original fs-verity algorithm or extent differs')
    return bytes(b[4:36]).hex()
def elf(code):
    body=b'\xb8\x3c\x00\x00\x00\xbf'+struct.pack('<I',code)+b'\x0f\x05'
    n=176+len(body)
    return (b'\x7fELF\x02\x01\x01\x00'+bytes(8)
        +struct.pack('<HHIQQQIHHHHHH',2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)
        +struct.pack('<IIQQQQQQ',1,5,0,0x400000,0x400000,n,n,4096)
        +struct.pack('<IIQQQQQQ',0x6474e551,6,0,0,0,0,0,16)+body)
INNER=r'''
import fcntl,hashlib,json,os,pathlib,struct,subprocess
r=json.loads(os.environ['HIA_A205_VERITY_PROBE'])
p=pathlib.Path(r['path'])
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
st=os.fstat(fd)
assert (st.st_dev,st.st_ino)==tuple(r['identity'])
digest=bytearray(struct.pack('<HH',0,64)+bytes(64))
fcntl.ioctl(fd,0xc0046686,digest,True)
assert struct.unpack_from('<HH',digest)==(1,32) and bytes(digest[4:36]).hex()==r['verity_digest']
assert hashlib.sha256(os.pread(fd,1048576,0)).hexdigest()==r['sha256']
# Replace the public locator only after the original immutable inode is held.
p.rename(p.with_name('original-retained-elf'))
replacement=bytes.fromhex(r['replacement'])
with p.open('xb') as f:f.write(replacement);f.flush();os.fsync(f.fileno())
p.chmod(0o500)
assert (p.stat().st_dev,p.stat().st_ino)!=tuple(r['identity'])
def before():fcntl.fcntl(fd,fcntl.F_SETFD,fcntl.FD_CLOEXEC)
old=subprocess.run(['/proc/self/fd/'+str(fd)],pass_fds=(fd,),preexec_fn=before,timeout=3)
new=subprocess.run([str(p)],timeout=3)
assert old.returncode==37 and new.returncode==99
assert hashlib.sha256(os.pread(fd,1048576,0)).hexdigest()==r['sha256']
print(json.dumps({'original_fd_exit':old.returncode,'replacement_locator_exit':new.returncode,
    'original_identity':[os.fstat(fd).st_dev,os.fstat(fd).st_ino],
    'verity_digest':bytes(digest[4:36]).hex(),
    'apparmor':pathlib.Path('/proc/self/attr/current').read_text().strip()}),flush=True)
os.close(fd)
'''
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=pathlib.Path,required=True)
    a=parser.parse_args()
    if sys.platform!='linux' or os.uname().machine!='x86_64':raise ValueError('Linux x86_64 required')
    os.umask(0o077);a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    report={'schema':'hepta.runtime.a205.fs-verity-exec-mechanism.v1','kernel':os.uname().release,
        'status':'RUNNING','installed_worker_qualified':False,'default_route_enabled':False,
        'host_security_policy_changed':False,'same_terminal_lifetime_qualified':False}
    path=a.output/'original-elf';raw=elf(37)
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    path.chmod(0o700)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    args=struct.pack('<IIIIQIIQ11Q',1,1,4096,0,0,0,0,0,*([0]*11))
    assert len(args)==128 and len(raw)<4096
    try:
        writer=os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            try:fcntl.ioctl(fd,ENABLE,args);raise AssertionError('verity admitted an outstanding writer')
            except OSError as e:
                report['writer_open_enable_errno']=e.errno
                if e.errno not in (errno.ETXTBSY,errno.EOPNOTSUPP,errno.ENOTTY):raise
        finally:os.close(writer)
        try:fcntl.ioctl(fd,ENABLE,args)
        except OSError as e:
            report.update(status='UNSUPPORTED',enable_errno=e.errno,enable_error=str(e))
            if e.errno not in (errno.EOPNOTSUPP,errno.ENOTTY):raise
            return
        st=os.fstat(fd);report['original_identity']=[st.st_dev,st.st_ino]
        report['sha256']=sha(raw);report['verity_digest']=measure(fd)
        descriptor=(struct.pack('<BBBBIQ',1,1,12,0,0,len(raw))
            +hashlib.sha256(raw+bytes(4096-len(raw))).digest()+bytes(32+32+144))
        assert len(descriptor)==256 and sha(descriptor)==report['verity_digest']
        errors={}
        for operation in ('open_write','truncate'):
            try:
                if operation=='open_write':
                    unexpected=os.open(path,os.O_WRONLY|os.O_NOFOLLOW);os.close(unexpected)
                else:os.truncate(path,0)
                raise AssertionError('verity allowed '+operation)
            except OSError as e:
                errors[operation]=e.errno
                assert e.errno==errno.EPERM
        report['write_refusal_errno']=errors
        path.chmod(0o500)
        assert os.pread(fd,len(raw)+1,0)==raw and measure(fd)==report['verity_digest']
        env=os.environ.copy()
        env.setdefault('XDG_RUNTIME_DIR','/run/user/'+str(os.getuid()))
        env.setdefault('DBUS_SESSION_BUS_ADDRESS','unix:path='+env['XDG_RUNTIME_DIR']+'/bus')
        payload={'path':str(path),'identity':report['original_identity'],'sha256':report['sha256'],
            'verity_digest':report['verity_digest'],'replacement':elf(99).hex()}
        unit='hia-a205-verity-exec-'+uuid.uuid4().hex[:12]
        props=['KillMode=control-group','TimeoutStopSec=10s','RemainAfterExit=no','Restart=no',
            'ProtectControlGroups=yes','NoNewPrivileges=yes','Delegate=no']
        cmd=['/usr/bin/systemd-run','--user','--wait','--pipe','--collect','--unit',unit]
        for prop in props:cmd+=['--property',prop]
        cmd+=['--setenv=HIA_A205_VERITY_PROBE='+json.dumps(payload,separators=(',',':')),
            '--','/usr/bin/python3','-I','-S','-B','-u','-c',INNER]
        child=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=45)
        report['unit']={'name':unit,'properties':props,'exit':child.returncode,
            'stdout':child.stdout.decode(errors='replace'),'stderr':child.stderr.decode(errors='replace')}
        assert child.returncode==0
        report['status']='MECHANISM_ONLY_PASS'
    except BaseException as e:
        report.update(status='FAIL',error=type(e).__name__+': '+str(e));raise
    finally:
        os.close(fd)
        with (a.output/'REPORT.json').open('x') as f:
            json.dump(report,f,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
        print(json.dumps(report,sort_keys=True),flush=True)
if __name__=='__main__':main()
