#!/usr/bin/env python3
"""Explicit disposable loopback SSH fixture; never changes account SSH files."""
from pathlib import Path
import argparse,ast,ctypes,errno,hashlib,json,os,pwd,re,signal,socket,subprocess,time,traceback
os.umask(0o077)
parser=argparse.ArgumentParser(description=__doc__)
for name in ('build','output','client-public-key'):
    parser.add_argument('--'+name,type=Path,required=True)
args=parser.parse_args()
OUT=args.output.absolute()
assert re.fullmatch(r'[A-Za-z0-9_./-]+',str(OUT)), 'private SSH configuration path contains unsupported characters'
public_raw=args.client_public_key.read_bytes()
assert public_raw.endswith(b'\n') and public_raw.count(b'\n')==1 and b'\r' not in public_raw
PUBLIC_KEY=public_raw[:-1].decode('utf-8')
assert re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?',PUBLIC_KEY)
qualifier_source=Path(__file__).with_name('qualify_owner.py')
HELPER={'bytes':69912,'sha256':'496797265d89741c20845c94058a27724bc313b24b677fa8dd503b3e3a2ddbbb'}
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:{'bytes':p.stat().st_size,'sha256':SHA(p.read_bytes())}
WRITE=lambda p,v:p.write_text(json.dumps(v,sort_keys=True,indent=2)+chr(10))
assert os.getuid()!=0 and not OUT.exists()
OUT.mkdir(mode=0o700)
user=pwd.getpwuid(os.getuid())
def configuration():
    rows={}
    for n in ('config','known_hosts','authorized_keys'):
        p=Path(user.pw_dir)/'.ssh'/n
        rows[n]=None if not p.exists() else {**PIN(p),'mode':p.stat().st_mode&0o777}
    return rows
before=configuration()
build_path=args.build.resolve(strict=True)/'BUILD.json'
build=json.loads(build_path.read_bytes())
assert build['status']=='DARWIN_NATIVE_HELPER_BUILD_PASS'
assert PIN(Path(build['executable']))==HELPER
clang=Path(build['clang']['path'])
assert PIN(clang)['sha256']==build['clang']['sha256']
original=qualifier_source.read_bytes()
assert SHA(original)=='4b2437d3f8f2d8998958d50ef76c909e8e91670852c8e5e20ce2a03292d23b61'
parsed=ast.parse(original)
manager=next(ast.literal_eval(x.value) for x in parsed.body if isinstance(x,ast.Assign)
    and any(isinstance(n,ast.Name) and n.id=='MANAGER' for n in x.targets))
old='char b[128];int n=snprintf(b,sizeof(b),"%d %d\\n",getpid(),getppid());'
new='char b[128];struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now))return 95;int n=snprintf(b,sizeof(b),"%d %d %llu\\n",getpid(),getppid(),(unsigned long long)now.tv_sec*1000000000ULL+(unsigned long long)now.tv_nsec);'
assert manager.count(old)==1
derived=manager.replace(old,new,1)
assert derived.replace(new,old,1)==manager
(OUT/'manager.c').write_text(derived)
(OUT/'private-bin').mkdir(mode=0o700)
command=[str(clang),'-target','arm64-apple-macosx11.0.0','-O2','-Wall','-Wextra','-Werror',
    str(OUT/'manager.c'),'-o',str(OUT/'private-bin/launchctl')]
p=subprocess.run(command,capture_output=True,timeout=30)
(OUT/'manager-compile.stdout').write_bytes(p.stdout)
(OUT/'manager-compile.stderr').write_bytes(p.stderr)
assert p.returncode==0,p.stderr
(OUT/'private-bin/launchctl').chmod(0o700)
hostkey=OUT/'host_key'
p=subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',str(hostkey)],capture_output=True,timeout=30)
assert p.returncode==0,p.stderr
marker=OUT/'manager-pids'
key_options='environment="PATH='+str(OUT/'private-bin')+':/usr/bin:/bin:/usr/sbin:/sbin",environment="HEPTA_DARWIN_FIXTURE_MARKER='+str(marker)+'" '
(OUT/'authorized_keys').write_text(key_options+PUBLIC_KEY+chr(10))
(OUT/'authorized_keys').chmod(0o600)
with socket.socket() as s:
    s.bind(('127.0.0.1',0));port=s.getsockname()[1]
config=OUT/'sshd_config'
config.write_text(chr(10).join([
    'Port '+str(port),'ListenAddress 127.0.0.1','AddressFamily inet',
    'HostKey '+str(hostkey),'AuthorizedKeysFile '+str(OUT/'authorized_keys'),
    'PidFile '+str(OUT/'sshd.pid'),'AllowUsers '+user.pw_name,
    'PermitRootLogin no','PasswordAuthentication no','KbdInteractiveAuthentication no',
    'PubkeyAuthentication yes','AuthenticationMethods publickey','UsePAM no','StrictModes yes',
    'AllowTcpForwarding no','AllowAgentForwarding no','X11Forwarding no','PermitTunnel no',
    'PermitUserEnvironment PATH,HEPTA_DARWIN_FIXTURE_MARKER','LogLevel VERBOSE',
    'PrintMotd no','PrintLastLog no','UseDNS no'])+chr(10))
check=subprocess.run(['/usr/sbin/sshd','-t','-f',str(config)],capture_output=True,timeout=30)
(OUT/'sshd-check.stdout').write_bytes(check.stdout);(OUT/'sshd-check.stderr').write_bytes(check.stderr)
report={'schema':'hepta.runtime.darwin-public.disposable-ssh-fixture.v1','status':'STARTING',
    'uid':os.getuid(),'user':user.pw_name,'port':port,'bind':'127.0.0.1',
    'fixture_root':str(OUT),'source_owner':PIN(Path(__file__)),'helper_build':PIN(build_path),
    'sshd_config':PIN(config),'host_public_key':(OUT/'host_key.pub').read_text(),
    'client_public_key_sha256':SHA((PUBLIC_KEY+chr(10)).encode()),
    'manager_source':PIN(OUT/'manager.c'),'manager_executable':PIN(OUT/'private-bin/launchctl'),
    'manager_original_author':PIN(qualifier_source),
    'manager_original_source_inverse_exact':True,'manager_only_change':'actual monotonic timestamp in private marker',
    'clang':build['clang'],'compile_command':command,'compile_returncode':p.returncode,
    'existing_account_configuration_before':before,'existing_services_modified':False,
    'private_output_fixture':True,'public_product_qualified':False,'cleanup_errors':[]}
WRITE(OUT/'RESULT.json',report)
assert check.returncode==0,check.stderr
daemon=None;log=None;stop=False;records={};sequence=0
lib=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True)
lib.proc_pidpath.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32]
lib.proc_pidpath.restype=ctypes.c_int
def path_for(pid):
    buf=ctypes.create_string_buffer(4096);ctypes.set_errno(0)
    n=lib.proc_pidpath(pid,buf,len(buf))
    if n>0:return os.fsdecode(buf.value)
    error=ctypes.get_errno()
    if error in (errno.ESRCH,errno.ENOENT,0):return None
    raise OSError(error,os.strerror(error))
def now():return time.clock_gettime_ns(time.CLOCK_MONOTONIC)
def event(kind,**fields):
    global sequence
    sequence+=1
    row=dict(sequence=sequence,monotonic_ns=now(),event=kind,**fields)
    with (OUT/'observations.jsonl').open('ab') as f:f.write((json.dumps(row,sort_keys=True)+chr(10)).encode())
def stopping(signum,frame):
    global stop
    stop=True
signal.signal(signal.SIGTERM,stopping);signal.signal(signal.SIGINT,stopping)
try:
    log=(OUT/'sshd.log').open('xb')
    daemon=subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f',str(config)],
        stdout=log,stderr=subprocess.STDOUT)
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        assert daemon.poll() is None,'private SSH listener failed'
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=.2):break
        except OSError:time.sleep(.02)
    else:raise RuntimeError('private SSH listener readiness timeout')
    report.update(status='FIXTURE_READY',owned_daemon_pid=daemon.pid,
        marker=str(marker),private_path=str(OUT/'private-bin'))
    assert configuration()==before
    WRITE(OUT/'RESULT.json',report)
    print(json.dumps({k:report[k] for k in ('status','port','user','owned_daemon_pid','host_public_key')}),flush=True)
    deadline=time.monotonic()+1800
    seen=set()
    while not stop and not (OUT/'STOP').exists() and time.monotonic()<deadline:
        assert daemon.poll() is None,'private SSH listener ended early'
        if marker.exists():
            for line in marker.read_text().splitlines():
                fields=line.split()
                if len(fields)!=3:continue
                pid,parent,started=map(int,fields);key=(pid,started)
                if key in seen:continue
                seen.add(key)
                child_path=path_for(pid);parent_path=path_for(parent)
                if child_path is None or parent_path is None:
                    event('manager_already_finished',pid=pid,parent=parent,started_ns=started);continue
                child_pin=PIN(Path(child_path));parent_pin=PIN(Path(parent_path))
                assert child_pin==report['manager_executable']
                row={'pid':pid,'parent':parent,'started_ns':started,'child_path':child_path,
                    'parent_path':parent_path,'parent_executable':parent_pin,'native_helper':parent_pin==HELPER,
                    'child_gone':False,'parent_gone':False}
                records[key]=row;event('manager_alive',**row)
        for row in records.values():
            if not row['child_gone'] and path_for(row['pid'])!=row['child_path']:
                row['child_gone']=True;row['child_gone_ns']=now()
                event('manager_gone',pid=row['pid'],parent=row['parent'],started_ns=row['started_ns'],
                    native_helper=row['native_helper'],elapsed_ns=row['child_gone_ns']-row['started_ns'])
            if not row['parent_gone'] and path_for(row['parent'])!=row['parent_path']:
                row['parent_gone']=True;row['parent_gone_ns']=now()
                event('parent_gone',pid=row['parent'],native_helper=row['native_helper'],
                    parent_path=row['parent_path'])
        time.sleep(.01)
    if time.monotonic()>=deadline:report['cleanup_errors'].append('fixture owner reached its external lifetime')
except BaseException:
    report.update(status='FAIL',failure=traceback.format_exc())
    raise
finally:
    for row in records.values():
        for pid,path in ((row['parent'],row['parent_path']),(row['pid'],row['child_path'])):
            if path_for(pid)==path:
                report['cleanup_errors'].append('fixture required cleanup of still-live owned PID '+str(pid))
                os.kill(pid,signal.SIGTERM)
    if daemon is not None and daemon.poll() is None:
        daemon.terminate()
        try:daemon.wait(timeout=3)
        except subprocess.TimeoutExpired:daemon.kill();daemon.wait(timeout=3);report['cleanup_errors'].append('private sshd required SIGKILL')
    if log is not None:log.close()
    report['records']=list(records.values())
    report['existing_account_configuration_after']=configuration()
    report['existing_account_configuration_unchanged']=configuration()==before
    if report['status']!='FAIL':
        report['status']='FIXTURE_CLOSED' if not report['cleanup_errors'] and configuration()==before else 'FAIL'
    report['owned_daemon_returncode']=None if daemon is None else daemon.returncode
    report['source_inputs_unchanged']=(PIN(Path(__file__))==report['source_owner'] and PIN(qualifier_source)==report['manager_original_author'] and PIN(build_path)==report['helper_build'] and PIN(clang)['sha256']==build['clang']['sha256'] and PIN(Path(build['executable']))==HELPER)
    if not report['source_inputs_unchanged']:report['status']='FAIL'
    WRITE(OUT/'RESULT.json',report)
if report['status']!='FIXTURE_CLOSED':raise SystemExit(1)

