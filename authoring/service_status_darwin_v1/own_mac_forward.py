#!/usr/bin/env python3
"""Own one explicit localhost forwarding channel to the disposable Mac fixture."""
from pathlib import Path
import argparse,hashlib,json,os,pwd,re,signal,socket,subprocess,time,traceback
os.umask(0o077)
parser=argparse.ArgumentParser(description=__doc__)
for name in ('output','client-key','mac-fixture-report'):
    parser.add_argument('--'+name,type=Path,required=True)
parser.add_argument('--mac-target',required=True)
args=parser.parse_args()
OUT=args.output.absolute();OUT.mkdir(mode=0o700)
CLIENT_KEY=args.client_key.resolve(strict=True)
MAC=json.loads(args.mac_fixture_report.read_bytes())
assert MAC['status']=='FIXTURE_READY' and MAC['bind']=='127.0.0.1'
assert isinstance(MAC['port'],int) and 0<MAC['port']<65536
assert re.fullmatch(r'[A-Za-z0-9_.-]+',MAC['user'])
assert args.mac_target and not args.mac_target.startswith('-') and '\n' not in args.mac_target
assert re.fullmatch(r'[A-Za-z0-9_./-]+',str(OUT)) and re.fullmatch(r'[A-Za-z0-9_./-]+',str(CLIENT_KEY))
assert re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?\n',MAC['host_public_key'])
assert hashlib.sha256(Path(str(CLIENT_KEY)+'.pub').read_bytes()).hexdigest()==MAC['client_public_key_sha256']
PIN=lambda p:{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
WRITE=lambda p,v:p.write_text(json.dumps(v,sort_keys=True,indent=2)+chr(10))
home=Path(pwd.getpwuid(os.getuid()).pw_dir)
before={n:PIN(home/'.ssh'/n) for n in ('config','known_hosts') if (home/'.ssh'/n).exists()}
with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
known=OUT/'known_hosts'
known.write_text('[127.0.0.1]:'+str(port)+' '+' '.join(MAC['host_public_key'].split()[:2])+chr(10))
config=OUT/'config'
config.write_text(chr(10).join(['Host *','  IdentityAgent none','  IdentityFile '+str(CLIENT_KEY),
    '  IdentitiesOnly yes','  UserKnownHostsFile '+str(known),'  GlobalKnownHostsFile /dev/null',
    '  StrictHostKeyChecking yes','  BatchMode yes','  ControlMaster no','  ForwardAgent no',
    '  ProxyCommand none','  ClearAllForwardings yes'])+chr(10))
known.chmod(0o600);config.chmod(0o600)
target='ssh://'+MAC['user']+'@127.0.0.1:'+str(port)
command=['/usr/bin/ssh','-N','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
    '-o','ConnectTimeout=8','-o','ExitOnForwardFailure=yes',
    '-L','127.0.0.1:'+str(port)+':127.0.0.1:'+str(MAC['port']),args.mac_target]
report={'schema':'hepta.runtime.darwin-public.fixture-forward.v1','status':'STARTING',
    'command':command,'target':target,'mac_target':args.mac_target,'mac_fixture':MAC,
    'source_owner':PIN(Path(__file__)),'mac_fixture_report':PIN(args.mac_fixture_report),'private_config':PIN(config),
    'private_known_hosts':PIN(known),'existing_configuration_before':before,
    'existing_services_modified':False,'product_qualified':False}
WRITE(OUT/'FORWARD.json',report)
stop=False
def stopping(signum,frame):
    global stop
    stop=True
signal.signal(signal.SIGTERM,stopping);signal.signal(signal.SIGINT,stopping)
child=None;log=None
try:
    log=(OUT/'forward.stderr').open('xb')
    child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=log)
    report['owned_pid']=child.pid
    deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        assert child.poll() is None,'forward exited before readiness'
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=.2):break
        except OSError:time.sleep(.02)
    else:raise TimeoutError('owned forward readiness')
    remote='command -v launchctl; printf "%s\\n" "$HEPTA_DARWIN_FIXTURE_MARKER"'
    probe_command=['/usr/bin/ssh','-F',str(config),'-T','-o','BatchMode=yes','-o','ConnectTimeout=8',target,remote]
    p=subprocess.run(probe_command,capture_output=True,timeout=15)
    (OUT/'probe.stdout').write_bytes(p.stdout);(OUT/'probe.stderr').write_bytes(p.stderr)
    report['probe']={'argv':probe_command,'returncode':p.returncode,'stdout':p.stdout.decode(),'stderr':p.stderr.decode()}
    assert p.returncode==0,p.stderr
    expected=MAC['fixture_root'].rstrip('/')+'/'
    assert p.stdout.decode().splitlines()==[expected+'private-bin/launchctl',expected+'manager-pids']
    report['status']='FIXTURE_FORWARD_READY';WRITE(OUT/'FORWARD.json',report)
    print(json.dumps(report,sort_keys=True),flush=True)
    deadline=time.monotonic()+1500
    while not stop and not (OUT/'STOP').exists() and time.monotonic()<deadline:
        assert child.poll() is None,'owned forward ended early';time.sleep(.1)
    assert time.monotonic()<deadline,'forward external lifetime ended'
except BaseException:
    report.update(status='FAIL',failure=traceback.format_exc());raise
finally:
    if child is not None and child.poll() is None:
        child.terminate()
        try:child.wait(timeout=3)
        except subprocess.TimeoutExpired:child.kill();child.wait(timeout=3);report['forced_kill']=True
    if log is not None:log.close()
    after={n:PIN(home/'.ssh'/n) for n in ('config','known_hosts') if (home/'.ssh'/n).exists()}
    report['existing_configuration_after']=after
    report['existing_configuration_unchanged']=before==after
    report['owned_returncode']=None if child is None else child.returncode
    if report['status']!='FAIL':report['status']='FIXTURE_FORWARD_CLOSED' if before==after and not report.get('forced_kill') else 'FAIL'
    report['source_inputs_unchanged']=(PIN(Path(__file__))==report['source_owner'] and PIN(args.mac_fixture_report)==report['mac_fixture_report'] and PIN(config)==report['private_config'] and PIN(known)==report['private_known_hosts'])
    if not report['source_inputs_unchanged']:report['status']='FAIL'
    WRITE(OUT/'FORWARD.json',report)
if report['status']!='FIXTURE_FORWARD_CLOSED':raise SystemExit(1)

