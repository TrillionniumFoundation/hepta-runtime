"""Materialize and freeze one bounded arithmetic source package."""
from pathlib import Path
import ast,hashlib,json,os,resource,shutil,subprocess,sys,time
packet=Path(sys.argv[1]);data=json.loads(packet.read_bytes())
root=Path.home()/'wsp-q48-native-7b12-v1';os.umask(0o077)
if root.exists():raise FileExistsError(str(root))
if shutil.disk_usage(root.parent).free<128*1024**2:raise ValueError('disk reserve')
root.mkdir(mode=0o700)
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def write(name,b):
    with (root/name).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    os.chmod(root/name,0o600)
start=time.process_time()
for name,text in data['files'].items():
    if '/' in name or not name:raise ValueError('flat exact filename')
    if name.endswith('.py'):ast.parse(text,filename=name)
    write(name,text.encode())
write('SOURCE_PACKET_PIN.json',(json.dumps(pin(packet.read_bytes()),sort_keys=True)+'\n').encode())
before=resource.getrusage(resource.RUSAGE_CHILDREN)
proc=subprocess.run([sys.executable,'-B',str(root/'generate_q48.py')],capture_output=True,timeout=10)
write('GENERATOR_STDOUT.log',proc.stdout);write('GENERATOR_STDERR.log',proc.stderr)
if proc.returncode:raise RuntimeError('generator failed')
files={p.name:pin(p.read_bytes()) for p in sorted(root.iterdir()) if p.is_file()}
freeze={'schema':'hepta-q48-source-freeze-v1','request_id':data['request_id'],'files':files,
    'native_or_VM_executions_before_freeze':0}
raw=(json.dumps(freeze,sort_keys=True,indent=2)+'\n').encode();write('SOURCE_FREEZE.json',raw)
fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
try:os.fsync(fd)
finally:os.close(fd)
after=resource.getrusage(resource.RUSAGE_CHILDREN)
receipt={'source_freeze':pin(raw),'files':len(files),'root':str(root),'generator':json.loads(proc.stdout),
    'self_CPU_seconds':time.process_time()-start,
    'generator_child_CPU_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
    'new_native_or_VM_calls':0,'new_model_calls':0}
write('PREPARATION_RECEIPT.json',(json.dumps(receipt,sort_keys=True,indent=2)+'\n').encode())
print(json.dumps(receipt,sort_keys=True),flush=True)
