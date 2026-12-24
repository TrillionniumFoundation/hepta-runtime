"""Validate exact Hepta optimized static A64 artifacts beside Runtime ordinary offline source; no native execution."""
from pathlib import Path
import sys,subprocess,json,hashlib,struct
hepta,runtime,pack=map(Path,sys.argv[1:4]);m=json.loads((pack/'MANIFEST.json').read_text())
def git(r,*a):return subprocess.check_output(['git','-C',str(r),*a])
def sha(x):return hashlib.sha256(x).hexdigest()
assert git(hepta,'rev-parse',m['exact_hepta_commit']+'^{tree}').decode().strip()==m['exact_hepta_tree']
assert git(runtime,'rev-parse',m['exact_runtime_parent']+'^{tree}').decode().strip()==m['exact_runtime_parent_tree']
for path,v in m['files'].items():
 raw=(pack/path).read_bytes();assert sha(raw)==v['sha256'] and len(raw)==v['bytes']
 assert raw==git(hepta,'show',m['exact_hepta_commit']+':'+v['hepta_path'])
assert (pack/'original.hepta').read_bytes()==git(runtime,'show',m['exact_runtime_parent']+':experiments/hia-agent-contextual-profile-policy-1938-20261224/profile_policy.hepta')
raw=(pack/'evidence/rank-leaf-static.o').read_bytes()
assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',raw,16)==(1,183)
shoff=struct.unpack_from('<Q',raw,40)[0];ent,num,sti=struct.unpack_from('<HHH',raw,58);assert ent==64 and shoff+num*ent<=len(raw) and 0<sti<num
secs=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+i*ent) for i in range(num)]
def data(i):
 x=secs[i];assert x[4]+x[5]<=len(raw);return raw[x[4]:x[4]+x[5]]
def st(o):a=data(sti);return a[o:a.index(0,o)].decode()
names=[st(x[0]) for x in secs];ti=names.index('.text');assert len(data(ti))==128 and secs[ti][2]&4 and not secs[ti][2]&1
assert all(s[5]==0 for s in secs if s[1] in (4,9)) and len(raw)==816
out={'schema':'hepta.runtime.detached-agent-optimized-a64-ranker-check.v1','exact_immutable_hepta_artifacts':len(m['files']),'actual_original_source_byte_match':True,'actual_static_elf_bytes':len(raw),'actual_static_text_bytes':len(data(ti)),'actual_relocations':0,'actual_static_elf_sha256':sha(raw),'actual_static_text_sha256':sha(data(ti)),'specific_hepta_source_vm_and_proof_receipts_retained':True,'target_executed':False,'runtime_service_qualified':False,'ordinary_dispatch_changed':False}
(pack/'CHECK_SUMMARY.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(out)
