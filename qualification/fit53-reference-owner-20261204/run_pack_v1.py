from pathlib import Path
import json,hashlib,tarfile,io,gzip,stat,sys
task=Path('/home/qian-qi/work/wsp-fit53-reference-owner-20261204-v1')
def sha(b):return hashlib.sha256(b).hexdigest()
assert json.loads((task/'STDIO_EXECUTION_V1.json').read_text())['status']=='PASS'
entries={}
for rootname in ['stdio-v1']:
 root=task/rootname
 for p in sorted(root.rglob('*')):
  st=p.lstat();assert not stat.S_ISLNK(st.st_mode)
  if stat.S_ISDIR(st.st_mode):continue
  assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=4*1024**2
  entries[str(p.relative_to(task))]=p.read_bytes()
for n in ['BUILD_V1.json','BUILD_V2.json','BUILD_V3.json','BUILD_V4.json','BUILD_V5.json','BUILD_V6.json','BUILD_V7.json','STAGE_V1.json','STAGE_V2.json','STAGE_V3.json','STAGE_V4.json','STAGE_V5.json','STAGE_V6.json','SOURCE_MANIFEST_V1.json','SOURCE_MANIFEST_V2.json','STDIO_PLAN_V1.json','STDIO_EXECUTION_V1.json','stdio-v1.stdout','stdio-v1.stderr','stage-v5-format.stdout','stage-v5-format.stderr','stage-v6-format.stdout','stage-v6-format.stderr','clippy-nodefault-v5.stderr','nextest-nodefault-v4.stderr','nextest-nodefault-v5.stderr','nextest-nodefault-v7.stderr','clippy-nodefault-v7.stderr','clippy-allfeatures-v7.stderr','build-cli-v7.stderr','nextest-version-v7.stdout','toolchain-v7.stdout']:
 entries[n]=(task/n).read_bytes()
reference=Path('/home/qian-qi/work/wsp-fit53-fixed-reference-20261204-v1')
for n in ['trained_q_trained_b.json','compiled_q_compiled_b.json','derived_q_trained_b.json','world_0000_PUBLIC.json','world_0032_PUBLIC.json']:
 entries['reference/inputs/'+n]=(reference/'inputs'/n).read_bytes()
entries['reference/actual-v1/RESULT.json']=(reference/'actual-v1/RESULT.json').read_bytes()
q='qualification/fit53-fixed-reference-20261204/ENVIRONMENT_REFERENCE.json'
entries['reference/'+q]=(reference/q).read_bytes()
fresh=Path('/home/qian-qi/work/wsp-fit53-new-schedules-20261204-v1/draw_once/evaluation')
for n in ['batch_00_compiled_q_compiled_b.request.json','batch_00_compiled_q_compiled_b.response.json']:
 entries['sealed-first-pair/'+n]=(fresh/n).read_bytes()
manifest={'schema':'hepta.fit53-reference-owner-evidence-files.v1','scientific_inputs_are_public_benchmark_only':True,'files':[{'path':n,'bytes':len(b),'sha256':sha(b)} for n,b in sorted(entries.items())]}
raw=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode();entries['MANIFEST.json']=raw
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w') as t:
 for n,b in sorted(entries.items()):
  info=tarfile.TarInfo(n);info.size=len(b);info.mode=0o600;info.mtime=0;t.addfile(info,io.BytesIO(b))
packed=gzip.compress(buf.getvalue(),mtime=0);out=task/'owner-evidence-v1.tar.gz'
with out.open('xb') as f:f.write(packed)
r={'schema':'hepta.fit53-reference-owner-evidence-package.v1','path':str(out),'bytes':len(packed),'sha256':sha(packed),'manifest_sha256':sha(raw),'entry_count':len(entries),'uncompressed_member_bytes':sum(len(b) for b in entries.values())}
(task/'EVIDENCE_PACKAGE_V1.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r))
