from pathlib import Path
import hashlib,json,subprocess,shutil,time,traceback,sys
task=Path('/home/qian-qi/work/wsp-fit53-reference-owner-20261204-v1');old=task/'source';new=task/'source-v2';start=time.monotonic()
def sha(b):return hashlib.sha256(b).hexdigest()
def inv(p):return {str(f.relative_to(p)):{'bytes':f.stat().st_size,'sha256':sha(f.read_bytes())} for f in sorted(p.rglob('*')) if f.is_file()}
r={'schema':'hepta.fit53-reference-owner-stage.v6','status':'RUNNING','scientific_reader_unchanged':True}
try:
 before=json.loads((task/'SOURCE_MANIFEST_V1.json').read_text());assert inv(old)==before;assert new.exists()
 assert json.loads((task/'BUILD_V5.json').read_text())['status']=='FAIL'
 assert not (task/'SOURCE_MANIFEST_V2.json').exists()
 replacements={'policy.rs':'9fdba2ae656d260c903926d2a4834a9700df6782cb3c0a77cdfb11c488125302','policy_reference_replay.rs':'5840897a8c90bb12582c157f5c1d73376e803d0a1b0cef5848cbcd893543dc0d'}
 for name,pin in replacements.items():
  b=(task/(name+'.lint-v2')).read_bytes();assert sha(b)==pin
  assert (new/'src/mcp/weight_semantic'/name).read_bytes()==b
 cmd=['/home/qian-qi/.cargo/bin/cargo','+1.95.0','fmt','--all']
 p=subprocess.run(cmd,cwd=new,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
 (task/'stage-v6-format.stdout').write_bytes(p.stdout);(task/'stage-v6-format.stderr').write_bytes(p.stderr)
 r['format']={'command':cmd,'exit_code':p.returncode,'stderr':p.stderr.decode()};assert p.returncode==0
 after=inv(new);changed={p:{'before':before.get(p),'after':after.get(p)} for p in sorted(set(before)|set(after)) if before.get(p)!=after.get(p)}
 assert set(changed)=={'src/mcp/weight_semantic/'+n for n in replacements}
 raw=(json.dumps(after,sort_keys=True,indent=2)+'\n').encode();(task/'SOURCE_MANIFEST_V2.json').write_bytes(raw)
 r.update(status='PASS',source_manifest_sha256=sha(raw),source_file_count=len(after),changed=changed,original_frozen_source_unchanged=inv(old)==before)
except BaseException as e:r.update(status='FAIL',error=repr(e),traceback=traceback.format_exc())
r['wall_seconds']=time.monotonic()-start
(task/'STAGE_V6.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r));sys.exit(0 if r['status']=='PASS' else 1)
