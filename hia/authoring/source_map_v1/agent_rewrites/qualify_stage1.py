# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay the first owned application at its existing VM budget. No changes to upstream readers."""
from pathlib import Path
import sys,subprocess,json,io,hashlib,tarfile
def sha(x):return hashlib.sha256(x).hexdigest()
def require(x,m):
 if not x:raise ValueError(m)
def main(hepta,stage,src,build,out):
 require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,'use -I -B')
 out.mkdir()
 b=(stage/'evidence/public-reproduction-cases.tar.gz').read_bytes()
 require(sha(b)=='95c2b457140122211e606f0707dbac9ff6ab08f3c907a9c9ebc79baf412f3ae4','reference')
 buf=tarfile.open(fileobj=io.BytesIO(b),mode='r:gz')
 rows={t.name:buf.extractfile(t).read()for t in buf if t.isfile()}
 require(len(rows)==898,'archive')
 raw=src.read_bytes()
 result=json.loads(build.read_bytes())
 elf=Path(result['image_path'])
 require(result['source']['sha256']==sha(raw) and result['status']=='PASS' and result['image']['sha256']==sha(elf.read_bytes()),'build')
 require(result['compiler']['sha256']=='6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3','compiler')
 observer=stage/'owned_application_probe.py'
 deps=json.loads((stage/'HEPTA_LEDGER_INPUTS.json').read_bytes())
 require(deps['commit']=='09b54a915d22d268cb8912600b91783923da9c87','machine')
 for n,p in deps['files'].items():require(sha((hepta/n).read_bytes())==p['identity']['sha256'],n)
 sys.path.insert(0,str(hepta))
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_runtime import _Machine,_Owner,_View
 program=assemble_program(raw)
 entry=program.as_dict()['functions'][0]
 def invoke(data,expected,want,code,at=None):
  owners=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b'\xa5'*len(expected))),_Owner(-3,bytearray(b'\x5a'*len(want)))]
  vm=_Machine(program,10000000,128<<20,at,128)
  got=vm.invoke(entry,[_View(x,i!=0) for i,x in enumerate(owners)])
  require(got==[code] and bytes(owners[0].data)==data and bytes(owners[1].data)==expected and bytes(owners[2].data)==want,('VM complete buffers',name,got,code))
  require(not vm.owners and not vm.chains and vm.loans_started==vm.loans_ended,('owned resources',name))
  ledger=vm.report("f0","returned",values=got,external_roots=tuple(owners))
  r=ledger['resources']
  require(r['live_owners']==r['live_local_loans']==0 and r['allocations']==r['frees'],'resource closure')
  if at:require(r['allocation_attempts']==at and r['allocations']==at-1,'fault injection')
  return ledger
 records=[];faults=[]
 names=sorted(n[:-len('request.json')]for n in rows if n.endswith('/request.json') and not n.endswith('/report/request.json'))
 require(len(names)==92,'case set')
 for i,name in enumerate(names):
  outdir=out/('%04d'%i);outdir.mkdir()
  req=json.loads(rows[name+'request.json'])
  data,expected,work=[rows[name+f+'.bin']for f in ['input','output','workspace']]
  witness=json.loads(rows[name+'stdout.log'])
  require(req['source_sha256']==sha(data) and len(expected)==req['capacity'] and len(work)==req['workspace_size']
          and req['image_sha256']==witness['artifact_sha256']=='6241bf3249c2e75138ae0664f45d695fde840371d35d3bcc423c8918ddf58fe6','native witness')
  code=witness['core_u32']
  req.update(source=str(outdir/'input.bin'),output=str(outdir/'output.bin'),workspace=str(outdir/'workspace.bin'),
             image=str(elf),image_sha256=result['image']['sha256'])
  (outdir/'input.bin').write_bytes(data)
  (outdir/'request.json').write_text(json.dumps(req))
  job=subprocess.run([sys.executable,'-I','-B',observer,outdir/'request.json'],capture_output=True,timeout=75)
  require(job.returncode==0 and not job.stderr,(name,job.returncode,job.stderr[-330:]))
  native=json.loads(job.stdout)
  (outdir/'stdout.log').write_bytes(job.stdout)
  require(native['core_u32']==code and native['abi_status']==0 and native['source_unchanged'] and native['status']=='returned'
          and (outdir/'input.bin').read_bytes()==data and (outdir/'output.bin').read_bytes()==expected and (outdir/'workspace.bin').read_bytes()==work,('native bytes',name))
  row=dict(name=name,code=code,input=sha(data),output=sha(expected),workspace=sha(work),native=True,vm=False)
  key=name.removesuffix('stage1/')+'VM.json'
  if key in rows:
   old=json.loads(rows[key]);ledger=invoke(data,expected,work,code)
   (outdir/'VM.json').write_text(json.dumps(ledger,sort_keys=True,indent=2)+'\n')
   row.update(vm=True,steps=ledger['steps'],old_steps=old['steps'],old_status=old['status'],resources=ledger['resources'])
  records.append(row)
  if i%10==0 or 'query-before' in name:print(i,name,row.get('steps'),flush=True)
 mapped=rows['pipeline/0002-mapped-page/stage1/input.bin']
 require(sha(mapped)=='528b9f42e48248758a3fee97114544aafd71e70dd8ae605f6a86327a779f0519','mapped case')
 for at in range(1,21):
  name='refusals/allocation-fail-%02d/'%at
  e,w=[rows[name+f+'.bin']for f in ('output','workspace')]
  require(e==b'\xa5'*8192 and w[256:]==b'\x5a'*8 and w[:8]==b'HSPERR01','refusal')
  ledger=invoke(mapped,e,w,(15<<16)|1,at)
  faults.append(dict(at=at,steps=ledger['steps'],resources=ledger['resources'],workspace=sha(w)))
 completed=[r for r in records if r['vm']]
 recovered=[r for r in completed if r['old_status']=='budget_exceeded']
 require(len(completed)==84 and len(recovered)==1 and recovered[0]['name']=='pipeline/0022-query-before-response-quota/stage1/'
     and recovered[0]['old_steps']==10000001 and not any(r['steps']>10000000 for r in completed),'budget')
 for n,p in deps['files'].items():require(sha((hepta/n).read_bytes())==p['identity']['sha256'],n)
 require(src.read_bytes()==raw and sha(elf.read_bytes())==result['image']['sha256'],'final input drift')
 record=dict(passed=True,phase=1,source=sha(raw),image=sha(elf.read_bytes()),observer=sha(observer.read_bytes()),budget=10000000,
   cases=records,native=92,vm=84,native_only=8,allocation_failures=faults,original_rust_executed=False,production=False)
 (out/'RESULT.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
 print('PASS',len(records),len(completed),len(faults),recovered[0]['steps'])
if __name__=='__main__':main(*[Path(s).resolve()for s in sys.argv[1:]])
