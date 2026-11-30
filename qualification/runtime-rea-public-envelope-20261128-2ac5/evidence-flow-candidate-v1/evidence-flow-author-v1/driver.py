from pathlib import Path
import sys,os,json,hashlib,subprocess,time,traceback
os.umask(0o022)
R=Path('/Users/qianqi/work/hia-runtime-rea-elf-20261128-2ac5/source')
P=Path('/Users/qianqi/work/hia-runtime-rea-public-envelope-20261128-2ac5/evidence-flow-author-v1')
H=Path('/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5/pinned-hepta-d3e2')
P.mkdir(mode=0o700,exist_ok=False)
(P/'driver.py').write_text(sys.argv[1]);(P/'submitted-source.py.txt').write_text(sys.argv[2]);(P/'submitted-author.py').write_text(sys.argv[3])
assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=R,text=True).strip()=='b9a307d561764aae88fb3cd5c6152a8d382010b4'
start=time.monotonic();result={'state':'FAIL','whole_runtime_qualified':False,'public_worker_qualified':False}
try:
 for name,body in [('rea_elf_evidence_flow_source.py.txt',sys.argv[2]),('author_rea_elf_evidence_flow.py',sys.argv[3])]:
  p=R/'scripts'/name
  with p.open('x')as f:f.write(body)
  assert (p.stat().st_mode&0o777)==0o644
 cmd=[sys.executable,'-B',str(R/'scripts/author_rea_elf_evidence_flow.py'),'--hepta',str(H),'--runtime',str(R),'--output',str(P/'author')]
 p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
 (P/'stdout').write_bytes(p.stdout);(P/'stderr').write_bytes(p.stderr)
 result.update(returncode=p.returncode,elapsed=time.monotonic()-start)
 assert p.returncode==0,p.stderr.decode()
 result['state']='PASS';result['composition']=json.loads((P/'author/composition.json').read_bytes())
except BaseException:
 result['traceback']=traceback.format_exc();raise
finally:
 (P/'terminal.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result),flush=True)
