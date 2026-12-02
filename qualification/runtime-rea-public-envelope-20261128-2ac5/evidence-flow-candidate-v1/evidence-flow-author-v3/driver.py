from pathlib import Path
import sys,os,json,hashlib,subprocess,time,traceback
os.umask(0o022)
R=Path('/Users/qianqi/work/hia-runtime-rea-elf-20261128-2ac5/source')
P=Path('/Users/qianqi/work/hia-runtime-rea-public-envelope-20261128-2ac5/evidence-flow-author-v3')
H=Path('/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5/pinned-hepta-d3e2')
P.mkdir(mode=0o700,exist_ok=False)
(P/'driver.py').write_text(sys.argv[1]);(P/'submitted-source.py.txt').write_text(sys.argv[2])
old=R/'scripts/rea_elf_evidence_flow_source.py.txt';before=old.read_bytes()
assert before==(P.parent/'evidence-flow-author-v2/submitted-source.py.txt').read_bytes()
(P/'before-source.py.txt').write_bytes(before)
assert before.decode().count('copy_range(o, w,')==4
assert sys.argv[2].startswith(before.decode().replace('copy_range(o, w,','copy_work(o, w,'))
old.write_text(sys.argv[2])
start=time.monotonic();result={'state':'FAIL','whole_runtime_qualified':False,'public_worker_qualified':False,'predecessor_failure':'author v2 rejected readbuf/mutbuf cast; typed explicit mutbuf copy helper only'}
try:
 cmd=[sys.executable,'-B',str(R/'scripts/author_rea_elf_evidence_flow.py'),'--hepta',str(H),'--runtime',str(R),'--output',str(P/'author')]
 p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
 (P/'stdout').write_bytes(p.stdout);(P/'stderr').write_bytes(p.stderr)
 result.update(returncode=p.returncode,elapsed=time.monotonic()-start)
 assert p.returncode==0,p.stderr.decode()
 result['state']='PASS';result['composition']=json.loads((P/'author/composition.json').read_bytes())
 for name in ['rea_elf_evidence_flow.hepta','composition.json']:
  dst=R/'native'/('rea_elf_evidence_flow.composition.json'if name=='composition.json'else name)
  with dst.open('xb')as f:f.write((P/'author'/name).read_bytes())
except BaseException:
 result['traceback']=traceback.format_exc();raise
finally:
 (P/'terminal.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result),flush=True)
