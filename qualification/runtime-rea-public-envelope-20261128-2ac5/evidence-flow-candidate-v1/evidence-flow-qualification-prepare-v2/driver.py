from pathlib import Path
import sys,os,json,hashlib,ast
os.umask(0o022)
R=Path('/Users/qianqi/work/hia-runtime-rea-elf-20261128-2ac5/source')
P=Path('/Users/qianqi/work/hia-runtime-rea-public-envelope-20261128-2ac5/evidence-flow-qualification-prepare-v2')
P.mkdir(mode=0o700,exist_ok=False);(P/'driver.py').write_text(sys.argv[1])
p=R/'scripts/qualify_rea_elf_evidence_flow.py';old=p.read_bytes()
assert old==(P.parent/'evidence-flow-qualification-prepare-v1/qualify.py').read_bytes()
(P/'before-qualify.py').write_bytes(old)
ast.parse(sys.argv[2]);p.write_text(sys.argv[2]);(P/'qualify.py').write_bytes(p.read_bytes())
mac=sys.argv[3].replace('__QASHA__',hashlib.sha256(p.read_bytes()).hexdigest())
for name,text in [('mac.py',mac),('remote.py',sys.argv[4])]:
 ast.parse(text);(P/name).write_text(text)
result={'state':'PREPARED_NO_DESKTOP_ACK','preflight_correction':'One unexecuted QA control literal changed from four escaped ASCII bytes to actual 0xa5 sentinel; first preparation retained','files':{q.name:{'bytes':q.stat().st_size,'sha256':hashlib.sha256(q.read_bytes()).hexdigest()}for q in P.iterdir()if q.is_file()},'native_budget':120,'original_observations':200,'original_success':165,'public_qualified':False}
(P/'terminal.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result))
