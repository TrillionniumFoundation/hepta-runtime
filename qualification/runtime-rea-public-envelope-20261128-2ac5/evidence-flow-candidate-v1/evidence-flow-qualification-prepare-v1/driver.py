from pathlib import Path
import sys,os,json,hashlib,ast
os.umask(0o022)
R=Path('/Users/qianqi/work/hia-runtime-rea-elf-20261128-2ac5/source')
P=Path('/Users/qianqi/work/hia-runtime-rea-public-envelope-20261128-2ac5/evidence-flow-qualification-prepare-v1')
P.mkdir(mode=0o700,exist_ok=False);(P/'driver.py').write_text(sys.argv[1]);ast.parse(sys.argv[2])
p=R/'scripts/qualify_rea_elf_evidence_flow.py'
with p.open('x')as f:f.write(sys.argv[2])
(P/'qualify.py').write_text(sys.argv[2])
for name in ['hia_full_frame_capture.py','hia_full_frame_capture_groups.py']:
 (P/name).write_bytes((R/'scripts'/name).read_bytes())
assert hashlib.sha256((P/'hia_full_frame_capture_groups.py').read_bytes()).hexdigest()=='ccf240ac8e705ea12f06d78370575ba6c633b4ce7dbcb5c2d5fd6d2b0d037287'
result={'state':'PREPARED_NO_DESKTOP_ACK','files':{p.name:{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}for p in P.iterdir()if p.is_file()},'native_budget':120,'original_observations':200,'original_success':165,'public_qualified':False}
(P/'terminal.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result))
