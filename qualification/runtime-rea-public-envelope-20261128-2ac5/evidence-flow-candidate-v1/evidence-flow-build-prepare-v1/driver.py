from pathlib import Path
import sys,json,hashlib,ast,os
os.umask(0o022)
P=Path('/Users/qianqi/work/hia-runtime-rea-public-envelope-20261128-2ac5/evidence-flow-build-prepare-v1')
P.mkdir(mode=0o700,exist_ok=False)
for name,data in [('driver.py',sys.argv[1]),('mac.py',sys.argv[2]),('remote.py',sys.argv[3])]:
 ast.parse(data);(P/name).write_text(data)
print(json.dumps({'state':'PREPARED_NO_DESKTOP_ACK','files':{p.name:{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}for p in P.iterdir()}}))
