"""Link against this checkout's built library; do not load a pre-existing service."""
from pathlib import Path
import subprocess as sp,sys
d=Path(sys.argv[1]).resolve()
libs=Path(sys.argv[2]).resolve()
root=Path(__file__).resolve().parent
deps=d/'deps'
anyhow=sorted(deps.glob('libanyhow-*.rlib'))
if len(anyhow)!=1:raise SystemExit('provide a clean Cargo target with one anyhow rlib')
for n,b in [('price_preview','preview'),('wsp15_merge','merge')]:
    sp.run(['rustc','--edition','2021','--cfg','runtime_host','-C','debuginfo=0','--extern',
            'hepta_runtime='+str(d/'libhepta_runtime.rlib'),'--extern','anyhow='+str(anyhow[0]),
            '-L','dependency='+str(deps),'-L','native='+str(libs),str(root/(n+'.rs')),'-o',str(libs/b)],check=True)
