from pathlib import Path
import hashlib,json,os,subprocess,sys
ROOT,SOURCE,DEC,SIZE,OUT=map(Path,sys.argv[1:6]);ROOT=ROOT.resolve();usr=ROOT/'usr';cross=usr/'aarch64-linux-gnu';lib=cross/'lib';gcc=usr/'bin/aarch64-linux-gnu-gcc-14'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
pins={gcc:'fb743ca27a77466c91da66047eec879a615993feaabd860aaf3750e7b222b131',usr/'bin/aarch64-linux-gnu-ld.bfd':'bdb57a3334f460af5921b65de134f128642325a2087ff716dafd0adbfcc0778a',lib/'libc.a':'804402064b0766d3e379796ab1539081267fab63673f3585c21427a67867c812',usr/'lib/gcc-cross/aarch64-linux-gnu/14/libgcc.a':'60dbf748e1c310aa50300a33f30bf4ee070061071aee74a52cf115a7b8765e50'}
assert all(sha(p)==v for p,v in pins.items())
assert sha(DEC)=='56a82e190301536d55bcd6908cc7d1d5613520171930c73f5c9b97bd45eb7372' and sha(SIZE)=='79b86e9b24da82800d5d5edd45575e07d011b45355a513f9f580ddf5834df3b2'
env=dict(os.environ,LD_LIBRARY_PATH=str(usr/'lib/x86_64-linux-gnu'))
cmd=[str(gcc),'--sysroot='+str(ROOT),'-B',str(cross/'bin')+'/','-B',str(usr/'lib/gcc-cross/aarch64-linux-gnu/14')+'/','-isystem',str(cross/'include'),'-L',str(lib),'-O2','-static','-Wall','-Wextra','-Werror','-Wl,-z,noexecstack,--no-relax',str(SOURCE),str(DEC),str(SIZE),'-o',str(OUT)]
r=subprocess.run(cmd,env=env,capture_output=True,check=True,timeout=30);assert not r.stdout and not r.stderr
print(json.dumps({'observer_sha256':sha(OUT),'source_sha256':sha(SOURCE),'decoder_object_sha256':sha(DEC),'size_object_sha256':sha(SIZE),'tool_pins':{str(p.relative_to(ROOT)):v for p,v in pins.items()}},sort_keys=True))
