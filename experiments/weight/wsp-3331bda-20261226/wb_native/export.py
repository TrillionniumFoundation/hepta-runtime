"""Pack only the F32 checkpoint words and public transition/reward tables."""
import sys,os,struct,zlib
from pathlib import Path
for key in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS'):
    os.environ[key]='1'
from control import HERE,sha,SEEDS
sys.path.insert(1,str(HERE.parent/'wb_control'))
from run import sources


def build(root):
    _,env=sources(root)
    out=[]
    for seed in SEEDS:
        game=env.generate(seed)
        e,d=env.init_network(seed,8,2,4)
        packet=e.astype('<f4').tobytes()+d.astype('<f4').tobytes()
        packet+=game['P'].astype('<f8').tobytes()+game['R'].astype('<f8').tobytes()
        assert len(packet)==1152
        out.append(packet)
    return b''.join(out)


if __name__=='__main__':
    if not __debug__:
        raise ValueError('enable assertions')
    b=build(Path(sys.argv[1]))
    print(len(b),sha(b))
    Path(sys.argv[2]).write_bytes(zlib.compress(b,9))
