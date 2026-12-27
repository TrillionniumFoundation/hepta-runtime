"""Pack only public F32 feature encoders and initial decoders."""
import os,sys,zlib,hashlib
from pathlib import Path
for key in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS'):
    os.environ[key]='1'
HERE=Path(__file__).resolve().parent
sys.path.insert(1,str(HERE.parent/'wb_control'))
from run import sources,REV,FILES


def build(root):
    model,_=sources(root)
    chunks=[]
    for seed in range(244,260):
        rec=model.generate(8,seed)
        chunks.extend(rec[k].astype('<f4').tobytes() for k in ('enc','dec'))
    return b''.join(chunks)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    packet=build(Path(sys.argv[1]))
    print(len(packet),hashlib.sha256(packet).hexdigest())
    Path(sys.argv[2]).write_bytes(zlib.compress(packet,9))
