"""Export a fixed 30 x 30 positional slice from pinned upstream weights."""
import sys,zlib,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).resolve()/'looped'))
from geometry import source,variant,np

def encoded(t):
    words=np.stack([t['emb.row'],t['emb.col']]).astype('<f4').view('<u4')
    assert (words%65536==0).all() and words.shape==(2,128,35)
    return (words>>16).astype('<u2').tobytes()
if __name__=='__main__':
    _,grid=source(Path(sys.argv[2]).resolve())
    for k in ['bf16','shift']:
        b=encoded(variant(grid.load(),k))
        print(k,hashlib.sha256(b).hexdigest())
        if k=='bf16':
            Path(sys.argv[3]).write_bytes(zlib.compress(b,9))
