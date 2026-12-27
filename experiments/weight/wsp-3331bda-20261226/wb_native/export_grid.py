from balance import balanced
from audit import json,np,pack,sources,sha
from pathlib import Path
import sys,zlib

CASES=[(217,False),(217,True),(225,True),(230,True)]+[(seed,True) for seed in range(236,244)]


def bundle(root):
    _,env=sources(root)
    parts=[]
    for seed,modify in CASES:
        g=env.generate(seed)
        p,r=g['P'],g['R']
        if modify:
            r=balanced(p,r)
        source=pack(*env.init_network(seed,8,2,4))
        parts.append(source[-512:]+p.astype('<f8').tobytes()+r.astype('<f8').tobytes())
    return b''.join(parts)


if __name__=='__main__':
    assert __debug__
    data=bundle(Path(sys.argv[1]))
    print(sha(data))
    Path(sys.argv[2]).write_bytes(zlib.compress(data,9))
