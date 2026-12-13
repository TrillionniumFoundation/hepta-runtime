"""Evaluate a sealed, two-endpoint Q20 calibration law on a new panel without search."""
import sys,json
from pathlib import Path
import numpy as np
from engine import bind,digest,require,choose,L,C,I
from replay16 import panel

def main(root,source,key,lawfile,expected,out):
    call=bind(root)
    law=np.load(lawfile,allow_pickle=False)
    require(law.shape==(2,8) and law.dtype==I and law.min()>=0 and law.max()<=C and
            np.all(law.sum(1)==C),"invalid Q20 weights")
    got=digest((law[1]*L).tobytes())
    require(got==expected,"edited calibration differs from frozen digest")
    with np.load(source,allow_pickle=False)as z:
        replay=panel(call,z,key)
    replay.line(law)
    base=replay.eval(0);edit=replay.eval(L)
    _,behavior,strict=choose(call,[edit])
    summary=dict(panel_digest=digest(source.read_bytes()),weights=got,law_digest=digest(law.tobytes()),
        baseline=base,edited=edit,behavior=bool(behavior[0]),strict=bool(strict[0]))
    with out.open("x")as fp:fp.write(json.dumps(summary,indent=2,sort_keys=True)+"\n")

if __name__=="__main__":
    root,source,key,lawfile,expected,out=sys.argv[1:]
    main(Path(root),Path(source),key,Path(lawfile),expected,Path(out))
