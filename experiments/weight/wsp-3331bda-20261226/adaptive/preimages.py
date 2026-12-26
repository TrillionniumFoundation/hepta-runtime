"""Enumerate *witnesses*, not necessarily all preimages, of rounded injection."""
from trial import *
import math

def witnesses(path,results):
    clean,x,mask=fixture(path)
    reports=[]
    for row in results['cases']:
        entry=row['arms']['new']
        if not entry.get('approved') or not entry['correct'] or entry['exact']:
            continue
        q,[(key,j,step)]=damage(clean,row['i'])
        loc=OFFSET[key]+j
        original=clean[loc]
        observed=q[loc]
        back=observed+step/GRID
        assert back!=original
        assert (back-step/GRID)==observed
        choices=[]
        ref=observe(clean,x)
        for u in sorted({original,back,math.nextafter(back,-math.inf),math.nextafter(back,math.inf)}):
            if u-step/GRID!=observed:
                continue
            alternate=list(clean)
            alternate[loc]=u
            outputs=observe(alternate,x)
            diff=sum(cast(a,'f')!=cast(b,'f') or cast(a,'e')!=cast(b,'e') or pick(a,c)!=pick(b,c)
                 for a,b,c in zip(ref,outputs,mask,strict=True))
            if not diff:
                choices.append(u)
        assert back in choices and original in choices
        reports.append(dict(i=row['i'],distinct_witnesses=len(choices),absolute=abs(original-back),
                  original_ulp=abs(bits(original)-bits(back))))
    return dict(fixture=PIN,rows=128,examples=reports)
if __name__=='__main__':
    print(json.dumps(witnesses(Path(sys.argv[1]),json.load(open(sys.argv[2]))),indent=2))
