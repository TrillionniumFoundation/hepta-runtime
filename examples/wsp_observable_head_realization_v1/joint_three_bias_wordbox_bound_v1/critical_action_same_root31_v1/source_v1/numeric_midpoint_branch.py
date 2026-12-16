"""Source-only numeric-width splitting of exact finite binary64 word boxes.
No scores, models, data-dependent experiment selection or actual search here.
"""
from wordbox import need,validate_box,from_key,value

STRATEGY_ID="exact-real-width-dyadic-midpoint-with-zero-pair-fallback-v2"

def split_numeric_midpoint(box):
    b=validate_box(box)
    active=[j for j,(lo,hi) in enumerate(b) if lo<hi]
    need(active,"singleton box cannot split")
    widths=[value(from_key(hi))-value(from_key(lo)) for lo,hi in b]
    axis=max(active,key=lambda j:(widths[j],-j))
    lo,hi=b[axis]
    if widths[axis]==0:
        # The only distinct finite binary64 words with equal numeric value.
        need(hi==lo+1 and value(from_key(lo))==0 and value(from_key(hi))==0,
             "only the two signed-zero words have zero numeric width")
        cut=lo
        midpoint=None
    else:
        vlo,vhi=value(from_key(lo)),value(from_key(hi))
        midpoint=(vlo+vhi)/2
        need(vlo<midpoint<vhi,"strict real midpoint")
        left,right=lo,hi
        # First key whose value is > the exact dyadic midpoint.
        while left<right:
            mid=(left+right)//2
            if value(from_key(mid))>midpoint:right=mid
            else:left=mid+1
        cut=left-1
        need(lo<=cut<hi,"nonempty midpoint partition")
        need(value(from_key(cut))<=midpoint and
             value(from_key(cut+1))>midpoint,"floor cut on the ordered word grid")
    lower,upper=list(b),list(b)
    lower[axis]=(lo,cut);upper[axis]=(cut+1,hi)
    return {"strategy":STRATEGY_ID,"axis":axis,"cut":cut,
            "left":tuple(lower),"right":tuple(upper),
            "numeric_width":widths[axis],"exact_midpoint":midpoint}
