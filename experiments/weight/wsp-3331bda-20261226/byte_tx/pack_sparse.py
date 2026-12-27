"""Minimize (inverse journal bytes, declared bytes, global spans)."""
from edit import PAGE,Span,layout,require
import re

RUN=re.compile(rb'[^\x00]+')


def minimal(parent,candidate):
    h,tensors=layout(parent)
    require(type(candidate) is bytes and len(candidate)==len(parent) and
            parent[:h]==candidate[:h],'layout mismatch')
    actions=[]
    for a,b,_ in tensors:
        begin=end=None
        lo=a
        while lo<b:
            hi=min(b,(lo//PAGE+1)*PAGE)
            p,q=parent[lo:hi],candidate[lo:hi]
            if p!=q:
                mask=(int.from_bytes(p,'little')^int.from_bytes(q,'little')).to_bytes(len(p),'little')
                for run in RUN.finditer(mask):
                    left=lo+run.start()
                    if begin is None:
                        begin=left
                    elif left>end and (left//PAGE!=(end-1)//PAGE or left-end>=4):
                        actions.append(Span(begin,parent[begin:end],candidate[begin:end]))
                        begin=left
                    end=lo+run.end()
            lo=hi
        if begin is not None:
            actions.append(Span(begin,parent[begin:end],candidate[begin:end]))
    return tuple(actions)
