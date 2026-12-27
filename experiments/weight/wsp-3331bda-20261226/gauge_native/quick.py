"""Minimal public example. Run after build.py all."""
from adapter import Gauge
from struct import pack


def sample(engine):
    a=pack('<6f',1.,0.,-0.,4.,0.,0.)
    b=pack('<4f',8.,1.,0.,0.)
    ans=engine.balance(a,b,2)
    assert ans.k==(1,-1) and engine.restore(a,b,2,ans)==(a,b)
    return ans.k,ans.receipt


if __name__=='__main__':
    print(sample(Gauge()))
