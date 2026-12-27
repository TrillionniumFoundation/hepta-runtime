"""Optional independent continuation error budgets in raw S^2 score units."""
from fractions import Fraction
from stop_head import TERMINAL,UNIT,scale


def protected(decision, mask, total_q_errors):
    """Conservative post-filter using only the HIA minimum gap, not a new solve."""
    if type(mask) is not int or not (0<=mask<=63 and mask & TERMINAL==TERMINAL):
        raise ValueError('mask')
    if len(total_q_errors)!=3 or any(type(x) not in (int,Fraction) or x<0 for x in total_q_errors):
        raise ValueError('three nonnegative rational errors in raw units')
    extra=[0]+[max(0,x-Fraction(1,2)) for x in total_q_errors]+[0,0]
    a=decision['action']
    if type(a) is not int or a not in range(6) or not mask&(1<<a):
        raise ValueError('action')
    b=decision['worst_gap4']
    if type(b) is not int:
        raise ValueError('gap')
    if not decision['robust']:
        return False
    for j in range(6):
        if a!=j and mask&(1<<j):
            gap=b-4*(extra[a]+extra[j])
            if gap<0 or (gap==0 and b>0 and j<a):
                return False
    return True


def relative(absolute_q, cost, eta, call=Fraction(1,100)):
    """First subtract the unrounded STOP with its call cost, then quantize once."""
    if any(type(x) not in (int,Fraction) for x in (absolute_q,cost,eta,call)):
        raise TypeError('exact rational inputs')
    if not 0<=cost<=2 or not -1<=eta<=3 or call<0:
        raise ValueError('domain')
    return scale(absolute_q + cost + 5*max(0,cost-eta) + call,UNIT)
