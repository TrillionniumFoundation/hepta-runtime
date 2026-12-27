"""Closed-form proposal plus the unchanged native HIA endpoint certificate."""
from math import isqrt
from mixture import D,U,Direction,Planner,limits,require


def propose(direction,room=None,minimum=None):
    require(type(direction) is Direction,"direction required")
    room,minimum=limits(room,minimum)
    a,b,m,x,y=direction._polynomial
    if not a:
        return D
    cap=(U-minimum)*y//x
    if room is not None and cap:
        if room==0:
            return 0
        if room*m<(a*D+b)*D:
            cap=min(cap,(isqrt(b*b+4*a*m*room)-b)//(2*a))
    return min(D,cap)


class EndpointPlanner(Planner):
    """Same public behavior. HIA never searches when proposals are supplied."""
    def inspect(self,requests,proposed=None,deep=False):
        if proposed is None:
            requests=list(requests)
            proposed=[propose(*row) for row in requests]
        values=super().inspect(requests,proposed=proposed,deep=deep)
        require(all(calls==0 and k==v for (k,_,calls,_),v in zip(values,proposed,strict=True)),
                'unexpected search or substitution')
        return values
