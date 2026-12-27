"""Two-layer example. Only little-endian FP32 bit buffers and the standard library."""
from struct import pack
from guard import Guard,Pair,Rejected


def demo(g):
    old_a=pack('<4f',1.,-2.,3.,4.)
    new_a=pack('<4f',4.,-8.,1.5,2.)
    old_b=pack('<2f',3.,-2.)
    new_b=pack('<2f',.75,-4.)
    graph=(Pair(old_a,new_a,(2,-1)),Pair(old_b,new_b,(0,)))
    panel=pack('<4f',.25,.5,1.,-.25)
    active=g.profile(panel,2)
    proof=g.certify(graph,active,independent=True)
    g.verify(proof,graph,panel,independent=True)
    # Once model and proof are bound, new inputs need only the membership gate.
    g.contains(pack('<2f',-.5,.25),proof.inputs)
    try:
        g.contains(pack('<2f',.125,.25),proof.inputs)
    except Rejected as ex:
        if ex.reason!='not_member':
            raise
    else:
        raise AssertionError('unexpected approval')
    return proof


if __name__=='__main__':
    print(demo(Guard()))
