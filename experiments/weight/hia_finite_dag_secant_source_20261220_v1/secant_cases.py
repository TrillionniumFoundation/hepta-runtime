"""Fixed synthetic qualification matrix. Nothing is instantiated on import."""
from secant_codec import make_graph,replace_word
ZERO=0;NEG_ZERO=0x8000000000000000
ONE=0x3ff0000000000000;TWO=0x4000000000000000;THREE=0x4008000000000000
NEG_ONE=0xbff0000000000000;MIN=1;NEG_MIN=0x8000000000000001
MAX=0x7fefffffffffffff;NEG_MAX=0xffefffffffffffff;INF=0x7ff0000000000000
NAN=0x7ff8000000000001
def node(v0=ZERO,v1=ZERO,f0=ZERO,y0=ZERO,yd=ZERO,root=1,edges=()):
    return dict(v0=v0,v1=v1,f0=f0,y0=y0,yd=yd,root=root,edges=list(edges))
def cases():
    out=[];commitments=bytes(range(256))
    def add(name,nodes,passed):
        wire,expected,length=make_graph(nodes,commitments)
        out.append(dict(name=name,wire=wire,expected=expected,output_bytes=length,
                        expected_status=0,expected_pair_pass=passed))
        return wire,expected,length
    base=add("weak_leaf_equal",[node()],True)
    add("strict_leaf_positive",[node(v1=ONE,root=2)],True)
    add("strict_leaf_equal_refused",[node(root=2)],False)
    add("negative_forcing",[node(v1=NEG_ONE)],False)
    add("complete_residual_cancellation",[node(v0=TWO,v1=TWO,f0=ONE,y0=THREE,yd=THREE)],True)
    chain=add("positive_secant_strict_path",
        [node(v1=ONE,yd=ONE,root=2,edges=[(1,ZERO,ONE)]),node(v1=ONE,root=0)],True)
    add("zero_secant_blocks_strict_root",
        [node(root=2,edges=[(1,ZERO,ZERO)]),node(v1=ONE,root=0)],False)
    add("opposite_secant_sign",
        [node(v1=ONE,y0=ONE,root=2,edges=[(1,ONE,ZERO)]),node(v1=ONE,root=0)],False)
    add("zero_denominator_nonzero_numerator",
        [node(v1=ONE,yd=ONE,edges=[(1,ZERO,ONE)]),node(root=0)],False)
    add("signed_zero_child_and_hybrid",
        [node(yd=NEG_ZERO,edges=[(1,ZERO,NEG_ZERO)]),node(v1=NEG_ZERO,root=0)],True)
    add("two_successors_strict",
        [node(v1=THREE,yd=THREE,root=2,edges=[(1,ZERO,ONE),(2,ONE,THREE)]),
         node(v1=ONE,root=0),node(v1=TWO,root=0)],True)
    add("positive_min_subnormal",[node(v1=MIN,root=2)],True)
    add("negative_min_subnormal",[node(v1=NEG_MIN)],False)
    add("four_maximum_magnitude_forcing",
        [node(v0=NEG_MAX,v1=MAX,y0=MAX,yd=NEG_MAX,edges=[(1,MAX,NEG_MAX)]),
         node(v0=MAX,v1=NEG_MAX,root=0)],False)
    add("maxfinite_intermediate_cancellation",
        [node(v0=MAX,v1=MAX,f0=NEG_MAX,y0=MAX,yd=MAX)],True)
    add("no_designated_roots",[node(v1=ONE,root=0)],True)
    add("multiple_weak_roots",[node(v1=MIN),node(),node(v0=NEG_ZERO)],True)
    maximum=[]
    for i in range(4096):
        degree=14 if i==0 else min(4,4095-i)
        maximum.append(node(root=int(i==0),edges=[(j,ZERO,ZERO) for j in range(i+1,i+1+degree)]))
    add("max_n4096_E16384",maximum,True)
    def refuse(name,wire,expected,length,status):
        out.append(dict(name=name,wire=wire,expected=expected,output_bytes=length,
                        expected_status=status,expected_pair_pass=None))
    wire,expected,length=base
    def header_refusal(name,index,value,code):
        changed=replace_word(wire,index*8,value)
        refuse(name,changed,changed[:384],length,code)
    header_refusal("bad_magic",0,0,1)
    header_refusal("unsupported_numeric_mode",8,2,1)
    bad=replace_word(wire,384+7*8,NAN)
    refuse("nonfinite_node",bad,expected,length,4)
    cw,ce,cl=chain
    bad=replace_word(cw,384+96*2+3*8,INF)
    refuse("nonfinite_edge",bad,ce,cl,4)
    header_refusal("excess_state_count",2,4097,2)
    header_refusal("excess_edge_count",3,16385,2)
    refuse("truncated_node",wire[:-1],expected,length,2)
    refuse("short_expected_header",wire,expected[:-1],length,2)
    refuse("wrong_output_extent",wire,expected,length-1,2)
    binding=bytes([expected[0]^1])+expected[1:]
    refuse("independent_header_mismatch",wire,binding,length,3)
    bad=replace_word(cw,384+96*2,0)
    refuse("not_a_strict_DAG",bad,ce,cl,5)
    bad=replace_word(cw,384+96*2+8,1)
    refuse("nonconsecutive_edge_ordinal",bad,ce,cl,5)
    bad=replace_word(cw,384+96*2+16,ONE)
    refuse("broken_raw_hybrid_chain",bad,ce,cl,5)
    changed=replace_word(wire,7*8,0)
    refuse("root_count_mismatch",changed,changed[:384],length,5)
    if len(out)!=32 or len({x["name"] for x in out})!=32:raise AssertionError("closed32 cases")
    if sum(x["name"]=="max_n4096_E16384" for x in out)!=1:raise AssertionError("one maximum graph")
    return out
