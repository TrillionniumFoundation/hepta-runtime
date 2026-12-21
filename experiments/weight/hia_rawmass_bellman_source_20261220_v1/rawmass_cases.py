"""36 frozen synthetic cases for the new raw-mass primitive; not instantiated.

20 valid-input semantic cases and16 preflight refusals. No saved checkpoint,
world law, original Fraction value, candidate search or policy DP is read here.
"""
from rawmass_layout import *
from rawmass_codec import encode, replace_word

Z=0
NZ=1<<63
ONE=0x3ff0000000000000
TWO=0x4000000000000000
NEG_ONE=0xbff0000000000000
NEG_TWO=0xc000000000000000
MAX=0x7fefffffffffffff
NEG_MAX=0xffefffffffffffff
MIN=1
FIXED_COMMITMENTS=tuple(bytes([i])*32 for i in range(1,9))

def terminal_node(value,reward=None,tick=0,start=0,action=0):
    return (value,value if reward is None else reward,action,1<<action,tick,start,0,0)

def two_nodes(w,child,mass=ONE,fee=Z,mode=MODE_LOWER):
    nodes=[(w,0,1,2,0,0,1,0),terminal_node(child,tick=1,start=1)]
    return encode(nodes,[(mass,fee,1)],mode,FIXED_COMMITMENTS)

def cases():
    result=[]
    def add(name,wire,code=0,all_pass=None,expected=None,out_len=None):
        n=int.from_bytes(wire[24:32],'little')
        # Refusal cases with an excessive header n explicitly pass a bounded
        # original output size. No allocation is based on the rejected value.
        if out_len is None:out_len=output_bytes(n)
        result.append(dict(name=name,wire=wire,expected=wire[:HEADER_BYTES] if expected is None else expected,
                           out_len=out_len,expected_code=code,expected_all_pass=all_pass))
    def leaf(name,w,r,mode,passed):
        add(name,encode([terminal_node(w,r)],[],mode,FIXED_COMMITMENTS),all_pass=passed)
    leaf('lower_terminal_zero',Z,Z,MODE_LOWER,True)
    leaf('lower_terminal_strict',Z,ONE,MODE_LOWER,True)
    leaf('lower_terminal_false',ONE,Z,MODE_LOWER,False)
    leaf('upper_terminal_strict',ONE,Z,MODE_UPPER,True)
    leaf('upper_terminal_false',Z,ONE,MODE_UPPER,False)
    leaf('signed_zero_terminal',NZ,Z,MODE_LOWER,True)
    leaf('minimum_subnormal_terminal',Z,MIN,MODE_LOWER,True)
    add('negative_potential_and_child',two_nodes(NEG_TWO,NEG_ONE,0x3fd3333333333333),all_pass=True)
    add('negative_potential_fee_cancellation',two_nodes(NEG_ONE,Z,ONE,ONE),all_pass=True)
    add('lower_continuation_false',two_nodes(ONE,Z),all_pass=False)
    add('upper_continuation_true',two_nodes(ONE,Z,mode=MODE_UPPER),all_pass=True)
    add('minimum_product_grid_bit',two_nodes(Z,MIN,MIN),all_pass=True)
    full=(1<<52)-1
    a=(32<<52)|full
    b=(33<<52)|full
    nodes=[(Z,Z,1,2,0,0,2,0),terminal_node(b,tick=1,start=2),terminal_node(b,tick=1,start=2)]
    add('product_shift63_and64_with_carries',encode(nodes,[(a,Z,1),(b,Z,2)],MODE_LOWER,FIXED_COMMITMENTS),all_pass=True)
    add('maximum_finite_product',two_nodes(Z,MAX,MAX),all_pass=True)
    add('maximum_exact_product_cancellation',two_nodes(Z,MAX,MAX,MAX),all_pass=True)
    add('maximum_negative_three_term_expression',two_nodes(NEG_MAX,NEG_MAX,MAX,MAX),all_pass=False)
    nodes=[(MAX,Z,1,2,0,0,64,0),terminal_node(NEG_MAX,tick=1,start=64)]
    add('degree64_all_negative_products',encode(nodes,[(MAX,MAX,1)]*64,MODE_UPPER,FIXED_COMMITMENTS),all_pass=True)
    nodes=[(Z,Z,1,2,0,0,1,0),(ONE,Z,1,2,1,1,1,0),terminal_node(ONE,tick=2,start=2)]
    add('three_node_full_dag',encode(nodes,[(ONE,Z,1),(ONE,Z,2)],MODE_LOWER,FIXED_COMMITMENTS),all_pass=True)
    nodes=[(0x3ff8000000000000,Z,1,2,0,0,2,0),terminal_node(TWO,tick=1,start=2),terminal_node(TWO,tick=1,start=2)]
    add('distinct_per_edge_fees',encode(nodes,[(ONE,Z,1),(ONE,TWO,2)],MODE_LOWER,FIXED_COMMITMENTS),all_pass=False)
    nodes=[(Z,Z,1,2,0,64*i,64,0) for i in range(256)]
    nodes += [terminal_node(Z,tick=1,start=MAX_EDGES) for _ in range(MAX_N-256)]
    add('maximum_nodes_and_edges',encode(nodes,[(ONE,Z,256)]*MAX_EDGES,MODE_LOWER,FIXED_COMMITMENTS),all_pass=True)
    base=two_nodes(Z,Z)
    out=output_bytes(2)
    add('bad_magic',replace_word(base,0,0),1,out_len=out)
    add('unsupported_direction',replace_word(base,16,0),1,out_len=out)
    add('excess_nodes',replace_word(base,24,MAX_N+1),2,out_len=out)
    add('excess_edges',replace_word(base,32,MAX_EDGES+1),2,out_len=out)
    add('truncated_wire',base[:-1],2,out_len=out)
    expected=bytearray(base[:HEADER_BYTES]);expected[128]^=1
    add('expected_commitment_mismatch',base,3,expected=bytes(expected),out_len=out)
    add('short_output',base,2,out_len=out-8)
    add('nonfinite_potential',replace_word(base,HEADER_BYTES,0x7ff8000000000001),4,out_len=out)
    ebase=HEADER_BYTES+NODE_BYTES*2
    add('negative_raw_mass',replace_word(base,ebase,NEG_ONE),4,out_len=out)
    add('negative_fee',replace_word(base,ebase+8,NEG_ONE),4,out_len=out)
    add('zero_total_mass',replace_word(base,ebase,Z),5,out_len=out)
    add('non_dag_child',replace_word(base,ebase+16,0),5,out_len=out)
    add('illegal_fixed_action',replace_word(base,HEADER_BYTES+24,1),5,out_len=out)
    add('broken_csr_prefix',replace_word(base,HEADER_BYTES+40,1),5,out_len=out)
    add('wrong_successor_clock',replace_word(base,HEADER_BYTES+NODE_BYTES+32,2),5,out_len=out)
    add('continuation_has_reward',replace_word(base,HEADER_BYTES+8,ONE),5,out_len=out)
    if len(result)!=36:raise ValueError('fixed36 cases')
    return result
