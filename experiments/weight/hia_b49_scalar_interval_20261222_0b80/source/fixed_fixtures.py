"""Fixed synthetic descriptions; source only, no calls at module load."""
from independent_reference import input_wire

Z=0; NZ=1<<63; ONE=0x3ff0000000000000; QUARTER=0x3fd0000000000000
MAX=0x7fefffffffffffff; MIN=1


def cases():
    values=[]
    def good(name,rows):
        values.append(dict(name=name,kind='synthetic',input=input_wire(rows),output_bytes=64+32*len(rows)))
    def row(mask,t,q1=Z,q2=Z,q3=Z,q0=Z):return (mask,t,q0,q1,q2,q3)
    good('signed_zero_fixed_point',[row(63,0,NZ,Z,NZ,NZ)])
    good('zero_terminal4_strict',[row(63,4)])
    good('zero_terminal5_strict',[row(63,5)])
    good('quarter_earliest_fixed_tie',[row(63,1,QUARTER,QUARTER)])
    good('quarter_later_fixed_loses',[row(63,2,QUARTER,QUARTER)])
    good('unit_terminal4_empty',[row(63,4,ONE)])
    good('unit_terminal5_empty',[row(63,5,ONE)])
    good('maxfinite_fixed_full_domain',[row(63,1,MAX)])
    good('maxfinite_terminal_outside_bound',[row(63,4,MAX)])
    good('negative_maxfinite_one_terminal',[row(18,4,MAX|NZ)])
    good('minimum_subnormal_closed_interval',[row(63,1,MIN)])
    good('minimum_subnormal_strict_upper',[row(63,4,MIN)])
    good('negative_subnormal_strict_lower',[row(34,5,MIN|NZ)])
    good('only_terminal4',[row(16,4)])
    good('only_terminal5',[row(32,5)])
    good('terminal_tie4_closed',[row(48,4,NZ,Z,NZ,NZ)])
    good('terminal_tie5_open',[row(48,5,NZ,Z,NZ,NZ)])
    good('valid_mixed_first_empty',[row(63,0),row(63,1,ONE),row(63,2,ONE,ONE),
                                   row(63,3,Z,Z,QUARTER),row(63,4),row(63,5)])
    base=input_wire([row(63,0)])
    def bad(name,wire,out=96):
        values.append(dict(name=name,kind='synthetic',input=wire,output_bytes=out))
    bad('short_header',base[:63])
    bad('bad_magic',input_wire([row(63,0)],overrides={0:0}))
    bad('zero_count',input_wire([],overrides={2:0,3:0}),64)
    bad('oversize_count',input_wire([],overrides={2:21418,3:21418}),64)
    bad('count_identity_mismatch',input_wire([row(63,0)],overrides={3:2}))
    bad('wrong_stride',input_wire([row(63,0)],overrides={4:40}))
    bad('nonzero_reserved',input_wire([row(63,0)],overrides={7:1}))
    bad('short_body',base[:-1])
    bad('wrong_output_extent',base,95)
    bad('zero_legal_mask',input_wire([row(0,0)]))
    bad('out_of_domain_mask',input_wire([row(64,0)]))
    bad('out_of_domain_teacher',input_wire([row(63,6)]))
    bad('illegal_teacher',input_wire([row(1,4)]))
    bad('positive_infinity',input_wire([row(63,0,0x7ff0000000000000)]))
    bad('negative_infinity',input_wire([row(63,0,Z,Z,0xfff0000000000000)]))
    bad('quiet_nan',input_wire([row(63,0,Z,0x7ff8000000000001)]))
    bad('signalling_nan',input_wire([row(63,0,q0=0x7ff0000000000001)]))
    bad('later_nonzero_stop_no_partial_writes',input_wire([row(63,0),row(63,4),row(63,5,q0=MIN)]),160)
    if len(values)!=36:raise ValueError('fixed thirty-six synthetic cases')
    return values
