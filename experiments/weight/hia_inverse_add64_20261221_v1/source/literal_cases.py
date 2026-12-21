"""SOURCE_ONLY fixed new inverse-add cases. No fixture/reference call at import.

The first16 q results are predetermined literal IEEE64 words. Remaining accepted
cases require the independent rank reference. Old H26/52/9093 are not called.
"""

# (name, t raw binary64, c raw binary64, predetermined q or None)
ACCEPTED = (
    ('plus_zero_plus_zero',0,0,0),
    ('minus_zero_minus_zero',0x8000000000000000,0x8000000000000000,0),
    ('plus_zero_minus_zero',0,0x8000000000000000,0),
    ('minus_zero_plus_zero',0x8000000000000000,0,0),
    ('minsub_positive',1,0,1),
    ('minsub_negative',0x8000000000000001,0,0x8000000000000001),
    ('even_sub_positive',2,0,2),
    ('even_sub_negative',0x8000000000000002,0,0x8000000000000002),
    ('zero_minus_posminsub',0,1,0x8000000000000001),
    ('zero_minus_negminsub',0,0x8000000000000001,1),
    ('odd_sub_cancellation_positive',1,1,0),
    ('odd_sub_cancellation_negative',0x8000000000000001,0x8000000000000001,0),
    ('one_identity',0x3ff0000000000000,0,0x3ff0000000000000),
    ('one_cancellation',0x3ff0000000000000,0x3ff0000000000000,0xbc90000000000000),
    ('one_successor_odd_cancellation',0x3ff0000000000001,0x3ff0000000000000,0x3ca0000000000001),
    ('negative_one_cancellation',0xbff0000000000000,0xbff0000000000000,0xbca0000000000000),
    ('minnormal_positive',0x0010000000000000,0,None),
    ('minnormal_negative',0x8010000000000000,0,None),
    ('largest_subnormal_positive',0x000fffffffffffff,0,None),
    ('largest_subnormal_negative',0x800fffffffffffff,0,None),
    ('power_left_positive',0x3fefffffffffffff,0x3ff0000000000000,None),
    ('power_right_negative',0xbfefffffffffffff,0xbff0000000000000,None),
    ('power_left_negative',0xbff0000000000001,0xbff0000000000000,None),
    ('tiny_against_one',1,0x3ff0000000000000,None),
    ('neg_tiny_against_neg_one',0x8000000000000001,0xbff0000000000000,None),
    ('max_input_predecessor_positive',0x5fafffffffffffff,0x5fafffffffffffff,None),
    ('max_input_predecessor_negative',0xdfafffffffffffff,0xdfafffffffffffff,None),
    ('max_opposite_signs_positive',0x5fafffffffffffff,0xdfafffffffffffff,None),
    ('max_opposite_signs_negative',0xdfafffffffffffff,0x5fafffffffffffff,None),
    ('high_sticky_tail',0x5fa8000000000001,1,None),
    ('low_sticky_tail',1,0xdfa8000000000001,None),
    ('middle_limb_carry',0x43f0000000000001,0xc3f0000000000000,None),
)

# Concrete single mutations relative to the accepted one_identity wire.
# Length cases choose exactly the listed active lengths, preserving all canaries.
REJECTED = (
    ('input_short','input_bytes',63,1),
    ('input_long','input_bytes',65,1),
    ('output_short','output_bytes',63,1),
    ('work_short','work_bytes',831,1),
    ('magic','u64_at_0',0,2),
    ('version','u64_at_8',2,2),
    ('declared_length','u64_at_16',65,2),
    ('reserved40','u64_at_40',1,2),
    ('reserved48','u64_at_48',1,2),
    ('reserved56','u64_at_56',1,2),
    ('threshold_positive_bound','u64_at_24',0x5fb0000000000000,3),
    ('threshold_negative_bound','u64_at_24',0xdfb0000000000000,3),
    ('threshold_qnan','u64_at_24',0x7ff8000000000001,3),
    ('constant_positive_bound','u64_at_32',0x5fb0000000000000,4),
    ('constant_negative_infinity','u64_at_32',0xfff0000000000000,4),
    ('constant_qnan','u64_at_32',0xfff8000000000001,4),
)
