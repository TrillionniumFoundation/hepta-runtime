"""SOURCE_ONLY complete HIA program generator; source_text is not called."""
from reused_scalar_helpers import bit_length
from generate_limb_helpers import bitlen_function, compare, subtract
from generate_inverse_helpers import copy_magnitude, add_magnitude, decode_magnitude
from generate_midpoint_cut import signed_difference, midpoint_cut
from generate_rank_aggregate import validate_record, allowed_interval, absorb, rank_aggregate

def source_text():
    functions = [
        bit_length(), bitlen_function("ip26_bitlen_work","w","mutbuf"),
        compare(), subtract(), copy_magnitude(), add_magnitude(), decode_magnitude(),
        signed_difference(), midpoint_cut(), validate_record(), allowed_interval(),
        absorb(), rank_aggregate(),
    ]
    return "hia-asm.v1 hepta.hia.program.v9 wsp_midpoint_rank_v1\n" + \
        "\n".join(f.render() for f in functions) + "\n"
