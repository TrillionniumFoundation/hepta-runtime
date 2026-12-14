"""Create-only kernel protocol before first native qualification."""
import argparse
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import contract as c

HERE=Path(__file__).resolve().parent
FILES=("contract.py","api.py","reference.py","build.py","affine_margin.pseudo",
       "affine_margin.hepta","qualify.py","freeze_protocol.py")
COMPILER="4eb5d1242f49745f5bceb2134e2db5f189952478"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",required=True,type=Path)
    args=parser.parse_args()
    out=HERE/"PROTOCOL_FROZEN.json"
    if out.exists():raise ValueError("kernel protocol already exists")
    target=args.target.resolve(strict=True)
    raw=(target/"build.json").read_bytes();receipt=json.loads(raw)
    if receipt["compiler_commit"]!=COMPILER:raise ValueError("compiler identity differs")
    if receipt["source_sha256"]!=sha((HERE/"affine_margin.hepta").read_bytes()):
        raise ValueError("generated HIA source differs from build")
    if receipt["integer_contract"]!=c.HIA_CONSTANTS:raise ValueError("integer contract differs")
    if receipt["build"]["foreign_buffer_exports"]!=[[receipt["entry"],c.MAX_INPUT_BYTES]]:
        raise ValueError("native wrapper extent does not cover the complete declared packet")
    if receipt["build"]["artifact_sha256"]!=sha((target/"affine_margin.so").read_bytes()):
        raise ValueError("native image differs")
    if not receipt["build"]["claims"]["direct_machine_code"] or receipt["build"]["claims"]["fallback_used"]:
        raise ValueError("direct HIA emission required")
    protocol=dict(schema="wsp28-frozen-native-affine-margin-kernel-v1",
        compiler_commit=COMPILER,source_sha256={n:sha((HERE/n).read_bytes()) for n in FILES},
        build_receipt_sha256=sha(raw),native_image_sha256=receipt["build"]["artifact_sha256"],
        integer_contract=c.HIA_CONSTANTS,foreign_buffer_max_extent=c.MAX_INPUT_BYTES,
        input=dict(header="u64 magic,n; i64 rhs_lower,rhs_upper,ceil_margin; u64 reserved=0",
            records="i64 coefficient_lower,coefficient_upper,delta_lower,delta_upper",
            coefficient_and_delta_scale=c.COEFFICIENT_SCALE,rhs_and_margin_scale=c.MARGIN_SCALE,
            coefficient_domain="[-1,1]",delta_domain="[-1/16,1/16]",
            rhs_and_margin_domain="[-16,16]",term_count="[0,147]",arbitrary_width_intervals_allowed=True),
        output=dict(bytes=24,layout="i64 lower_Q58,upper_Q58; u64 accepted",
            accepted="lower_Q58 >= upward-rounded requested margin_Q58",
            native_refusal_output_unchanged=True),
        arithmetic=dict(representation="signed two's-complement words, explicitly ordered with signed_less",
            operations="u64 modular add/sub/mul; each interpreted signed mathematical value stays strictly inside int64 extent",
            product_absolute_bound=1<<54,sum_absolute_bound=147*(1<<54),
            result_absolute_bound=c.RESULT_BOUND,no_floating_point_operations=True,
            point_encoding_width_bound_exact=str(F(147*17,16*c.COEFFICIENT_SCALE)+F(1,c.MARGIN_SCALE)),
            width_bound_applies_only_to_minimal_outward_point_encoding=True),
        qualification=dict(seed=20261214,point_rows=32,interval_rows=16,
            hand_rows=13,global_vertex_max_terms=4,real_checkpoint_reads=0,
            real_model_forward_calls=0,real_lp_calls=0,prior_softfloat_qualification_repeated=False),
        abi=dict(valid_live_correctly_sized_allocations_required=True,
            no_concurrent_input_mutation=True,native_nonempty_mutable_alias_refusal=True,
            arbitrary_pointer_provenance_proved=False),
        full_forward_native=False,lp_solver_native=False,global_optimality=False,
        actual_checkpoint_integration_in_this_protocol=False,production_adoption=False)
    with out.open("x") as f:json.dump(protocol,f,indent=2,sort_keys=True);f.write("\n")
    evidence=HERE/"evidence/build.json"
    with evidence.open("xb") as f:f.write(raw)
    print(json.dumps(dict(protocol_sha256=sha(out.read_bytes()),build_receipt_sha256=sha(raw),
        native_image_sha256=protocol["native_image_sha256"],source_files=len(FILES))))

if __name__=="__main__":main()

