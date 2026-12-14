"""Freeze the integer domain, code and old input identities before execution."""
from __future__ import annotations
import argparse
import datetime
import gzip
import json
from pathlib import Path

from api import sha
from contract import HIA_CONSTANTS

HERE=Path(__file__).resolve().parent


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-root",required=True,type=Path)
    parser.add_argument("--target",required=True,type=Path)
    args=parser.parse_args()
    root=args.audit_root.resolve(strict=True)
    output=HERE/"PROTOCOL_FROZEN.json"
    if output.exists():raise ValueError("preserve the existing protocol; do not refreeze in place")
    first=json.loads((root/"fresh_law_audit/PROTOCOL_FROZEN.json").read_bytes())
    old=json.loads((root/"robust_law_followup/PROTOCOL_FROZEN.json").read_bytes())
    results=json.loads((root/"robust_law_followup/RESULTS.json").read_bytes())
    required=["fresh_law_audit/PROTOCOL_FROZEN.json","fresh_law_audit/FRESH_SCHEDULES.json",
        "fresh_law_audit/run_audit.py","fresh_law_audit/worlds/iid_0.json","fresh_law_audit/worlds/ood_0.json",
        "fresh_law_audit/private/direct_ridge_checkpoint.json.gz",
        "robust_law_followup/PROTOCOL_FROZEN.json","robust_law_followup/RESULTS.json",
        "robust_law_followup/run_followup.py","robust_law_followup/vendor/robust_policy_guard.py",
        "fit53_historical/value_edit/inputs/fit_53_A.json.gz"]
    for name,digest in first["source_sha256"].items():
        full="fit53_historical/value_edit/"+name
        if sha((root/full).read_bytes())!=digest:raise ValueError("historical source changed: "+name)
        required.append(full)
    for path in sorted((root/"robust_law_followup/certificates").glob("*.json.gz")):
        required.append(str(path.relative_to(root)))
    bindings={name:sha((root/name).read_bytes()) for name in sorted(set(required))}
    if bindings["robust_law_followup/vendor/robust_policy_guard.py"]!=old["guard_source_sha256"]:
        raise ValueError("original Fraction guard source changed")
    baseline=gzip.decompress((root/"fit53_historical/value_edit/inputs/fit_53_A.json.gz").read_bytes())
    direct=gzip.decompress((root/"fresh_law_audit/private/direct_ridge_checkpoint.json.gz").read_bytes())
    if sha(baseline)!=old["A_checkpoint_sha256"] or sha(direct)!=old["direct_checkpoint_sha256"]:
        raise ValueError("old checkpoint identity changed")
    code=["contract.py","api.py","reference.py","build.py","bellman_row.pseudo","bellman_row.hepta",
          "qualify.py","run_old1004.py","freeze_protocol.py"]
    build=json.loads((args.target/"build.json").read_bytes())
    if build["source_sha256"]!=sha((HERE/"bellman_row.hepta").read_bytes()):
        raise ValueError("build source differs")
    protocol=dict(schema="wsp21-bounded-integer-bellman-row-protocol-v1",
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        registration="Local create-only engineering protocol before any native qualification or old1004 row execution",
        integer_contract=HIA_CONSTANTS,
        arithmetic=dict(probability_grid="2^-30",value_grid="2^-24",maximum_outcomes=16,
            source_reward_interval="[-16,16]",source_child_value_interval="[-16,16]",source_fee_interval="[0,16]",
            source_baseline_upper_interval="[-48,32]",source_margin_interval="[0,16]",
            probability_enclosure="floor lower and ceil upper; original continuous simplex is contained; no point rounding or normalization",
            coefficient_enclosure="lower child minus upper fee; upper child minus lower fee",
            exact_lp="Integral box-simplex vertices with total mass2^30; exact bounded integer waterfill",
            native_ops="u64 comparisons/add/sub/multiply/divide and byte I/O; no floating-point approximation",
            regular_objective_bound="3*2^58 < 2^60",independent_defensive_accumulation_bound="16*3*2^58=3*2^62 < 2^64",
            invalid_domain="Fail closed before any output write; no clipping or silent wrap/truncation",
            terminal_row="zero outcomes, immediate reward interval only"),
        per_row_error_bound=dict(terminal="each endpoint widening <1/D",nonterminal="each endpoint widening <=4/D+48*n/P",
            maximum_nonterminal="2^-20 at n=16",advantage_additional_loss="row lower widening +1/D for baseline-upper rounding",
            margin_rounding="ceil margin; less than1/D additional threshold, no newly accepted original failure",
            not_claimed="No recursive whole-DAG error bound or unknown-environment containment"),
        qualification=dict(seed=2026121421,random_rows=128,explicit_boundary_rows=8,
            reference="Independent Fraction sort-and-fill plus full vertex enumeration for every valid row with1<=n<=5",
            valid_result_requirement="Exact equality of integer numerators, dyadic bounds, advantage and decision",
            acceptance_requirement="No false acceptances relative to original Fraction row; extra conservative rejections retained",
            refusals="Extent/version/count/range/order/simplex and uint64-max coefficient guards; all input/output bytes preserved"),
        old_data=dict(world_ids=[w["world_id"] for w in results["worlds"]],unique_states=1004,
            intervals=["fixed_learned_interval","oracle_envelope"],proposals=old["proposals"],margin=old["acceptance"]["margin"],
            expected_groups=8,expected_native_row_calls=4016,files_sha256=bindings,
            baseline_raw_sha256=sha(baseline),direct_checkpoint_sha256=sha(direct),
            reconstruction="Exact source graph/action/certificate hashes must match. Host checks cached baseline Bellman recurrences and original candidate row endpoints.",
            no_retuning="Keep fixed grid, bounds, every original world/interval/proposal and all conservative rejections. A mismatch blocks the report.",
            exclusions=["No new holdout schedule","No new proposal or weight edit","No live data or production I/O",
                        "No new model utility comparison","No global NDU optimization claim"]),
        source_sha256={name:sha((HERE/name).read_bytes()) for name in code},
        build_receipt_sha256=sha((args.target/"build.json").read_bytes()),
        native_image_sha256=build["build"]["artifact_sha256"],
        publication="Code, proof, hashes, domain and aggregate validation only; actual row packets retained privately outside repository",
        host_responsibility="Source/provenance, exact Fraction outward enclosure, DAG validation, baseline value proof, action identity and orchestration")
    with output.open("x") as stream:json.dump(protocol,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps(dict(protocol_sha256=sha(output.read_bytes()),source_files=len(code),old_input_files=len(bindings),native_image_sha256=protocol["native_image_sha256"]),sort_keys=True))


if __name__=="__main__":main()
