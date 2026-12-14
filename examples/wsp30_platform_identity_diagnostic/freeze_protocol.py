"""Freeze a separate observation-only platform diagnostic; no model execution."""
from pathlib import Path
import argparse
import copy
import datetime
import hashlib
import json

HERE=Path(__file__).resolve().parent
CODE=("run_diagnostic.py","profile_runtime.py","freeze_protocol.py","fetch_source_bundle.py")
def sha(raw):return hashlib.sha256(raw).hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,default=HERE/"PROTOCOL_FROZEN.json")
    args=p.parse_args()
    previous_path=HERE.with_name("wsp28_native_affine_margin")/"INTEGRATION_PROTOCOL_FROZEN.json"
    previous_raw=previous_path.read_bytes();previous=json.loads(previous_raw)
    if sha(previous_raw)!="21035769491d0ef7ad8c9710abd98f1056c4a6c2f0c8752ab0af5dde66ecd80f":
        raise ValueError("frozen WSP28 integration identity differs")
    belief_raw=(HERE.with_name("wsp29_belief_separability")/"PROTOCOL_FROZEN.json").read_bytes()
    if sha(belief_raw)!="b962296a2cb3b0c337c99af122d5c314b5c86b77506194ded947bad69e21ea92":
        raise ValueError("frozen WSP29 identity differs")
    source={name:sha((HERE/name).read_bytes()) for name in CODE}
    if source["fetch_source_bundle.py"]!="fe700d2a7ff713123c216dd9a125deb33105e58709807d0a03318eccf550e1e6":
        raise ValueError("original public fetcher differs")
    worlds=[{key:copy.deepcopy(row[key]) for key in
        ("world_id","states","features_sha256","fixed_target_action_sha256","known_graph_sha256")}
        for row in previous["oldguard_identity"]]
    protocol=dict(schema="wsp30-frozen-platform-identity-diagnostic-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        source_sha256=source,wsp28_integration_protocol_sha256=sha(previous_raw),
        wsp29_protocol_sha256=sha(belief_raw),
        source_binding=copy.deepcopy(previous["source_binding"]),
        baseline_canonical_sha256=previous["baseline_canonical_sha256"],
        world_ids=previous["world_ids"],world_identity=worlds,
        python_major_minor=[3,12],numpy="2.3.5",scipy="1.17.0",
        required_cpu_affinity_count=1,
        scientific_question="which original target/H/graph/root/state/mask identities match on this platform",
        trigger="reported first WSP28 prepare failure: fixed action/feature identity differs; native=0,LP=0",
        trigger_is_root_report_not_a_rerun_by_this_package=True,
        original_prepare_world_calls_per_world=1,original_prepare_world_call_budget=2,
        original_assertions_preserved=True,source_rewrites=False,numpy_monkeypatches=False,
        observation_method="only original prepare_world return values; no extra forward, alternative reduction, or changed arithmetic",
        no_reconstruction_retry=True,no_solver=True,no_native_call=True,
        no_candidate_or_parameter_edit=True,no_new_belief_lp=True,
        no_expected_hash_replacement=True,no_tolerance_relaxation=True,
        no_relabeling_of_original_failure_as_success=True,
        identities_checked_separately=["world","state_count","root_state","state_order",
            "action_map","masks_as_action_map","fixed_target","H","learned_graph","independent_graph"],
        error_metrics="retain original same-platform actual-vs-checked score difference/action mismatch and probability row-sum error",
        cross_platform_error_rule="no reference arrays supplied: absolute/relative/ULP error unavailable; SHA differences have no magnitude",
        private_snapshots="H,base scores,actions,masks,posterior,terminal rewards,normalized graphs and original public/state metadata",
        public_outputs="aggregate counts, all observed and expected hashes, match flags, original scalar error metrics and runtime identity",
        runtime_queries=["np.show_runtime","np.show_config(mode='dicts')",
            "scipy.show_config(mode='dicts')","np.lib.introspect.opt_func_info",
            "threadpoolctl.threadpool_info if already installed","platform.libc_ver",
            "os.confstr(CS_GNU_LIBC_VERSION)","loaded numerical/libc/libm libraries from /proc/self/maps",
            "CPU vendor/model/flags from /proc/cpuinfo"],
        runtime_settings_changed=False,environment_variable_inventory=False,
        credential_inputs=False,missing_profile_api="record unavailable; no installation/fallback library",
        private_output_allowlist=["WORLD_0.npz","WORLD_1.npz","GRAPH_0.json.gz","GRAPH_1.json.gz",
            "RUNTIME_PROFILE.json","SNAPSHOT_MANIFEST.json"],
        no_actual_scientific_execution_before_freeze=True,
        validation_scope="source inspection and syntax only; no model/LP/native qualification rerun",
        later_platform_comparison_requires_provenance_bound_reference_arrays=True,
        later_frozen_input_change_requires_separate_protocol=True,
        native_correctness_or_belief_reachability_result=False)
    with args.output.open("x") as f:json.dump(protocol,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
    print(json.dumps(dict(status="frozen",protocol_sha256=sha(args.output.read_bytes()),
        scientific_source_count=len(source),actual_prepare_calls=0)))

if __name__=="__main__":main()

