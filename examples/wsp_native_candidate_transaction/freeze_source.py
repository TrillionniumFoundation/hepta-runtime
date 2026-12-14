"""Seal source/ABI/support and parse syntax only; never import model or native."""
import ast
import json
from pathlib import Path
import contract as c
from integrity import FILES, HERE, sha

def write_new(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with path.open("xb") as f:f.write(raw)
    return {"bytes":len(raw),"sha256":sha(raw)}

def main():
    sources={}
    parsed=[]
    for name in FILES:
        raw=(HERE/name).read_bytes()
        sources[name]=sha(raw)
        if name.endswith((".py",".pseudo")):
            ast.parse(raw,filename=name)
            parsed.append(name)
    for name,digest in c.SUPPORT_PINS.items():
        if sha((HERE.parent/name).read_bytes())!=digest:
            raise ValueError("frozen support source differs: "+name)
    protocol={
        "schema":"wsp-native-offline-transaction-source-v1",
        "stage":"source_frozen_not_built_not_qualified_not_executed",
        "source_sha256":sources,"support_sha256":c.SUPPORT_PINS,
        "compiler_commit":c.COMPILER_COMMIT,"integer_contract":c.HIA_CONSTANTS,
        "foreign_buffer_max_extent":c.FOREIGN_MAX_EXTENT,
        "abi":{"read_only_state_bytes":c.STATE_BYTES,"read_only_event_bytes":c.EVENT_BYTES,
               "output_bytes":c.STATE_BYTES,"entry_buffers":3,
               "all_prechecks_before_write":True},
        "fixed_verification_order":["ARTIFACT_READBACK","COMPLETE_FORWARD","FROZEN_OBJECTIVE"],
        "gate_states":["UNVERIFIED","PASS","FAIL","ERROR"],
        "identity_binding_order":list(c.BINDINGS),
        "global_optimal_planner":False,"production_adoption":False,
        "hash_implementation_in_hia":False,"scientific_proof_truth_in_hia":False,
        "default_scientific_PASS_owner":False,"durable_state_CAS_implemented":False,
        "goal_frozen_before_candidate_outcome":"required external authoritative provenance; kernel locks context at INSPECT",
        "artifact_restore":"native exact parameter inverse plus independent host copy/readback of original whole artifact",
        "preparation_counts":{"build":0,"native_controller":0,"native_patch":0,"model":0,
                              "solver":0,"training":0,"toy":0,"checkpoint_array":0},
        "proposed_build_only":{"shared_build_API_upper_bound":1,
                              "separate_object_build_API_calls":0,
                              "shared_build_internal_object_link":True,
                              "cpu_count":1,"RLIMIT_AS_bytes":1024**3,
                              "RLIMIT_CPU_seconds":120,"outer_wall_seconds":180},
        "execution_request":None,
        "root_review_and_explicit_bound_GO_required_before_build_or_execution":True,
    }
    identity=write_new(HERE/"SOURCE_PROTOCOL.json",protocol)
    receipt={
        "schema":"wsp-native-offline-transaction-preparation-v1",
        "source_protocol":identity,"source_files":len(FILES),
        "syntax_parsed_only":parsed,"support_files_hashed":len(c.SUPPORT_PINS),
        "controller_kernel_model_solver_function_bodies_executed":False,
        "imports":"stdlib + declarative contract + hashing-only integrity",
        "new_toy_or_model_or_solver_or_native_calls":0,
        "new_native_build_calls":0,"checkpoint_arrays_read":0,
        "global_goal_proven":False,"status":"source_sealed_syntax_only",
    }
    out=write_new(HERE/"PREPARATION.json",receipt)
    print(json.dumps({"protocol":identity,"preparation":out,"parsed_source_count":len(parsed),
                      "native_model_solver_toy":0},sort_keys=True))

if __name__=="__main__":main()
