"""Create-only deterministic preparation; no Torch, ELF invocation or remote call."""
import ast
import hashlib
import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = Path("/workspace/scratch/9b72e7570ca3")
NATIVE = BASE / "native_scale"
OLD = NATIVE / "bridge"
BULK = NATIVE / "bulk"
TASK = Path("/home/qian-qi/ndu-portfolio-ca8ebade3ce1-rust/continuation-20261229/execution/9b72-speech-hia-bulk-bridge-20261230-v1")
SCALAR_TASK = TASK.parent / "9b72-speech-hia-native-bridge-20261230-v1"
C_TASK = TASK.parent / "9b72-speech-parameter-stage-c-20261230-v1"


def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()


def create(path,raw):
    if path.exists():
        if path.read_bytes() != raw:
            raise ValueError("different preexisting preparation file: " + path.name)
        return
    temporary = path.with_name(path.name + ".prepare.tmp")
    with temporary.open("xb") as stream:
        if stream.write(raw) != len(raw):
            raise ValueError("short preparation write")
        stream.flush();os.fsync(stream.fileno())
    if temporary.read_bytes() != raw:
        raise ValueError("preparation readback")
    os.link(temporary,path)
    temporary.unlink()
    descriptor = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def main():
    for name in ("bulk_bridge.py","sealed_bulk.py","native_mapping_identity.py"):
        ast.parse((HERE/name).read_bytes())
    copies = {
        "weight_f64_scale_bulk.so":BULK/"build_v2/weight_f64_scale_bulk.so",
        "weight_f64_scale.hepta":NATIVE/"weight_f64_scale.hepta",
        "bulk_function.hepta":BULK/"bulk_function.hepta",
        "combined_source.hepta":BULK/"build_v2/weight_f64_scale_bulk.hepta",
        "BULK_BUILD_RECEIPT.json":BULK/"build_v2/build_receipt.json",
        "BULK_PROTOCOL.json":BULK/"PROTOCOL.declared.public.json",
        "BULK_RESULT.json":BULK/"qualification_v1/RESULT.json",
        "BULK_SAVED_REVIEW.json":BULK/"SAVED_EVIDENCE_REVIEW.json",
        "qualify_bulk.py":BULK/"qualify_bulk.py",
    }
    blobs = {name:path.read_bytes() for name,path in copies.items()}
    assert pin(blobs["BULK_RESULT.json"])["sha256"] == "0b53da12b96c116328931451d305ca50f37f02a796d591534211c302be05af26"
    assert pin(blobs["weight_f64_scale_bulk.so"])["sha256"] == "e9cd0b073c57d8d5635479d394cc09d83c2836041d39ec7f32664aaf9643915b"
    assert pin((HERE/"native_mapping_identity.py").read_bytes())["sha256"] == "e85114ea20081dc97ccca299e80a954c3c2165de63d22b776948a1c4001ff010"
    for name,raw in blobs.items():
        create(HERE/name,raw)
    names = {"bulk_bridge.py","sealed_bulk.py","native_mapping_identity.py",*blobs}
    sources = {name:pin((HERE/name).read_bytes()) for name in sorted(names)}
    references = {
        "original_bridge_source":(OLD/"native_bridge.py",SCALAR_TASK/"native_bridge.py"),
        "stage_A_inputs":(OLD/"STAGE_A_INPUTS.json",SCALAR_TASK/"STAGE_A_INPUTS.json"),
        "stage_C_result":(BASE/"speech_stage_c/RESULT.original.json",C_TASK/"output/RESULT.public.json"),
        "stage_C_protocol":(BASE/"speech_stage_c/PROTOCOL.declared.public.json",C_TASK/"PROTOCOL.declared.public.json"),
        "scalar_result":(OLD/"RESULT.original.json",SCALAR_TASK/"output/RESULT.public.json"),
        "scalar_protocol":(OLD/"PROTOCOL.declared.public.json",SCALAR_TASK/"PROTOCOL.declared.public.json"),
    }
    declared = {name:{"path":str(remote),**pin(local.read_bytes())} for name,(local,remote) in references.items()}
    assert declared["original_bridge_source"]["sha256"] == "34ba8715f5aed23be577f79c8e5f3395f297e112b1a9df8347dda0138b51aa3f"
    assert declared["stage_C_result"]["sha256"] == "99228ee260d9053a4627190ff0458946155fe0b302feec7f9469aa8d5fd817bf"
    assert declared["scalar_result"]["sha256"] == "830efc7bb9fba93ba14fdbf382e9cc29639c4e0167ea1388bdcd194aac48abb3"
    stage_a = json.loads((OLD/"STAGE_A_INPUTS.json").read_bytes())
    protocol = {"schema":"hepta.speech-native-bulk-bridge.protocol.v1",
        "expected_task_directory":str(TASK),"expected_output_directory":str(TASK/"output"),
        "local_inputs":sources,"referenced_inputs":declared,
        "stage_C_private_directory":str(C_TASK/"output/private"),"scalar_private_directory":str(SCALAR_TASK/"output/private"),
        "matrix":{"arms":["original_mean","original_ndu","context_mean","context_ndu"],
            "methods":["direct_B","projected_gradient_512","zero_endpoint"],"checkpoint_loads":4,
            "candidate_files":12,"words_per_candidate":266240,"candidate_bytes":2129920,
            "block_word_intervals":[[0,65536],[65536,131072],[131072,196608],[196608,262144],[262144,266240]],
            "buffer_calls":60,"native_scalar_calls":0,"generated_words":3194880,"durable_call_events":120,
            "source_unchanged_checks":60,"canary_checks":60,"complete_dual_file_comparisons":12,
            "predictor_calls":0,"gradient_calls":0,"weight_edits_to_originals":0},
        "resources":{"cpu_affinity":[0],"cpu_quota_percent":100,"nice":15,"memory_max_bytes":2147483648,
            "internal_deadline_seconds":180,"external_timeout_seconds":210,
            "public_output_cap_bytes":4194304,"private_output_cap_bytes":25559040},
        "loader":"explicit offline sealed memfd adapter plus unchanged exact runtime mapping verifier; keep fd and dlopen alive through all calls",
        "comparison":"actual destination bytes must equal original C and scalar bridge at each block and complete file",
        "source":"actual original CURRENT decoder W and bias; expected references never populate destination",
        "failure_policy":"retain partial data and exact dispatched/returned counts; no automatic scientific retry or new scale",
        "claim_boundaries":{"MCP_contract_modified":False,"production_eligible":False,"all_input_machine_proof":False,
            "new_model_quality_evidence":False,"cross_host_speedup_claimed":False},
        "gate_before_scientific_dispatch":"root reviews exact loader/bridge source and frozen identities"}
    raw_protocol = encode(protocol)
    create(HERE/"PROTOCOL.declared.public.json",raw_protocol)
    request = {"host":"rog","executable":"/usr/bin/taskset","args":["-c","0",stage_a["interpreter"]["venv_executable"],
        "-I","-B",str(TASK/"bulk_bridge.py"),"--protocol",str(TASK/"PROTOCOL.declared.public.json"),
        "--protocol-sha256",pin(raw_protocol)["sha256"],"--output",str(TASK/"output")],
        "cwd":str(TASK),"env":{"CUDA_VISIBLE_DEVICES":"","MKL_NUM_THREADS":"1","NUMEXPR_NUM_THREADS":"1",
        "OMP_NUM_THREADS":"1","OPENBLAS_NUM_THREADS":"1"},"cpu_quota_percent":100,"memory_max_bytes":2147483648,
        "nice":15,"timeout_seconds":210,"idempotency_key":"9b72-speech-hia-bulk-bridge-20261230-v1"}
    ready = {"schema":"hepta.speech-native-bulk-bridge.prepared-dispatch.v1","state":"PREPARED_NOT_EXECUTED",
        "active_local_directory":str(HERE),"protocol_sha256":pin(raw_protocol)["sha256"],"planned_single_request":request,
        "staging_files":[{"file":name,"remote_path":str(TASK/name),**identity} for name,identity in
            {**sources,"PROTOCOL.declared.public.json":pin(raw_protocol)}.items()]}
    create(HERE/"EXECUTION_REQUEST.declared.private.json",encode(ready))
    print(json.dumps({"state":ready["state"],"protocol_sha256":ready["protocol_sha256"],"files":len(ready["staging_files"]),
        "total_staging_bytes":sum(r["bytes"] for r in ready["staging_files"]),"new_native_calls":0},sort_keys=True))


if __name__ == "__main__":
    main()
