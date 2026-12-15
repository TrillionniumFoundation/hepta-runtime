"""Verify the immutable failed worker and original parent/pair ownership."""
from pathlib import Path
from common import Refusal,identity,parse,regular_bytes,sha

SLOT="pair_v1/private/workers/direct_lp"
LP_MEMBERS={"EXEC_INTENT.json","INPUT.packet.zip","REQUEST.json","SUPERVISOR.json",
 "out/ENVIRONMENT.json","out/FAILURE.json","out/LEDGER.jsonl","out/MARGINALS.f64",
 "out/RAW_DELTA.f64","out/STARTED.json","stderr.log","stdout.log"}

def read_bound(path,pin,counters):
    counters["original_file_reads_started"]+=1
    raw=regular_bytes(Path(path).absolute(),8*1024*1024,pin["sha256"])
    if identity(raw)!=pin:raise Refusal("original file byte identity")
    counters["original_file_reads_completed"]+=1
    counters["original_bytes_read"]+=len(raw)
    if counters["original_bytes_read"]>8*1024*1024:raise Refusal("original evidence read budget")
    return raw

def load(base,protocol,counters):
    base=Path(base).absolute();cache={}
    for relative,pin in protocol["original_files"].items():
        if Path(relative).is_absolute() or ".." in Path(relative).parts:raise Refusal("original relative path")
        cache[relative]=read_bound(base/relative,pin,counters)
    seals=parse(cache[SLOT+"/OUTPUT_SEAL.json"])
    if set(seals)!=LP_MEMBERS:raise Refusal("original LP opaque member set")
    current=set()
    for path in (base/SLOT).rglob("*"):
        if path.is_symlink():raise Refusal("original slot symlink")
        if path.is_file():current.add(path.relative_to(base/SLOT).as_posix())
        if len(current)>32:raise Refusal("original slot extent")
    if current!=LP_MEMBERS|{"OUTPUT_SEAL.json"}:
        raise Refusal("original failed slot changed or gained COMPLETE/RESULT")
    counters["original_slot_directory_lists"]+=1
    for name,pin in seals.items():
        cache[SLOT+"/"+name]=read_bound(base/SLOT/name,pin,counters)
    request=parse(cache[SLOT+"/REQUEST.json"]);supervisor=parse(cache[SLOT+"/SUPERVISOR.json"])
    started=parse(cache[SLOT+"/out/STARTED.json"]);failure=parse(cache[SLOT+"/out/FAILURE.json"])
    intent=parse(cache[SLOT+"/EXEC_INTENT.json"])
    rows=[parse(line) for line in cache[SLOT+"/out/LEDGER.jsonl"].splitlines()]
    if ([x["sequence"] for x in rows]!=list(range(4))
        or [x["stage"] for x in rows]!=["worker_started","LP_intent","LP_return","worker_complete"]
        or rows[0]["arm"]!="direct_lp" or rows[1]["LP_call_upper_bound"]!=1
        or rows[2]["solver_status"]!=0):
        raise Refusal("single original LP event sequence")
    expected_counts={"LP_calls_started":1,"LP_calls_completed":1,"LP_numeric_residual_matvecs":1,"packet_loads":1}
    zero=("projected_runs_started","projected_runs_completed","gradient_steps_started","gradient_steps_completed",
          "model_forwards","DP_calls","native_calls","build_calls","candidate_files_started","candidate_files_completed")
    if (failure["status"]!="WORKER_FAILED_NO_RETRY" or failure["exception"]!="TypeError"
        or failure["message"]!="Object of type bool is not JSON serializable"
        or rows[3]["counters"]!=failure["counters"] or rows[2]["counters"]!=failure["counters"]
        or any(failure["counters"].get(k)!=v for k,v in expected_counts.items())
        or any(failure["counters"].get(k)!=0 for k in zero)):
        raise Refusal("specific post-science serialization failure")
    if (supervisor["arm"]!="direct_lp" or supervisor["process_started"]is not True
        or supervisor["reaped"]is not True or supervisor["return_code"]!=1
        or supervisor["timed_out"]is not False or supervisor["accepted_as_timely_process_return"]is not False
        or supervisor["possible_LP_calls_upper"]!=1 or supervisor["possible_projected_steps_upper"]!=0
        or supervisor["wait_return_observed_within_acceptance_deadline"]is not True
        or supervisor["request"]!=identity(cache[SLOT+"/REQUEST.json"])
        or supervisor["packet"]!=identity(cache[SLOT+"/INPUT.packet.zip"])):
        raise Refusal("failed but reaped original supervisor")
    if (intent["max_LP_calls"]!=1 or intent["max_projected_steps"]!=0 or intent["no_retry"]is not True
        or intent["acceptance_wall_seconds"]!=85 or intent["worker_outer_wall_seconds"]!=90):
        raise Refusal("original fixed execution bounds")
    if (request["schema"]!="fair-margin-worker-request-v1" or request["arm"]!="direct_lp"
        or request["source_seal_sha256"]!=protocol["original_source_seal_sha256"]
        or request["protocol_sha256"]!=protocol["original_protocol_sha256"]
        or request["packet_sha256"]!=sha(cache[SLOT+"/INPUT.packet.zip"])
        or started["arm"]!="direct_lp" or started["request_sha256"]!=sha(cache[SLOT+"/REQUEST.json"])
        or started["source_seal_sha256"]!=protocol["original_source_seal_sha256"]):
        raise Refusal("original worker/source/packet identity")
    run=parse(cache["RUN_BINDING.json"]);pb=parse(cache["prepared_v1/INPUT_BINDING.json"])
    pr=parse(cache["prepared_v1/PREPARATION_RECEIPT.json"]);pm=parse(cache["prepared_v1/MANIFEST.json"])
    pc=parse(cache["prepared_v1/COMPLETE.json"]);pair=parse(cache["pair_v1/public/RESULTS.json"])
    done=parse(cache["pair_v1/public/COMPLETE.json"]);manifest=parse(cache["pair_v1/public/MANIFEST.json"])
    if (run["source_seal_sha256"]!=protocol["original_source_seal_sha256"]
        or run["protocol_sha256"]!=protocol["original_protocol_sha256"]
        or run["environment"]!=request["environment"]
        or run["packet_sha256"]!=request["packet_sha256"]
        or run["input_binding_sha256"]!=sha(cache["prepared_v1/INPUT_BINDING.json"])
        or run["parent_carrier_sha256"]!=sha(cache["prepared_v1/PARENT_CANONICAL.json"])):
        raise Refusal("original parent request")
    if (pb["schema"]!="fair-margin-input-binding-v1" or pb["status"]!="INPUTS_BOUND_OPTIMIZERS_NOT_RUN"
        or pb["source_seal_sha256"]!=protocol["original_source_seal_sha256"]
        or pb["protocol_sha256"]!=protocol["original_protocol_sha256"]
        or pb["files"]["COMMON_PACKET.zip"]!=identity(cache[SLOT+"/INPUT.packet.zip"])
        or pb["files"]["PARENT_CANONICAL.json"]!=identity(cache["prepared_v1/PARENT_CANONICAL.json"])
        or pc["input_binding"]!=identity(cache["prepared_v1/INPUT_BINDING.json"])
        or pc["receipt"]!=identity(cache["prepared_v1/PREPARATION_RECEIPT.json"])
        or pc["manifest"]!=identity(cache["prepared_v1/MANIFEST.json"])
        or pr["input_binding"]!=identity(cache["prepared_v1/INPUT_BINDING.json"])
        or pm["files"]["INPUT_BINDING.json"]!=identity(cache["prepared_v1/INPUT_BINDING.json"])
        or pm["files"]["PARENT_CANONICAL.json"]!=identity(cache["prepared_v1/PARENT_CANONICAL.json"])):
        raise Refusal("prepared parent ownership chain")
    if (pair["status"]!="OPTIMIZER_OBSERVATIONS_ONLY"
        or pair["source_seal_sha256"]!=protocol["original_source_seal_sha256"]
        or pair["run_binding_sha256"]!=sha(cache["RUN_BINDING.json"])
        or pair["packet_sha256"]!=request["packet_sha256"]
        or done["results"]!=identity(cache["pair_v1/public/RESULTS.json"])
        or done["manifest"]!=identity(cache["pair_v1/public/MANIFEST.json"])
        or pair["arms"]["direct_lp"]["worker_status"]!="NO_TIMELY_COMPLETE_WORKER_RESULT"
        or pair["arms"]["direct_lp"]["recommendation_available"]is not False
        or pair["arms"]["direct_lp"]["candidate"]is not None
        or pair["model_quality_acceptance"]is not False):
        raise Refusal("original pair must remain a failed LP observation")
    for name,pin in seals.items():
        if manifest["files"]["private/workers/direct_lp/"+name]!=pin:
            raise Refusal("pair/LP member linkage")
    if manifest["files"]["private/workers/direct_lp/OUTPUT_SEAL.json"]!=identity(cache[SLOT+"/OUTPUT_SEAL.json"]):
        raise Refusal("pair/LP output seal linkage")
    if cache[SLOT+"/out/ENVIRONMENT.json"]!=cache["pair_v1/public/OPTIMIZER_ENVIRONMENT.json"]:
        raise Refusal("original LP and parent fingerprint differ")
    pg=pair["arms"]["projected_supergradient"]["candidate"]
    if (pg is None or pg["candidate_gzip"]!=protocol["original_PG"]["gzip"]
        or pg["candidate_canonical"]!=protocol["original_PG"]["canonical"]
        or manifest["files"]["private/projected_supergradient_CANDIDATE.json.gz"]!=protocol["original_PG"]["gzip"]):
        raise Refusal("unchanged original PG identity")
    audit={"original_worker_success":False,"original_worker_failure":failure,
        "original_supervisor":supervisor,"original_LP_return_status_observed":0,
        "original_LP_calls_observed":1,"original_output_seal":identity(cache[SLOT+"/OUTPUT_SEAL.json"]),
        "original_pair_results":identity(cache["pair_v1/public/RESULTS.json"]),
        "original_PG_identity":protocol["original_PG"],
        "worker_complete_ledger_event_is_not_successful_RESULT_or_COMPLETE":True,
        "trust":"Fixed original source and retained execution records are trusted owner evidence; original process is not replayed.",
        "old_files_written":False}
    return cache,audit,pair
