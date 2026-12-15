"""Read completed workers only after both outputs have been opaquely sealed."""
from pathlib import Path
from common import Refusal, identity, parse, regular_bytes, sha
from exact import unpack_words

def read_completed(slot_record, packet_sha256, source_seal_sha256):
    slot=Path(slot_record["slot"])
    supervisor=slot_record["supervisor"]
    if not supervisor["accepted_as_timely_process_return"]:
        return {"status":"NO_TIMELY_COMPLETE_WORKER_RESULT",
                "source":"Supervisor only; no late/partial recommendation accepted.",
                "observed_counters":None,"possible_LP_calls_upper":supervisor["possible_LP_calls_upper"],
                "possible_projected_steps_upper":supervisor["possible_projected_steps_upper"]}
    sealed_raw=regular_bytes(slot/"OUTPUT_SEAL.json",2*1024*1024,slot_record["output_seal"]["sha256"])
    sealed=parse(sealed_raw)
    # Includes the opaque packet and all output artifacts. No array or parameter decode here.
    cached = {}
    for relative,expected in sealed.items():
        if Path(relative).is_absolute() or ".." in Path(relative).parts:
            raise Refusal("opaque seal path")
        raw=regular_bytes(slot/relative,8*1024*1024,expected["sha256"])
        if len(raw)!=expected["bytes"]:
            raise Refusal("opaque worker seal extent")
        cached[relative] = raw
    out=slot/"out"
    complete=parse(cached["out/COMPLETE.json"],128*1024)
    if complete["status"]!="OPTIMIZER_RETURNED":
        raise Refusal("worker completion status")
    rr=cached["out/RESULT.json"]
    mr=cached["out/MANIFEST.json"]
    if identity(rr)!=complete["result"] or identity(mr)!=complete["manifest"]:
        raise Refusal("worker complete links")
    result=parse(rr); manifest=parse(mr)["files"]
    if identity(cached["REQUEST.json"]) != supervisor["request"]:
        raise Refusal("worker request seal")
    request=parse(cached["REQUEST.json"],128*1024)
    if (result["schema"]!="fair-margin-worker-result-v1"
        or result["request_sha256"]!=supervisor["request"]["sha256"]
        or result["source_seal_sha256"]!=source_seal_sha256
        or result["packet_sha256"]!=packet_sha256 or result["arm"]!=request["arm"]):
        raise Refusal("worker result owner")
    private=result["private_files"]
    allowed={"RAW_DELTA.f64","MARGINALS.f64"} if result["arm"]=="direct_lp" else {"RAW_DELTA.f64","DYADIC_SUM.json"}
    if not isinstance(private,dict) or not set(private)<=allowed:
        raise Refusal("worker payload allowlist")
    expected_names={"STARTED.json","LEDGER.jsonl","ENVIRONMENT.json","RESULT.json"}|set(private)
    if set(manifest)!=expected_names or {p.name for p in out.iterdir()}!=expected_names|{"MANIFEST.json","COMPLETE.json"}:
        raise Refusal("worker complete member set")
    contents={}
    for name,expected in manifest.items():
        raw=cached["out/"+name]
        if identity(raw)!=expected:
            raise Refusal("worker file identity")
        if name in private:
            if private[name]!=expected:
                raise Refusal("worker private hash link")
            contents[name]=raw
    counts=result["counters"]
    for name in ("model_forwards","H_audits","DP_calls","native_calls","build_calls","provider_calls"):
        if counts.get(name)!=0:
            raise Refusal("unexpected worker scope")
    if counts.get("packet_loads")!=1:
        raise Refusal("worker packet load count")
    has_delta="RAW_DELTA.f64" in contents
    if type(result["recommendation_available"]) is not bool or result["recommendation_available"]!=has_delta:
        raise Refusal("recommendation availability")
    if result["arm"]=="direct_lp":
        if (counts.get("LP_calls_started")!=1 or counts.get("LP_calls_completed")!=1
            or counts.get("projected_runs_started")!=0):
            raise Refusal("LP count")
    else:
        K=result["completed_steps"]
        if (type(K) is not int or not 0<=K<=16384
            or counts.get("projected_runs_started")!=1 or counts.get("projected_runs_completed")!=1
            or counts.get("LP_calls_started")!=0
            or counts.get("gradient_steps_started")!=K or counts.get("gradient_steps_completed")!=K
            or counts.get("matvecs_started")!=K or counts.get("matvecs_completed")!=K
            or has_delta!=(K>0) or ("DYADIC_SUM.json" in contents)!=(K>0)):
            raise Refusal("projected complete-step count")
    return {"status":"TIMELY_COMPLETE_WORKER_RESULT","result":result,"contents":contents,
            "raw_delta":None if not has_delta else unpack_words(contents["RAW_DELTA.f64"],147),
            "marginals":None if "MARGINALS.f64" not in contents else unpack_words(contents["MARGINALS.f64"],1500),
            "environment":parse(cached["out/ENVIRONMENT.json"],128*1024),
            "observed_counters":counts}
