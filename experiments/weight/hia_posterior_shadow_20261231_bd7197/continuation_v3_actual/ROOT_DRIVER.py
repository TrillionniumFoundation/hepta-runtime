"""External owner for the independently reviewed once-only native shadow."""
import sys
sys.dont_write_bytecode = True
from pathlib import Path
import hashlib, json, os, subprocess, time
from datetime import datetime, timezone
BASE = Path("/workspace/scratch/bd719729a748/recovery_2243")
PREP = BASE / "native_shadow_v3_preparation"
OUT = BASE / "native_shadow_v3_execution"
PYTHON = "/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python"
EXPECTED_REVIEW = "1658867be34f19fd37fa45b9620cac967e43bb95e1d330e34f7d344ec6d1341f"
EXPECTED_FREEZE = "9c0db387e53157df608ea7cfac13a31904e3bde3f42388d0731ff25c9a66c25a"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def new(path, obj):
    raw = (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False)+"\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    assert path.read_bytes() == raw
    return {"path":str(path), "bytes":len(raw), "sha256":sha(raw)}

def verify(path, expected, length=None):
    raw = Path(path).read_bytes()
    if sha(raw) != expected or (length is not None and len(raw) != length):
        raise RuntimeError("Reviewed input identity mismatch: "+str(path))
    return raw

def main():
    os.umask(0o077)
    review_raw = verify(PREP/"FINAL_EXECUTION_BINDING_REVIEW.v3.r2.json",EXPECTED_REVIEW)
    review = json.loads(review_raw)
    if not (review["review_pass"] and review["scientific_source_input_admitted"]
            and review["dispatch_owner"]=="root"
            and review["execution_provider"]=="LOCAL_OFFLINE_CPU"):
        raise RuntimeError("Independent admission not applicable")
    freeze_raw = verify(PREP/"SOURCE_INPUT_FREEZE.v3.r2.json",EXPECTED_FREEZE,15269)
    freeze = json.loads(freeze_raw)
    inputs_raw = verify(PREP/"INPUTS.v3.r2.json",review["input_manifest"]["sha256"],review["input_manifest"]["bytes"])
    inputs = json.loads(inputs_raw)
    if inputs != freeze["inputs"] or inputs["run_id"] != review["permitted_run_id"]:
        raise RuntimeError("Frozen execution identity mismatch")
    if freeze["source_files"] != review["source_files"]:
        raise RuntimeError("Reviewed source closure mismatch")
    for relative, desc in freeze["source_files"].items():
        verify(PREP/"source_v3_r2"/relative,desc["sha256"],desc["bytes"])
    for desc in inputs["assets"].values():
        verify(desc["path"],desc["sha256"],desc["bytes"])
    observation = review["source_input_freeze_external_observation"]
    verify(observation["path"],observation["sha256"],observation["bytes"])
    if Path(sys.executable) != Path(PYTHON):
        raise RuntimeError("Fixed external interpreter required")
    OUT.mkdir(exist_ok=False)
    argv = ["/usr/bin/timeout","--signal=TERM","--kill-after=2s","180s",PYTHON,"-B",
            str(PREP/"source_v3_r2/run_continuation_shadow.py"),"--execute-once",
            "--inputs",str(PREP/"INPUTS.v3.r2.json"),"--freeze",str(PREP/"SOURCE_INPUT_FREEZE.v3.r2.json"),
            "--freeze-sha256",EXPECTED_FREEZE,"--output-directory",str(OUT/"actual_once")]
    new(OUT/"ROOT_DISPATCH_INTENT.json",{
        "schema":"hepta.shadow.native-root-dispatch.v1",
        "created_at_utc":datetime.now(timezone.utc).isoformat(),
        "run_id":inputs["run_id"],"review_sha256":EXPECTED_REVIEW,
        "source_input_freeze_sha256":EXPECTED_FREEZE,"argv":argv,
        "automatic_retry":False,"dispatch_owner":"root","standing_user_authorization":True,
        "sources_verified":len(freeze["source_files"]),"assets_verified":len(inputs["assets"]),
        "driver_sha256":sha(Path(__file__).read_bytes()),
        "no_native_or_head_call_before_child":True})
    print(json.dumps({"event":"child_dispatch","run_id":inputs["run_id"],"automatic_retry":False}),flush=True)
    started=time.monotonic()
    with (OUT/"stdout.log").open("xb") as stdout, (OUT/"stderr.log").open("xb") as stderr:
        child=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,check=False)
        stdout.flush();os.fsync(stdout.fileno());stderr.flush();os.fsync(stderr.fileno())
    terminal={"schema":"hepta.shadow.native-external-terminal.v1",
        "observed_at_utc":datetime.now(timezone.utc).isoformat(),"exit_code":child.returncode,
        "elapsed_seconds":time.monotonic()-started,"automatic_retry":False,
        "process_reaped":True,"run_id":inputs["run_id"],"argv":argv,
        "review_sha256":EXPECTED_REVIEW,"source_input_freeze_sha256":EXPECTED_FREEZE}
    for name in ("stdout.log","stderr.log"):
        raw=(OUT/name).read_bytes()
        terminal[name]={"bytes":len(raw),"sha256":sha(raw)}
    desc=new(OUT/"EXTERNAL_TERMINAL_OBSERVATION.json",terminal)
    print(json.dumps({"event":"child_reaped","exit_code":child.returncode,"terminal":desc}),flush=True)
    return child.returncode

if __name__=="__main__":
    raise SystemExit(main())
