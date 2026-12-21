"""Metadata-only V3 freeze: exact all-row threshold count; no target imports."""
from pathlib import Path
import ast
import copy
import hashlib
import json
import os
import shlex
import stat

P = Path(__file__).resolve().parent
OLD = Path("/tmp/wsp601614-fixed-rows-real319-composition-preparation-20261221-v2")
EXEC = Path("/tmp/wsp601614-fixed-rows-real319-composition-execution-20261221-v3")
OLD_EXEC = Path("/tmp/wsp601614-fixed-rows-real319-composition-execution-20261221-v2")
FAIL = Path("/tmp/wsp601614-real319-v2-failed-originals-20261221-v1")
ROOT_CONTROL = P / "prior_v2_root"
KEY = "wsp601614-hia-fixed-q147-rows-real319-saved-composition-20261221-v3"

def need(ok, why):
    if not ok:
        raise ValueError(why)
def digest(raw):
    return hashlib.sha256(raw).hexdigest()
def encoded(x):
    return (json.dumps(x, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
def readj(path):
    return json.loads(Path(path).read_bytes())
def save(name, value):
    raw = encoded(value)
    fd = os.open(P / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        at = 0
        while at < len(raw):
            n = os.write(fd, raw[at:]); need(n > 0, "write progress"); at += n
        os.fsync(fd)
    finally:
        os.close(fd)
    need((P / name).read_bytes() == raw, "complete new metadata readback")
    return {"bytes": len(raw), "sha256": digest(raw)}
def read_pin(item):
    path = Path(item["resolved"])
    need(path.is_absolute() and path.resolve() == path and not path.is_symlink(), "canonical source path")
    a = path.stat()
    raw = path.read_bytes()
    b = path.stat()
    need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and len(raw) == item["bytes"]
         and digest(raw) == item["sha256"], "full frozen length and SHA")
    need(all(getattr(a, k) == getattr(b, k) for k in
             ("st_dev", "st_ino", "st_size", "st_uid", "st_gid", "st_mode", "st_mtime_ns", "st_ctime_ns")),
         "stable original bytes")
    need({"uid": a.st_uid, "gid": a.st_gid, "mode": stat.S_IMODE(a.st_mode), "nlink": a.st_nlink}
         == item["metadata"], "actual task/platform metadata separately bound")
    if item["private"]:
        need(a.st_uid == os.getuid() and stat.S_IMODE(a.st_mode) == 0o600, "private task input")
    return raw
def new_pin(path, role, json_file=False):
    path = Path(path); raw = path.read_bytes(); s = path.stat()
    need(path.resolve() == path and not path.is_symlink() and stat.S_ISREG(s.st_mode)
         and s.st_uid == os.getuid() and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == 0o600,
         "new private canonical input")
    item = {"path": str(path), "resolved": str(path), "bytes": len(raw), "sha256": digest(raw),
            "role": role, "private": True,
            "metadata": {"uid": s.st_uid, "gid": s.st_gid, "mode": stat.S_IMODE(s.st_mode), "nlink": s.st_nlink}}
    if json_file:
        item["json"] = True
    return item

def main():
    for f in P.iterdir():
        if f.is_file():
            f.chmod(0o600)
            if f.suffix == ".py":
                ast.parse(f.read_bytes())
    old_raw = (OLD / "PROTOCOL_FROZEN.json").read_bytes()
    need(len(old_raw) == 156308 and digest(old_raw) ==
         "d00e154e14cac9b86b81a549d59a8a7b6e9698aaf8a46082a2238bc934c593d8", "original V2 frozen protocol")
    old = json.loads(old_raw)
    for item in old["inputs"]:
        read_pin(item)
    failed = readj(OLD_EXEC / "worker/RESULT.json")
    launch = readj(OLD_EXEC / "LAUNCH_RESULT.json")
    complete = readj(OLD_EXEC / "COMPLETION.json")
    need(digest((OLD_EXEC / "worker/RESULT.json").read_bytes()) ==
         "4c2d2055872abee5012a92b8e074f78fea532348131d137abce3e5c24ce19987"
         and digest((OLD_EXEC / "LAUNCH_RESULT.json").read_bytes()) ==
         "fd123102262cce15fd96161c580f7a54a1019b1fe7643a4250183a07c9614be2",
         "actual complete second failure")
    need(launch["passed"] is False and launch["child_returncode"] == 1
         and launch["unknown_execution_prefix"] is False and launch["full_collection"] is True
         and not launch["cleanup_actions"] and failed["passed"] is False
         and failed["pending"] is None and complete["passed"] is False,
         "normal completed V2 failure, no unknown launch")
    need(failed["error"] == "ValueError('complete original real319 cache and expected-output axis')",
         "exact diagnosed aggregate source contract failure")
    zero = ("ELF_load_intents", "ELF_load_returns", "target_intents", "target_returns",
            "reference_calls", "old18117_calls", "old9093_calls", "old36_calls", "old48_calls",
            "parse_calls", "emit_calls", "link_calls", "verify_calls", "source_text_calls")
    need(all(failed["counts"][k] == launch["worker_counters"][k] == 0 for k in zero)
         and failed["counts"]["saved_decoder_intents"] == 1
         and failed["counts"]["saved_decoder_returns"] == 0, "V2 exact zero target/load counts")
    old_claim = Path(old["claim_root"])
    need(readj(old_claim / "TERMINAL.json")["passed"] is False, "V2 durable failed claim retained")
    census_raw = (P / "BOUNDED_HEADER_CENSUS.json").read_bytes()
    need(len(census_raw) == 8232 and digest(census_raw) ==
         "293d8781df7c306a555a1e2088cc77b4a0655eb075ea6c6da9cd734cca6b17a6",
         "completed metadata-only header census, not recomputed")
    census = json.loads(census_raw)
    need(census["totals"] == {"cache_rows":957,"threshold_rows":216,"suffix_rows":192,
         "product_words":45936,"prefix_words":46893,"states":319,"family_records":30305,
         "hidden_words":15312,"fixed_terminal_words":957,"saved_score_words":1914}
         and [x["threshold_rows"] for x in census["rows"]] == [123,69,24]
         and [x["suffix_rows"] for x in census["rows"]] == [123,69,0]
         and not census["suffix_metadata_mismatches"]
         and all(census["counts_consistency"].values()), "exact original row distinction")
    need(census["target_decoder_imports"] == census["target_decoder_calls"] ==
         census["target_calls"] == census["reference_or_projection_or_inverse_or_dot_calls"] == 0,
         "census only read metadata headers")
    geometry_raw = read_pin(old["row_data"]["geometry"])
    geometry = json.loads(geometry_raw, parse_float=str)
    active = tuple(i for i, x in enumerate(geometry["families"]) if x["original_rank_interval"] is not None)
    need(active == tuple(i for i in range(98) if i not in (25,29,78))
         and list(active) == census["active_axis"], "same complete original95 active axis")
    p = copy.deepcopy(old)
    p.update(key=KEY, preparation_root=str(P), execution_root=str(EXEC), worker_root=str(EXEC / "worker"),
             claim_root=str(Path(old["claim_root"]).with_name("fixed_rows_real319_composition_claim_v3")))
    need(not EXEC.exists() and not Path(p["claim_root"]).exists(), "new V3 absent before frozen dispatch")
    pins, comparisons = [], []
    runtime_names = []
    for item in old["inputs"]:
        path = Path(item["resolved"])
        if path.parent == OLD and item["role"] in ("source", "driver"):
            new = new_pin(P / path.name, item["role"])
            before, after = path.read_bytes(), (P / path.name).read_bytes()
            if path.name == "saved_rows_adapter.py":
                lhs = 'counters["stored_threshold_rows"] == 192'
                rhs = 'counters["stored_threshold_rows"] == 216'
                need(before.decode().count(lhs) == 1 and before.decode().replace(lhs,rhs).encode() == after,
                     "only exact threshold count changed, suffix count remains192")
            elif path.name == "runtime_binding.py":
                need(before.decode().count(old["key"]) == 1 and
                     before.decode().replace(old["key"], KEY).encode() == after, "only independent key changed")
            else:
                need(before == after, "other eleven runtime files unchanged")
            comparisons.append({"name":path.name,"old":{k:item[k] for k in ("bytes","sha256")},
                                "new":{k:new[k] for k in ("bytes","sha256")},"byte_equal":before==after})
            runtime_names.append(path.name)
            pins.append(new)
        else:
            pins.append(item)
    need(len(runtime_names) == 13 and sum(not x["byte_equal"] for x in comparisons) == 2,
         "exact runtime closure and two minimal changes")
    failure_paths = {"protocol":OLD/"PROTOCOL_FROZEN.json",
        "result":OLD_EXEC/"worker/RESULT.json","launch":OLD_EXEC/"LAUNCH_RESULT.json",
        "completion":OLD_EXEC/"COMPLETION.json","events":OLD_EXEC/"worker/EVENTS.jsonl",
        "claim":old_claim/"CLAIM.json","terminal":old_claim/"TERMINAL.json",
        "actual_manifest":OLD_EXEC/"ACTUAL_FILE_MANIFEST.json",
        "root_tools":ROOT_CONTROL/"HIA_REAL319_V2_TOOL_ORIGINALS.json",
        "root_admission":ROOT_CONTROL/"HIA_REAL319_V2_ROOT_ADMISSION_V62.json",
        "Library_retention":FAIL/"LIBRARY_RETENTION.json",
        "Library_save":FAIL/"LIBRARY_SAVE_ORIGINAL.json"}
    failure_pins = {k:new_pin(v,"prior_V2_failure:"+k,v.suffix==".json") for k,v in failure_paths.items()}
    pins.extend(failure_pins.values())
    meta_names = ("BOUNDED_HEADER_CENSUS.json","STATE_HEADER_COUNT_ROWS.json",
        "header_census_metadata_only.py","V2_TO_V3_SOURCE.diff","REMAINING_CONSTANTS_STATIC_AUDIT_ZH.md",
        "V1_V2_ACTUAL_FAILURE_REPORT_ZH.md","EXECUTION_METHOD_ZH.md")
    for name in meta_names:
        pins.append(new_pin(P/name,"V3_preparation:"+name,name.endswith(".json")))
    need(len({x["resolved"] for x in pins}) == len(pins), "one physical pin per input")
    p["inputs"] = pins
    p["original_cache_header_counts"] = {
        "thresholds":216,"thresholds_by_row":[123,69,24],
        "suffixes":192,"suffixes_by_row":[123,69,0],
        "metadata_census":{k:new_pin(P/"BOUNDED_HEADER_CENSUS.json","census")[k] for k in ("bytes","sha256")}}
    p["historical_attempts"] = old.get("historical_attempts",[]) + [old["previous_attempt"]]
    p["previous_attempt"] = {
        "key":old["key"],"artifacts":failure_pins,
        "normal_failure":True,"unknown":False,"ELF_load_calls":0,"native_calls":0,
        "saved_decoder_intents":1,"saved_decoder_returns":0,
        "original_parent_CPU_seconds":launch["parent_elapsed_CPU_seconds"],
        "original_child_wait4":launch["wait4_usage"],
        "original_aggregate_CPU_seconds":launch["aggregate_CPU_seconds"],
        "retained_archive":{"bytes":125880,"sha256":"c2d6d09d5e11f05710572e53aef92fc9b962e764e6c57f3d7f67eac53d7a50b1"},
        "retained_Library_id":"libfile_fde3_f-9d942cc2a49c819195fcd76d2183bdf9_8da960a3c0b48191a74898256d846263",
        "old_files_and_claim_unchanged":True}
    preserved = ("row_data","row_elf","original59","evidence_groups","expected_counts","source_call_caps",
                 "resources","worker_file_limits","worker_output_cap","terminal_reserve_bytes",
                 "entire_output_cap","first_four_commitments","scope","cpu","host",
                 "original_active_coordinates","original_active_Q_row_counts")
    need(all(p[k] == old[k] for k in preserved), "all numerical data/count/resource fields unchanged")
    protocol_pin = save("PROTOCOL_FROZEN.json",p)
    argv = [p["host"]["timeout"],"--signal=KILL","70s",p["host"]["python"],"-I","-S","-B",
            str(P/"launch_once.py"),str(P/"PROTOCOL_FROZEN.json"),protocol_pin["sha256"],str(EXEC)]
    request = {"schema":"hepta.local.unique-normal-request.v1","key":KEY,
        "protocol_sha256":protocol_pin["sha256"],"argv":argv,"tool":"exec_command",
        "tool_request":{"cmd":shlex.join(argv),"workdir":"/","shell":"/bin/bash",
                        "login":False,"yield_time_ms":1000,"max_output_tokens":3000},
        "requires_root_admission_before_dispatch":True,"scientific_dispatches_at_freeze":0}
    request_pin = save("REQUEST_FROZEN.json",request)
    preflight = []
    for item in pins:
        read_pin(item)
        preflight.append({"role":item["role"],"path":item["resolved"],"bytes":item["bytes"],
                          "sha256":item["sha256"],"metadata":item["metadata"]})
    preflight_pin = save("FINAL_INPUT_BYTE_PREFLIGHT.json",{"files":preflight,
        "count":len(pins),"bytes":sum(x["bytes"] for x in pins),"all_complete_byte_and_metadata_equal":True,
        "target_imports":0,"STATE_decoder_calls":0,"new_native_calls":0})
    save("SOURCE_BINDING.json",{"old_protocol":{"bytes":len(old_raw),"sha256":digest(old_raw)},
        "runtime_sources":comparisons,"only_changed_predicate":"exact original all-row threshold count216; suffix192 unchanged",
        "other_change":"new independent v3 identity","preserved_protocol_fields":list(preserved)})
    save("PROTOCOL_V2_TO_V3.diff.json",{k:{"old":old.get(k),"new":p.get(k)}
         for k in sorted(set(old)|set(p)) if old.get(k)!=p.get(k)})
    ready = {"status":"SOURCE_ONLY_FROZEN_REVIEW_READY","key":KEY,
        "protocol":protocol_pin,"request":request_pin,"final_input_byte_preflight":preflight_pin,
        "input_files":len(pins),"input_bytes":sum(x["bytes"] for x in pins),
        "runtime_source_comparison":comparisons,"original_header_counts":p["original_cache_header_counts"],
        "new_scientific_dispatches":0,"new_target_call_cap":1,"old_targets":0,
        "new_references":0,"new_builds":0,"original_data_qualifier_counts_and_resources_unchanged":True,
        "old_failure_retained":p["previous_attempt"],"earlier_failure_retained":p["historical_attempts"],
        "resources":p["resources"],"claim_root":p["claim_root"],"execution_root":str(EXEC),
        "complete_preparation_Library":"post-freeze receipt installed separately from actual create response"}
    ready_pin = save("FINAL_READY.json",ready)
    print(json.dumps({k:ready[k] for k in ("status","key","protocol","request","input_files","input_bytes",
        "final_input_byte_preflight","claim_root","execution_root")}|{"ready":ready_pin},sort_keys=True))

if __name__ == "__main__":
    main()
