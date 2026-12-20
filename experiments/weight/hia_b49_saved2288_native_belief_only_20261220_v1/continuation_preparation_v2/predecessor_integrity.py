"""Reconcile the one known zero-call predecessor; never launch or retry work."""
from pathlib import Path
from fractions import Fraction as F
import os
from io_support import need,parse,sha
from binding_integrity import KEY,read_pin

ROOT=Path(__file__).resolve().parent
OLD_PREP=ROOT.parent/"belief_saved2288_preparation_v1"
OLD_RUN=Path("/tmp/wsp601614-b49-saved2288-native-belief-only-20261220-v1")
OLD_DURABLE=ROOT.parent/"b49_saved2288_execution_claim_v1"
OLD_PROTOCOL="8814abd88492e92089c4f896e5fbf0fa622fe4f053612bdd7148eb7a7fbac26b"
OLD_WORKER="0cdd2aee54ac38e9dd54edbc31946ff1e44e90ed381b4203e9adc741cf9f1c17"
OLD_LAUNCH="2eff7387e193a24573ae63c0a310fda11fa157933003e7128c9e7299c34d2b76"
SUBDIR="continuation_v2"

def original_file_set(root):
    need(root.is_dir() and not root.is_symlink() and root.resolve()==root,"original root remains canonical")
    names=[]
    for directory,dirs,files in os.walk(root,followlinks=False):
        here=Path(directory)
        if here==root:dirs[:]=[d for d in dirs if d!=SUBDIR]
        for d in dirs:need(not (here/d).is_symlink(),"no new original-prefix symlink")
        for name in files:
            q=here/name
            need(q.is_file() and not q.is_symlink(),"original prefix regular files")
            names.append(q.relative_to(root).as_posix())
            need(len(names)<=32,"bounded exact predecessor prefix")
    return sorted(names)

def check_predecessor(p):
    prior=p["predecessor"]
    need(prior["scientific_key"]==p["execution_key"]==KEY,"same scientific key")
    need(prior["original_runtime_root"]==str(OLD_RUN)
         and prior["original_durable_root"]==str(OLD_DURABLE),"original roots fixed")
    need(p["execution_root"]==str(OLD_RUN/SUBDIR)
         and p["durable_claim_root"]==str(OLD_DURABLE/SUBDIR),"only one original-key continuation")
    seen=set();raw={}
    for pin in prior["prefix_files"]:
        name=pin["path"];need(name not in seen,"unique original prefix pin")
        seen.add(name);raw[name]=read_pin(pin,131072)
    need(len(raw)==13,"complete ten runtime and three durable predecessor files")
    for root,label in ((OLD_RUN,"runtime"),(OLD_DURABLE,"durable")):
        wanted=sorted(Path(x).relative_to(root).as_posix() for x in seen if Path(x).is_relative_to(root))
        need(len(wanted)==(10 if label=="runtime" else 3),"exact original file count")
        need(original_file_set(root)==wanted,"old prefix unchanged; only declared continuation directory may be new")
    worker_raw=raw[str(OLD_RUN/"worker/RESULT.json")]
    launch_raw=raw[str(OLD_RUN/"LAUNCH_RESULT.json")]
    need(sha(worker_raw)==OLD_WORKER and sha(launch_raw)==OLD_LAUNCH,"original terminal identity")
    need(raw[str(OLD_DURABLE/"WORKER_RESULT.json")]==worker_raw
         and raw[str(OLD_DURABLE/"LAUNCH_RESULT.json")]==launch_raw,"original persistent mirrors exact")
    worker=parse(worker_raw);launch=parse(launch_raw)
    need(worker["execution_key"]==launch["execution_key"]==KEY
         and worker["protocol_sha256"]==launch["protocol_sha256"]==OLD_PROTOCOL,"original request binding")
    need(worker["passed"] is False and launch["passed"] is False and launch["unique_fork_started"]==1
         and launch["child_returncode"]==1 and launch["raw_wait_status"]==256
         and launch["stop_reason"] is None and launch["failure"] is None,"known normally collected failed predecessor")
    need(worker["error"]=="ValueError('complete 2288 ordered identities')","only known envelope-preflight defect")
    counters=worker["counters"]
    need(type(counters) is dict and counters and all(type(v) is int and v==0 for v in counters.values()),
         "all original target/reference/ELF/model counters zero")
    need(launch["worker_counters"]==counters and launch["immutable_inputs_verified_after_terminal"] is True
         and worker["terminal_source_and_input_identity"]=={"all_complete_bytes_verified":True,"bytes":20185039,"files":73},
         "original complete input checks and counter mirrors")
    spent=prior["spent"]
    exact={
        "wait4_CPU_seconds":str(launch["wait4_usage"]["CPU_seconds"]),
        "worker_CPU_seconds":str(worker["own_CPU_seconds"]),
        "group_wall_seconds":str(launch["child_group_wall_seconds"]),
        "launcher_own_CPU_seconds":str(launch["launcher_own_usage"]["CPU_seconds"]),
        "launcher_wall_seconds":str(launch["launcher_total_wall_seconds"]),
    }
    need(all(spent[k]==v for k,v in exact.items()),"original measured costs preserved as decimal rationals")
    need(spent["worker_output_bytes"]==worker["output_bytes_before_terminal"]+len(worker_raw)==3896
         and p["output_aggregate_cap_bytes"]==(8<<20)-3896,"original worker output budget deducted")
    tool=parse(read_pin(prior["tool_receipt"],16384))
    need(tool["exit_code"]==1 and spent["tool_wall_seconds"]==str(tool["wall_time_seconds"]),
         "original outer tool observation preserved")
    need(p["worker_CPU_seconds"]==29 and p["group_wall_seconds"]==44
         and p["outer_seconds"]==54 and p["launcher_CPU_seconds"]==9,"strict remaining integer envelopes")
    need(F(spent["wait4_CPU_seconds"])>=F(spent["worker_CPU_seconds"]),"wait4 is original CPU debit")
    need(F(spent["wait4_CPU_seconds"])+29<30 and F(spent["group_wall_seconds"])+44<45
         and F(spent["launcher_own_CPU_seconds"])+9<10 and F(spent["tool_wall_seconds"])+54<55,
         "cumulative old plus continuation budgets strictly below original envelopes")
    return {"original_key":KEY,"original_protocol_sha256":OLD_PROTOCOL,
            "original_worker_sha256":OLD_WORKER,"original_launcher_sha256":OLD_LAUNCH,
            "old_prefix_files_verified":13,"all_original_counters_zero":True,"spent":spent,
            "new_limits":{"worker_CPU_seconds":29,"group_wall_seconds":44,
                          "outer_seconds":54,"launcher_own_CPU_seconds":9},
            "cumulative_cost_rule":"wait4/process observations retained separately; no cgroup or simultaneous-wall claim",
            "remaining_native_targets":4,"remaining_reference_head_rows":4576,
            "remaining_reference_sigmoid_rows":4576,"original_failure_preserved":True}

