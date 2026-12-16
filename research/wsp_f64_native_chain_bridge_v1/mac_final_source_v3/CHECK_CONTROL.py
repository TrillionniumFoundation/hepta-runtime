# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded source/control checks; no Rust, H or real subprocess invocation."""
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import signal
import tempfile
from unittest.mock import patch

ROOT=Path(__file__).resolve().parent
def need(ok,why):
    if not ok:raise AssertionError(why)
def digest(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
m=load_module("mac_source_control_under_review",ROOT/"mac_control_common.py")
checks=[]
def checked(name,fn):
    fn();checks.append(name)
def raises(fn):
    try:fn()
    except (RuntimeError,ValueError):return
    raise AssertionError("EXPECTED_REJECTION")
def noop(*args):
    return None
class Child:
    pid=987654
    returncode=0
    def poll(self):return self.returncode
    def wait(self,timeout=None):return self.returncode
    def send_signal(self,sig):raise AssertionError("NO_DIRECT_SIGNAL_EXPECTED")
def group_absent(pgid,*args):raise ProcessLookupError()
def group_denied(pgid,*args):raise PermissionError("fixture denied")
def absent():
    with patch.object(m.os,"killpg",side_effect=group_absent):
        need(m.group_observation(7)["state"]=="ABSENT","ABSENT")
checked("process_lookup_is_absence",absent)
def denied():
    with patch.object(m.os,"killpg",side_effect=group_denied):
        value=m.group_observation(7)
        need(value["state"]=="UNKNOWN" and value["error"]["type"]=="PermissionError","EPERM_NOT_ABSENCE")
checked("permission_is_unknown",denied)
def reaped():
    with patch.object(m.os,"killpg",side_effect=group_absent)as kg:
        result=m.reap_owned(Child(),0.1)
        need(result["direct_child_reaped"] and result["process_group_absence_observed"] and
             not result["signals"] and not result["cleanup_errors"],"ALREADY_REAPED")
        need(all(call.args[1]==0 for call in kg.call_args_list),"NO_SIGNAL")
checked("fresh_finished_group_no_signal",reaped)
def unknown_group():
    with patch.object(m.os,"killpg",side_effect=group_denied)as kg:
        result=m.reap_owned(Child(),0.1)
        need(result["direct_child_reaped"] and not result["process_group_absence_observed"] and
             result["group_after"]["state"]=="UNKNOWN","UNKNOWN_RETAINED")
        need(all(call.args[1]==0 for call in kg.call_args_list),"NO_SIGNAL_ON_UNKNOWN_FINISHED_GROUP")
checked("unknown_finished_group_cannot_pass",unknown_group)
def denied_cleanup():
    class Live(Child):
        returncode=None
        def wait(self,timeout=None):self.returncode=-9;return -9
    with patch.object(m.os,"killpg",side_effect=group_denied),patch.object(m.time,"sleep",side_effect=noop),patch.object(m.time,"monotonic",side_effect=iter([0,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20])):
        result=m.reap_owned(Live(),0.1)
        need(result["direct_child_reaped"] and not result["process_group_absence_observed"] and
             len(result["cleanup_errors"])==2,"DENIED_CLEANUP_PRESERVED")
checked("both_signal_denials_remain_failure",denied_cleanup)
def close_fds():
    observed=[]
    class Stream:
        def __init__(self,n):self.n=n
        def close(self):
            observed.append(("stream",self.n))
            if self.n==1:raise OSError("first stream")
    def fsync(fd):
        observed.append(("fsync",fd))
        if fd==10:raise OSError("first fsync")
    def close(fd):
        observed.append(("close",fd))
        if fd==10:raise OSError("first close")
    with patch.object(m.os,"fsync",side_effect=fsync),patch.object(m.os,"close",side_effect=close):
        errors=m.close_all([Stream(1),Stream(2)],[10,11])
    need(len(errors)==3 and observed==[("stream",1),("stream",2),("fsync",10),("close",10),("fsync",11),("close",11)],"CLOSE_ALL_AFTER_ERRORS")
checked("close_errors_do_not_skip_later_fds",close_fds)
def sample_valid():
    r=m.parse_rss_sample(b"1 10 2\n2 20 3\n3 20 5\n",1,20)
    need(r=={"parent_bytes":2048,"group_bytes":8192,"group_processes":2,"selected_processes":3},"RSS_BYTES")
checked("rss_numeric_units_and_group",sample_valid)
checked("rss_rejects_unselected_pid",lambda:raises(lambda:m.parse_rss_sample(b"1 10 2\n2 30 3\n",1,20)))
checked("rss_rejects_duplicate_pid",lambda:raises(lambda:m.parse_rss_sample(b"1 10 2\n1 10 2\n",1,20)))
checked("rss_requires_owner",lambda:raises(lambda:m.parse_rss_sample(b"2 20 3\n",1,20)))
checked("rss_rejects_negative_or_noninteger",lambda:raises(lambda:m.parse_rss_sample(b"1 10 -2\n",1,20)))
def too_many():
    text="1 10 1\n"+"".join("%d 20 1\n"%i for i in range(2,258))
    raises(lambda:m.parse_rss_sample(text.encode(),1,20))
checked("rss_count_cap",too_many)
def popen_failure_retained():
    original_identity=m.identity
    def identity(path,*args,**kwargs):
        if Path(path).name=="ps":return {"bytes":1,"sha256":"1"*64}
        return original_identity(path,*args,**kwargs)
    m._MEMORY_POLICY={"inherited_address_space":["-1","-1"],"parent_rss_stop_bytes":1048576,"command_rss_stop_max":2097152}
    with tempfile.TemporaryDirectory(prefix="wsp_mac_control_only_")as temp:
        base=Path(temp).resolve()
        with patch.object(m,"identity",side_effect=identity),patch.object(m.subprocess,"Popen",side_effect=OSError("fixture launch failure"))as po,patch.object(m.os,"killpg")as kg:
            runner=m.Runner(base/"logs",m.time.monotonic()+10,{})
            raises(lambda:runner.run("FAIL_LAUNCH",["fixture-not-executed"],base,1,1,1048576))
            row=json.loads((base/"logs/FAIL_LAUNCH.RESULT.json").read_text())
            intent=json.loads((base/"logs/FAIL_LAUNCH.INTENT.json").read_text())
            need(intent["status"]=="INTENT" and row["failure"]["type"]=="OSError" and
                 row["pid"]is None and row["cleanup"]is None,"FAILED_LAUNCH_ROW")
            need((base/"logs/FAIL_LAUNCH.stdout").read_bytes()==b"" and
                 (base/"logs/FAIL_LAUNCH.stderr").read_bytes()==b"","RAW_FAILURE_LOGS")
            po.assert_called_once();kg.assert_not_called()
            need(not runner.finish(),"FAILED_ROW_NOT_CLEAN")
checked("launch_exception_keeps_intent_logs_row",popen_failure_retained)
def ast_and_seal():
    seal=json.loads((ROOT/"CONTROL_SEAL.json").read_text())
    for role in seal["files"]:
        raw=(ROOT/role["path"]).read_bytes()
        need(digest(raw)=={k:role[k]for k in("bytes","sha256")},"SOURCE_PIN")
        if role["path"].endswith(".py"):ast.parse(raw)
    cfg=json.loads((ROOT/"CONFIG.json").read_text())
    names=json.loads((ROOT/"EXPECTED_NEW_TESTS.json").read_text())
    need(names["count"]==len(names["tests"])==len(set(names["tests"]))==27 and
         names["tests"]==sorted(names["tests"]),"SAME27")
    need(cfg["source_snapshot"]["sha256"]=="a4f56fe07c8cee3cbed2348eb7e5684648b7e330fbd6ce6e05198f98e6ff79d6","FINAL_SOURCE")
    stage_ast=ast.parse((ROOT/"stage_source.py").read_bytes())
    calls=[n for n in ast.walk(stage_ast)if isinstance(n,ast.Call)]
    need(not any(isinstance(n.func,ast.Attribute)and isinstance(n.func.value,ast.Name)and
        n.func.value.id in("subprocess",) for n in calls),"SOURCE_STAGE_NO_SUBPROCESS")
checked("exact_controls_ast_source_and27",ast_and_seal)
print(json.dumps({"schema":"wsp-f64-mac-v3-source-controls.v1","status":"PASS","checks":len(checks),"names":checks,
    "real_subprocesses":0,"Rust":0,"H":0,"native":0,"model":0,"source_stage_executed":False,
    "qualification_executed":False},sort_keys=True,separators=(",",":")))
