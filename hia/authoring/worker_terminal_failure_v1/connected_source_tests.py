#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Closed source/data/descriptor controls; no business image is executed."""
import ast
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import tempfile
import textwrap
import time
import types
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[3]
SOURCE=ROOT/"src/mcp/runtime/hia_worker_connected_exec_v2.py"
ENTRY=ROOT/"src/mcp/runtime/hia_worker_entry.py"
JOBS=ROOT/"src/mcp/runtime/jobs.rs"
QUALIFIER=ROOT/"hia/authoring/worker_terminal_failure_v1/qualify_worker.py"

def load_sources():
    import re
    raw=SOURCE.read_bytes();entry=ENTRY.read_bytes()
    assert hashlib.sha256(entry).hexdigest()=="b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1"
    original,=re.findall(r'const START_CODE: &str = r#"(.*?)"#;',JOBS.read_text(),re.S)
    module=types.ModuleType("fixed_connected_source_controls")
    exec(compile(entry,"<retained-entry>","exec",dont_inherit=True,optimize=0),module.__dict__)
    exec(compile(raw,"<connected-entry-v2>","exec",dont_inherit=True,optimize=0),module.__dict__)
    projected=module.project_hia_connected_start(original)
    module.bind_hia_connected_exec(hashlib.sha256(raw).hexdigest(),hashlib.sha256(projected.encode()).hexdigest())
    selection={"schema":module._HC_PROTOCOL,"protocol":2,
        "source_sha256":hashlib.sha256(raw).hexdigest(),
        "projected_start_sha256":hashlib.sha256(projected.encode()).hexdigest(),
        "original_start_sha256":module._HC_ORIGINAL_START_SHA256,
        "reference_capture_sha256":module._HC_ORIGINAL_ENTRY_SHA256}
    return module,original,projected,selection

class ConnectedExecutionSourceTests(unittest.TestCase):
    def setUp(self):
        self.m,self.original,self.projected,self.selection=load_sources()
    def request(self):
        return {"hia_worker_exec_protocol":dict(self.selection),"platform":"linux",
            "execution_mode":"operator","args":[],"job_id":"inert-source-control","request_digest":"a"*64}
    def child(self,deadline=None):
        child=self.m.HiaConnectedWorkerChild(None,None)
        child.pid=123456789
        child._exec_stop_owned=True
        child.connected_exec_receipt={"original_deadline_monotonic":deadline or time.monotonic()+20,
            "first_business_instruction_released":False,"kernel_exec_stop":4}
        return child
    def test_projection_keeps_complete_old_launch_and_single_explicit_boundary(self):
        old=self.m._HC_START_OLD[1:-1];new=self.m._HC_START_NEW[1:-1]
        self.assertEqual(self.projected.replace(new,old,1),self.original)
        self.assertEqual(self.projected.count(new),1)
        node=ast.parse(textwrap.dedent(new)).body[0]
        self.assertIsInstance(node,ast.If)
        self.assertEqual(ast.dump(ast.Module(body=node.orelse,type_ignores=[]),include_attributes=False),
            ast.dump(ast.parse(textwrap.dedent(old)),include_attributes=False))
        self.assertLess(new.index("child = prepare_hia_connected_worker"),new.index("release_hia_connected_worker(child"))
    def test_complete_original_projection_changes_are_refused(self):
        for value in (self.original+"\n",self.original.replace("start_new_session=True","start_new_session=False"),self.projected):
            with self.assertRaises(ValueError):self.m.project_hia_connected_start(value)
    def test_explicit_selection_is_closed_and_compiled(self):
        self.assertEqual(self.m._hc_selection(self.request()),self.selection)
        values=[None,{},dict(self.selection,protocol=True),dict(self.selection,protocol=1),
            dict(self.selection,fallback="sealed-v1")]
        values += [dict(self.selection,**{name:"f"*64}) for name in
            ("source_sha256","projected_start_sha256","original_start_sha256","reference_capture_sha256")]
        with mock.patch.object(self.m._hc_os,"fork",side_effect=AssertionError("must not fork")) as fork:
            for value in values:
                request=self.request();request["hia_worker_exec_protocol"]=value
                with self.assertRaises(ValueError):self.m._hc_selection(request)
            fork.assert_not_called()
    def test_unknown_platform_or_authority_never_selects_connected_execution(self):
        for key,value in (("platform","darwin"),("execution_mode","system")):
            request=self.request();request[key]=value
            with self.assertRaises(ValueError):self.m._hc_selection(request)
    def test_compiled_source_cannot_be_rebound(self):
        self.m.bind_hia_connected_exec(self.selection["source_sha256"],self.selection["projected_start_sha256"])
        with self.assertRaises(ValueError):
            self.m.bind_hia_connected_exec("f"*64,self.selection["projected_start_sha256"])
    def test_expired_or_cancelled_release_does_not_detach(self):
        for child,cancelled in ((self.child(time.monotonic()-1),lambda:False),(self.child(),lambda:True)):
            with mock.patch.object(self.m,"_hc_ptrace") as ptrace:
                with self.assertRaises((TimeoutError,RuntimeError)):
                    self.m.release_hia_connected_worker(child,child.connected_exec_receipt["original_deadline_monotonic"],cancelled)
                ptrace.assert_not_called()
                self.assertTrue(child._exec_stop_owned)
    def test_verified_release_is_single_use_and_uses_same_absolute_deadline(self):
        child=self.child();deadline=child.connected_exec_receipt["original_deadline_monotonic"]
        with mock.patch.object(self.m,"_hc_ptrace") as ptrace:
            self.m.release_hia_connected_worker(child,deadline,lambda:False)
            ptrace.assert_called_once_with(self.m._HC_DETACH,child.pid)
            self.assertFalse(child._exec_stop_owned)
            self.assertTrue(child.connected_exec_receipt["first_business_instruction_released"])
            self.assertFalse(child.connected_exec_receipt["released_after_deadline"])
            with self.assertRaises(ValueError):self.m.release_hia_connected_worker(child,deadline,lambda:False)
            self.assertEqual(ptrace.call_count,1)
    def test_failed_detach_is_not_retried_and_original_error_is_retained(self):
        child=self.child();deadline=child.connected_exec_receipt["original_deadline_monotonic"]
        failure=OSError(5,"inert ptrace refusal")
        with mock.patch.object(self.m,"_hc_ptrace",side_effect=failure) as ptrace:
            with self.assertRaises(OSError) as result:self.m.release_hia_connected_worker(child,deadline,lambda:False)
            self.assertIs(result.exception,failure)
            self.assertFalse(child._exec_stop_owned)
            self.assertFalse(child.connected_exec_receipt["first_business_instruction_released"])
            with self.assertRaises(ValueError):self.m.release_hia_connected_worker(child,deadline,lambda:False)
            self.assertEqual(ptrace.call_count,1)
    def test_lost_child_custody_never_signals_a_reused_numeric_pid(self):
        child=self.child()
        with mock.patch.object(self.m._hc_os,"waitpid",side_effect=ChildProcessError), \
             mock.patch.object(self.m._hc_os,"kill") as kill, \
             mock.patch.object(self.m._hc_signal,"pidfd_send_signal") as pid_signal:
            with self.assertRaises(RuntimeError):self.m._hc_cleanup(child,None,time.monotonic()+3)
            kill.assert_not_called();pid_signal.assert_not_called()
    def test_already_reaped_child_does_not_restart_cleanup_deadline(self):
        child=self.child();child._reaped=True;child.returncode=0
        with self.assertRaises(ValueError):self.m._hc_cleanup(child,None,time.monotonic()-1)
    def test_duck_typed_capture_is_refused_before_process_creation(self):
        with mock.patch.object(self.m._hc_os,"fork") as fork:
            with self.assertRaises(ValueError):
                self.m.prepare_hia_connected_worker(types.SimpleNamespace(),self.request(),{},-1,lambda:None,-1,lambda *a:None,lambda:False)
            fork.assert_not_called()
    def test_prelaunch_fdopen_failures_close_every_owned_pipe_and_keep_primary(self):
        for fail_at in (1,2):
            with self.subTest(fail_at=fail_at),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/"inert";path.write_bytes(b"not executable")
                fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
                data=b"not executable";info=os.fstat(fd);opened=[fd];published=[]
                selected=self.m.HiaCapturedWorkerEntry(-1,-1,-1,"a"*64,"b"*64,"c"*64,time.monotonic()+10)
                cwd=os.open(tmp,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
                real_pipe=os.pipe2;real_fdopen=os.fdopen;count=[0]
                failure=OSError(5,"inert fdopen refusal")
                def pipe(flags):
                    pair=real_pipe(flags);opened.extend(pair);return pair
                def fdopen(*args,**kwargs):
                    count[0]+=1
                    if count[0]==fail_at:raise failure
                    return real_fdopen(*args,**kwargs)
                context={"status":{"NoNewPrivs":"1"},"profile":"inert"}
                try:
                    with mock.patch.object(self.m,"_hc_context",return_value=context), \
                         mock.patch.object(self.m,"_hc_copy",return_value=(fd,data,info,info)), \
                         mock.patch.object(self.m._hc_os,"pipe2",side_effect=pipe), \
                         mock.patch.object(self.m._hc_os,"fdopen",side_effect=fdopen), \
                         mock.patch.object(self.m._hc_os,"fork",side_effect=AssertionError("must not fork")) as fork:
                        with self.assertRaises(OSError) as caught:
                            self.m.prepare_hia_connected_worker(selected,self.request(),{},cwd,lambda:None,cwd,
                                lambda name,value:published.append((name,value)),lambda:False)
                        self.assertIs(caught.exception,failure)
                        fork.assert_not_called()
                    self.assertEqual(published[0][0],"worker-connected-exec-refusal.json")
                    self.assertEqual(published[0][1]["cleanup"],{"original_child_reaped":True,"child_created":False})
                    for number in opened:
                        with self.assertRaises(OSError):os.fstat(number)
                finally:
                    os.close(cwd)
                    for number in opened:
                        try:os.close(number)
                        except OSError:pass
    def captured_assessor(self):
        node=next(node for node in ast.parse(QUALIFIER.read_bytes()).body
            if isinstance(node,ast.FunctionDef) and node.name=="assess_connected_capture")
        def require(value,message):
            if not value:raise ValueError(message)
        namespace={"require":require,"os":os,"signal":signal}
        exec(compile(ast.Module(body=[node],type_ignores=[]),"<captured-assessor>","exec"),namespace)
        return namespace["assess_connected_capture"]
    def receipt_pair(self):
        context={"pid":1234,"parent_pid":5678,"process_group":1234,"session":1234,
            "start_ticks":"100","status":{"NoNewPrivs":"1"},"profile":"inert",
            "namespaces":{"user":"inert","mnt":"inert","pid":"inert","cgroup":"inert"},"cgroup":"inert"}
        image={"bytes":976,"sha256":"d"*64,"device":1,"inode":2,"uid":1000,"gid":1000,"mode":0o500,"links":1}
        entry={"entry_sha256":"d"*64,"stdin_sha256":"c"*64,"subject_sha256":"b"*64,
            "job_id":"synthetic-only","request_digest":"a"*64,"image_bytes":976,"original_deadline_monotonic":20.0}
        prepared={"schema":"hepta.hia.worker-connected-exec-custody.v2","selection":self.selection,
            "job_id":entry["job_id"],"request_digest":entry["request_digest"],"subject_sha256":entry["subject_sha256"],
            "reference_entry_sha256":entry["entry_sha256"],"stdin_sha256":entry["stdin_sha256"],
            "original_deadline_monotonic":20.0,"protocol":2,"gate_opened":True,"ptrace_seized":True,
            "first_business_instruction_released":False,"parent_security_context":context,
            "sealed_reference":dict(image,seals=15),"connected_image":image,
            "entry_capture_schema":"hepta.hia.worker-release-entry-capture.v1","child_birth":context,
            "pidfd_opened":True,"ptrace_options":0x100010,"initial_wait_status":(4<<16)|(signal.SIGTRAP<<8)|0x7f,
            "child":context,"mapped_image":image,"kernel_write_open_errno":26,"kernel_exec_stop":4,
            "capture_complete_monotonic":10.0}
        released=dict(prepared,release_submitted_monotonic=11.0,ptrace_detach_returned=True,
            first_business_instruction_released=True,release_returned_monotonic=12.0,released_after_deadline=False)
        return {"actual_sealed_worker_exec":False,"entry":entry,"original_child":{"pid":1234},
            "origin":{"supervisor_pid":5678},"connected_exec_custody":{"prepared":prepared,"released":released}}
    def test_captured_assessor_requires_complete_original_pair(self):
        from copy import deepcopy
        check=self.captured_assessor();row=self.receipt_pair()
        self.assertTrue(check(row,self.selection))
        for key in ("prepared","released"):
            for field in list(row["connected_exec_custody"][key]):
                changed=deepcopy(row);del changed["connected_exec_custody"][key][field]
                with self.subTest(key=key,field=field),self.assertRaises(ValueError):check(changed,self.selection)
        changed=deepcopy(row);changed["connected_exec_custody"]["prepared"]["unchecked"]=True
        with self.assertRaises(ValueError):check(changed,self.selection)
    def test_captured_assessor_rejects_changed_image_policy_or_source_binding(self):
        from copy import deepcopy
        check=self.captured_assessor()
        for field,value in (("kernel_write_open_errno",13),("ptrace_options",0x10),
                            ("kernel_exec_stop",3),("pidfd_opened",False),("gate_opened",False)):
            row=deepcopy(self.receipt_pair())
            for key in ("prepared","released"):row["connected_exec_custody"][key][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):check(row,self.selection)
        for field in ("entry_sha256","stdin_sha256","subject_sha256","request_digest"):
            row=deepcopy(self.receipt_pair());row["entry"][field]="f"*64
            with self.subTest(field=field),self.assertRaises(ValueError):check(row,self.selection)
        row=deepcopy(self.receipt_pair());row["actual_sealed_worker_exec"]=True
        with self.assertRaises(ValueError):check(row,self.selection)
    def test_captured_assessor_refuses_nonfinite_or_late_original_deadline(self):
        check=self.captured_assessor()
        for value in (float("nan"),float("inf"),20.0,21.0,True):
            row=self.receipt_pair()
            row["connected_exec_custody"]["released"]["release_returned_monotonic"]=value
            with self.subTest(value=value),self.assertRaises(ValueError):check(row,self.selection)
    def test_same_physical_regular_image_requires_full_bytes_and_exact_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"inert-image";raw=b"A"*184
            path.write_bytes(raw);path.chmod(0o500)
            fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
            try:
                accepted,info=self.m._hc_image(fd,hashlib.sha256(raw).hexdigest(),time.monotonic()+3,lambda:False)
                self.assertEqual(accepted,raw)
                self.assertEqual(info.st_ino,path.stat().st_ino)
                with self.assertRaises(ValueError):self.m._hc_image(fd,"f"*64,time.monotonic()+3,lambda:False)
                path.chmod(0o400)
                with self.assertRaises(ValueError):self.m._hc_image(fd,hashlib.sha256(raw).hexdigest(),time.monotonic()+3,lambda:False)
            finally:os.close(fd)
    def test_hardlinked_or_oversized_image_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"inert-image";path.write_bytes(b"A"*184);path.chmod(0o500)
            os.link(path,Path(tmp)/"second")
            fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
            try:
                with self.assertRaises(ValueError):self.m._hc_image(fd,hashlib.sha256(b"A"*184).hexdigest(),time.monotonic()+3,lambda:False)
            finally:os.close(fd)
            (Path(tmp)/"second").unlink();path.chmod(0o600)
            with path.open("wb") as stream:stream.truncate((1<<20)+1)
            path.chmod(0o500);fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
            try:
                with self.assertRaises(ValueError):self.m._hc_image(fd,"f"*64,time.monotonic()+3,lambda:False)
            finally:os.close(fd)
    def test_prepared_child_cannot_release_under_a_different_deadline(self):
        child=self.child()
        with mock.patch.object(self.m,"_hc_ptrace") as ptrace:
            with self.assertRaises(ValueError):
                self.m.release_hia_connected_worker(child,child.connected_exec_receipt["original_deadline_monotonic"]+1,lambda:False)
            ptrace.assert_not_called()
            self.assertTrue(child._exec_stop_owned)

if __name__=="__main__":
    unittest.main()
