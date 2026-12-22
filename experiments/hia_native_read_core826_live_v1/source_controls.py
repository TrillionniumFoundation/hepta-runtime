"""Source controls: private synthetic Python children; no Runtime/native/service."""
import argparse
import base64
import copy
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode=True
HERE=Path(__file__).absolute().parent
sys.path.insert(0,str(HERE))
import live_read_protocol as p
import live_read_capture as capture
import live_read_transport as transport
import live_read_source_fixtures as f
import qualify_live_read as live
import run_owned_live_read as outer
FIXTURES=None

class Protocol(unittest.TestCase):
    def test_synthetic_rust_golden_both_features(self):
        report,runtime,tree,logs=f.rust_gate()
        value=p.check_runtime_gate(report,runtime,tree,logs)
        self.assertTrue(value["both_feature_digest_equality_golden"])
        self.assertFalse(value["rust_start_bytes_exported"])
        self.assertFalse(value["release_binary_qualified"])

    def test_binary_or_cancelled_gate_cannot_authorize_live(self):
        for key,value in (("runtime_binary",None),("passed",False),("cancelled",True),("source_after",False)):
            report,runtime,tree,logs=f.rust_gate();report[key]=value
            with self.subTest(key=key),self.assertRaises((p.Refusal,TypeError)):
                p.check_runtime_gate(report,runtime,tree,logs)

    def test_golden_raw_log_wrong_pin_and_missing_pass_refuse(self):
        report,runtime,tree,logs=f.rust_gate()
        logs["nextest-all-features"]["stderr"]+=b"unbound\n"
        with self.assertRaises(p.Refusal):p.check_runtime_gate(report,runtime,tree,logs)
        report,runtime,tree,logs=f.rust_gate()
        logs["nextest-all-features"]["stderr"]=b"tests passed\n"
        report["commands"][0]["logs"]["stderr"]=p.pin(b"tests passed\n")
        with self.assertRaises(p.Refusal):p.check_runtime_gate(report,runtime,tree,logs)

    def test_rust_feature_and_retries_cannot_drift(self):
        for flag,value in (("--test-threads","2"),("--retries","1"),("--all-features","--no-default-features")):
            report,runtime,tree,logs=f.rust_gate();argv=report["commands"][0]["argv"]
            argv[argv.index(flag)+(0 if flag=="--all-features" else 1)]=value
            with self.subTest(flag=flag),self.assertRaises(p.Refusal):p.check_runtime_gate(report,runtime,tree,logs)

    def test_continuation_preserves_two_original_cancellations(self):
        values=f.continuation()
        self.assertTrue(p.check_runtime_gate(*values)["prior_cancelled_execution_preserved"])
        for key,value in (("budget_seconds",9000),("prior_two_original_source_after_recorded",True),
                          ("automatic_retry",True),("aggregate_elapsed_seconds",9001)):
            changed=list(copy.deepcopy(values));changed[0][key]=value
            with self.subTest(key=key),self.assertRaises(p.Refusal):p.check_runtime_gate(*changed)
        values=list(f.continuation());values[4]["exit"]+=b"\n"
        with self.assertRaises(p.Refusal):p.check_runtime_gate(*values)

    def test_filtered_or_altered_nextest_command_cannot_authorize_live(self):
        for suffix in (["-E","test(native_read)"],["--filter-expr","all()"],["--fail-fast"]):
            report,runtime,tree,logs=f.rust_gate()
            report["commands"][0]["argv"]+=suffix
            with self.subTest(suffix=suffix),self.assertRaises(p.Refusal):
                p.check_runtime_gate(report,runtime,tree,logs)
        report,runtime,tree,logs=f.rust_gate();report["commands"][0]["argv"].remove("--no-fail-fast")
        with self.assertRaises(p.Refusal):p.check_runtime_gate(report,runtime,tree,logs)

    def test_full_nextest_summary_and_complete_pass_inventory_are_required(self):
        for variant in ("missing_summary","failure_summary","wrong_count","truncated_line","hidden_failure"):
            report,runtime,tree,logs=f.rust_gate();name="nextest-all-features"
            raw=logs[name]["stderr"]
            if variant=="missing_summary":raw=raw[:raw.index(b"Summary")]
            elif variant=="failure_summary":raw=raw.replace(b"2 passed",b"2 passed, 1 failed")
            elif variant=="wrong_count":raw=raw.replace(b"2 tests run: 2 passed",b"3 tests run: 3 passed")
            elif variant=="truncated_line":raw=raw[:-1]
            else:raw=b"FAIL [0.001s] fixture::unreported_failure\n"+raw
            logs[name]["stderr"]=raw;report["commands"][0]["logs"]["stderr"]=p.pin(raw)
            with self.subTest(variant=variant),self.assertRaises(p.Refusal):
                p.check_runtime_gate(report,runtime,tree,logs)

    def test_runtime_pair_contract_cannot_select_helper_as_business(self):
        value={"schema":"hepta.runtime.release-pair.v1","profile":"linux-x86_64-core-runtime.v1",
          "core":{"repository":"TrillionniumFoundation/Hepta",**p.BUSINESS_SOURCE["core"]}}
        self.assertEqual(p.check_business_pair(p.wire(value)),p.BUSINESS_SOURCE["core"])
        value["core"].update(p.HELPER_CORE)
        with self.assertRaises(p.Refusal):p.check_business_pair(p.wire(value))

    def test_canonical_and_duplicate_fields(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x": 1}\n'):
            with self.subTest(raw=raw),self.assertRaises((p.Refusal,ValueError)):p.decode(raw,canonical=True)
        self.assertEqual(p.decode(b'{"x":1}\n',canonical=True),{"x":1})

    def test_three_seconds_includes_fork_reap_and_eof(self):
        value=f.process();self.assertEqual(p.check_native_process(value,b"fixture\n",b"")["native_calls"],1)
        for name,changed in (("completed_monotonic",13.0),("child_reaped_monotonic",13.1),
                             ("fork_returned_monotonic",9.9),("deadline_monotonic",14.0),
                             ("completed_monotonic",float("inf"))):
            v=copy.deepcopy(value);v[name]=changed
            with self.subTest(name=name),self.assertRaises(p.Refusal):p.check_native_process(v,b"fixture\n",b"")

    def test_partial_output_and_live_input_writer_refuse(self):
        for key in ("output_complete","child_reaped","completed"):
            v=f.process();v[key]=False
            with self.subTest(key=key),self.assertRaises(p.Refusal):p.check_native_process(v,b"fixture\n",b"")
        v=f.process();v["input_pipe"]["writer_alive"]=True
        with self.assertRaises(p.Refusal):p.check_native_process(v,b"fixture\n",b"")
        v=f.process();v["output_eof"]["stderr"]=False
        with self.assertRaises(p.Refusal):p.check_native_process(v,b"fixture\n",b"")

    def test_original_three_zeros_and_same_fd_removal(self):
        value=f.cleanup()
        self.assertTrue(p.check_cleanup(value,{"invocation_id":"1"*32})["same_held_descriptors"])
        for where in ("terminal_zero","before_cleanup_zero","removed"):
            v=copy.deepcopy(value)
            if where=="terminal_zero":v[where][0]["kernel"]["directory"]["inode"]+=1
            else:v[where]["kernel"]["directory"]["inode"]+=1
            with self.subTest(where=where),self.assertRaises(p.Refusal):
                p.check_cleanup(v,{"invocation_id":"1"*32})

    def test_zero_missing_replacement_and_same_path_cannot_pass(self):
        for variant in ("zero_count","population","errno","missing_identity","replacement"):
            v=f.cleanup()
            if variant=="zero_count":v["terminal_zero"].pop()
            elif variant=="population":v["before_cleanup_zero"]["kernel"]["events"]["populated"]="1"
            elif variant=="errno":v["removed"]["kernel"]["original_path_errno"]=13
            elif variant=="missing_identity":
                del v["initial"]["directory"]["inode"]
                del v["removed"]["kernel"]["directory"]["inode"]
            else:v["removed"]["manager"]["InvocationID"]="f"*32
            with self.subTest(variant=variant),self.assertRaises((p.Refusal,KeyError)):
                p.check_cleanup(v,{"invocation_id":"1"*32})

    def test_complete_synthetic_success_proof_and_release(self):
        values=f.proof_fixture()
        value=p.check_success_proof(*values)
        self.assertEqual(value["native_outcome"],4)
        self.assertEqual(value["lease"]["state"],3)
        self.assertIn("socket",value["keeper"])
        self.assertNotIn("nonce",value["keeper"])

    def test_success_cannot_relabel_failure_or_foreign_owner(self):
        for name,change in (
            ("failure_schema",lambda proof:proof.update(schema="hepta.hia.worker-terminal-custody-proof.v1")),
            ("failure_scope",lambda proof:proof.update(manager_scope="system-manager-owned-parent-sudo-n-v1")),
            ("foreign_owner",lambda proof:proof["bindings"].update(owner_key="hia-agent-"+"f"*64)),
            ("wrong_image",lambda proof:proof.update(terminal_image_sha256="f"*64))):
            values=list(f.proof_fixture());proof=p.decode(values[0]);change(proof);values[0]=p.wire(proof,True)
            with self.subTest(name=name),self.assertRaises(p.Refusal):p.check_success_proof(*values)

    def test_success_operation_outcome_and_original_packet_are_closed(self):
        for offset,value in ((0,ord("F")),(24,1),(32,1),(40,1),(64,9),(96,9)):
            values=list(f.proof_fixture());proof=p.decode(values[0])
            raw=bytearray.fromhex(proof["native_result_hex"]);raw[offset]=value
            proof["native_result_hex"]=raw.hex();values[0]=p.wire(proof,True)
            with self.subTest(offset=offset),self.assertRaises(p.Refusal):p.check_success_proof(*values)
        values=list(f.proof_fixture());proof=p.decode(values[0]);raw=bytearray.fromhex(proof["terminal_request_hex"])
        raw[710]^=1;proof["terminal_request_hex"]=raw.hex();proof["observations"]["input_sha256"]=p.sha(raw)
        values[0]=p.wire(proof,True)
        with self.assertRaises(p.Refusal):p.check_success_proof(*values)

    def test_pending_or_other_lease_is_not_release(self):
        for offset,value in ((448,2),(320,19),(416,19)):
            values=list(f.proof_fixture());raw=bytearray(values[5]);raw[offset]=value;values[5]=bytes(raw)
            with self.subTest(offset=offset),self.assertRaises(p.Refusal):p.check_success_proof(*values)

    def actual_staging_inputs(self):
        names={"config":"runtime-config.json","subject":"subject.json","profile":"profile.json",
          "entry":"entry.json","ledger":"ledger.json","artifacts":"ARTIFACTS.json",
          "staging":"STAGING.json","success_manifest":"success-manifest.original.json"}
        return {name:(FIXTURES/file).read_bytes() for name,file in names.items()}
    def test_actual_complete_qualification_constructor_is_source_only(self):
        raw=self.actual_staging_inputs()
        with tempfile.TemporaryDirectory() as directory:
            folder=Path(directory);inputs=folder/"inputs";inputs.mkdir()
            plan={"driver_sources":{},"local_inputs":{}}
            for name in live.DRIVER_FILES:
                path=HERE/name;plan["driver_sources"][name]={"path":str(path),**p.pin(path.read_bytes())}
            for name,data in raw.items():
                path=inputs/(name+".json");path.write_bytes(data)
                plan["local_inputs"][name]={"path":str(path),**p.pin(data)}
            with mock.patch.object(transport,"Session",side_effect=AssertionError("source-only constructor launched Runtime")),\
                 mock.patch.object(transport,"readonly_ssh",side_effect=AssertionError("source-only constructor contacted host")):
                observed=live.Qualification(plan,folder,time.monotonic()+3)
            self.assertIsNone(observed.session)
            self.assertEqual(observed.profile,p.decode(raw["profile"]))
            self.assertEqual(observed.ledger,p.decode(raw["ledger"]))
            self.assertEqual(observed.calls,[])
            self.assertEqual(observed.local_raw,raw)
    def test_actual_staging_scope_pins_and_false_authority_refuse_drift(self):
        raw=self.actual_staging_inputs()
        def check(value):
            return live.admit_staging(value,p.decode(value["config"]),p.decode(value["profile"]),p.decode(value["ledger"]))
        self.assertEqual(check(raw)["scope"],p.STAGING_SCOPE)
        for field,value in (("scope",p.SCOPE),("scope","current82624-qualified"),
          ("runtime_binary_selected",True),("manager_success_qualified",True),("lease_released",True),
          ("remote_staging_written",True),("authority_sha256","0"*64)):
            changed=copy.deepcopy(raw);staging=p.decode(changed["staging"]);staging[field]=value
            changed["staging"]=p.wire(staging,True)
            with self.subTest(field=field,value=value),self.assertRaises(p.Refusal):check(changed)
        for name in ("subject","profile","ledger","entry","success_manifest"):
            changed=copy.deepcopy(raw);changed[name]+=b"\n"
            with self.subTest(name=name),self.assertRaises(p.Refusal):check(changed)
        changed=copy.deepcopy(raw);config=p.decode(changed["config"]);config["hosts"]["native-read-ai395"]["allowed_read_path_prefixes"].append("/foreign")
        changed["config"]=p.wire(config,True);staging=p.decode(changed["staging"])
        staging["outputs"]["runtime-config.json"]=p.pin(changed["config"]);changed["staging"]=p.wire(staging,True)
        with self.assertRaises(p.Refusal):check(changed)

    def test_actual_source_only_shapes_keep_original_pins(self):
        rows=p.decode((FIXTURES/"ROWS.json").read_bytes())
        for name,row in rows.items():p.check_pin((FIXTURES/name).read_bytes(),row)
        config=p.decode((FIXTURES/"runtime-config.json").read_bytes())
        profile=p.decode((FIXTURES/"profile.json").read_bytes())
        subject=p.decode((FIXTURES/"subject.json").read_bytes())
        self.assertEqual(config["hia_native_read"],profile)
        self.assertEqual(profile["identity"],subject["identity"])
        self.assertEqual(profile["limits"],p.LIMITS)
        self.assertEqual(profile["artifact_roots"],[])
        self.assertEqual(len(subject["installation"]["inventory"]["files"]),27)
        self.assertEqual(config["hia_worker_terminal"]["profile"],p.PROFILE)
        artifacts=p.decode((FIXTURES/"ARTIFACTS.json").read_bytes())
        self.assertEqual(artifacts["payloads"],{"text":p.pin(live.TEXT),"binary":p.pin(live.BINARY)})
        self.assertEqual(live.rpc_request("hia_resource_read",{"uri":"hia://artifacts/test","max_bytes":65536})[:2],
                         ("resources/read",{"uri":"hia://artifacts/test"}))

    def test_three_staging_source_domains_cannot_be_relabelled(self):
        for field,wrong in (("business_source",{"core":p.HELPER_CORE}),
          ("helper_core",p.NATIVE_SEED_SOURCE),("native_seed_source",p.HELPER_CORE)):
            raw=self.actual_staging_inputs();staging=p.decode(raw["staging"])
            staging[field]=copy.deepcopy(wrong);raw["staging"]=p.wire(staging,True)
            with self.subTest(field=field),self.assertRaisesRegex(p.Refusal,"source domains differ|seed domains differ"):
                live.admit_staging(raw,p.decode(raw["config"]),p.decode(raw["profile"]),p.decode(raw["ledger"]))

    def test_component_source_cannot_be_rebound_with_matching_staging(self):
        for name in p.COMPONENT_PRODUCERS:
            raw=self.actual_staging_inputs();subject=p.decode(raw["subject"]);staging=p.decode(raw["staging"])
            subject["evidence"][name]["producer"]=copy.deepcopy(p.HELPER_CORE)
            staging["component_evidence"]=copy.deepcopy(subject["evidence"])
            raw["subject"]=p.wire(subject);staging["original_inputs"]["evidence/selection-r1/subject.json"]=p.pin(raw["subject"])
            raw["staging"]=p.wire(staging,True)
            with self.subTest(component=name),self.assertRaisesRegex(p.Refusal,"component producers differ"):
                live.admit_staging(raw,p.decode(raw["config"]),p.decode(raw["profile"]),p.decode(raw["ledger"]))

    def test_public_resource_bound_and_missing_operation_refuse(self):
        with self.assertRaises(p.Refusal):live.rpc_request("hia_resource_read",{"uri":"x","max_bytes":1})
        with self.assertRaises(p.Refusal):live.pending_identity({"status":"unknown"})
        with self.assertRaises(p.Refusal):live.rpc_request("process_start",{})

    def test_outer_owner_no_reap_or_changed_budget_refuses(self):
        value={"status":"OWNED_PROCESS_COMPLETED","returncode":0,"supervisor_returncode":0,
            "qualification_seconds":150,"cleanup_seconds":3,"subreaper_enabled":True,
            "qualification_started":True,"exit_observed_before_deadline":True,"timed_out":False,
            "interrupted_signals":[],"event_overflow":False,
            "cleanup":{"complete":True,"observed_echild":True,"leader_reaped":True,
                       "deadline_exceeded":False,"errors":[],"remaining_direct_children":[]}}
        outer.completed_owner(value)
        for key,changed in (("qualification_seconds",151),("timed_out",True),("returncode",-9)):
            v=copy.deepcopy(value);v[key]=changed
            with self.subTest(key=key),self.assertRaises(p.Refusal):outer.completed_owner(v)


class Capture(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="live-read-capture-",dir=os.environ["TMPDIR"])
        self.root=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def file(self,name="input",raw=b"original",mode=0o600):
        path=self.root/name;path.write_bytes(raw);path.chmod(mode);return path

    def test_complete_pin_and_replacement_refuse(self):
        path=self.file();raw,row=capture.read(path,20,time.monotonic()+1)
        self.assertEqual(raw,b"original")
        with self.assertRaises(ValueError):capture.read(path,20,time.monotonic()+1,{"sha256":"f"*64})
        original=capture.open_path;calls=0
        def replace(name,*args,**kwargs):
            nonlocal calls
            calls+=1
            if calls==2:
                path.rename(self.root/"old");path.write_bytes(b"original");path.chmod(0o600)
            return original(name,*args,**kwargs)
        with mock.patch.object(capture,"open_path",replace),self.assertRaises(ValueError):
            capture.read(path,20,time.monotonic()+1)

    def test_fifo_symlink_and_hardlink_are_bounded_refusals(self):
        original=self.file()
        os.link(original,self.root/"hard")
        with self.assertRaises(ValueError):capture.read(original,20,time.monotonic()+1)
        (self.root/"hard").unlink()
        os.symlink(original,self.root/"link")
        with self.assertRaises(OSError):capture.read(self.root/"link",20,time.monotonic()+1)
        os.mkfifo(self.root/"fifo")
        start=time.monotonic()
        with self.assertRaises(ValueError):capture.read(self.root/"fifo",20,start+1)
        self.assertLess(time.monotonic()-start,0.5)

    def test_missing_root_cannot_be_observed_as_empty_state(self):
        with self.assertRaises(FileNotFoundError):
            capture.dispatch({"schema":"hepta.native-read.live-readonly-request.v1",
                              "operation":"tree","root":str(self.root/"missing")})

    def test_full_git_snapshot_checks_extra_file_and_blob(self):
        tree=self.root/"source";tree.mkdir(mode=0o700)
        path=tree/"a.py";path.write_bytes(b"pass\n");path.chmod(0o644)
        blob=hashlib.sha1(b"blob 5\0pass\n").hexdigest()
        rows=[{"path":"a.py","mode":"100644","bytes":5,"blob":blob}]
        expected=capture.tree_hash(rows)
        self.assertEqual(capture.snapshot(tree,rows,expected,time.monotonic()+1)[0]["sha256"],p.sha(b"pass\n"))
        (tree/"extra").write_bytes(b"")
        with self.assertRaises(ValueError):capture.snapshot(tree,rows,expected,time.monotonic()+1)
        (tree/"extra").unlink();path.write_bytes(b"fail\n")
        with self.assertRaises(ValueError):capture.snapshot(tree,rows,expected,time.monotonic()+1)

    def test_installed_all_twenty_seven_members_and_mode(self):
        tree=self.root/"installed";tree.mkdir(mode=0o700)
        files=[]
        for index in range(27):
            path=tree/str(index);path.write_bytes(bytes([index]));path.chmod(0o400)
            files.append({"path":str(index),"mode":0o400,**p.pin(bytes([index]))})
        request={"schema":"hepta.native-read.live-readonly-request.v1","operation":"installed",
                 "root":str(tree),"inventory":{"files":files,"directories":[{"path":"","mode":0o700}]}}
        self.assertEqual(len(capture.dispatch(request)["installed"]),27)
        (tree/"extra").write_bytes(b"")
        with self.assertRaises(ValueError):capture.dispatch(request)
        (tree/"extra").unlink();(tree/"0").chmod(0o600)
        with self.assertRaises(ValueError):capture.dispatch(request)

class Transport(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="live-read-pipes-",dir=os.environ["TMPDIR"])
        self.root=Path(self.temp.name);self.counter=0;self.sessions=[]
    def tearDown(self):
        for session in self.sessions:
            try:session.close(RuntimeError("source fixture cleanup"))
            except BaseException:pass
        self.temp.cleanup()

    def session(self,kind="normal",initialize=True,role="source-fixture",seconds=10):
        self.counter+=1
        script=self.root/("peer-%d.py"%self.counter)
        source="""import json,sys,time
KIND=%r
for raw in sys.stdin.buffer:
 q=json.loads(raw)
 if 'id' not in q: continue
 if q.get('method')=='initialize':
  result={'protocolVersion':'2025-03-26','capabilities':{},'serverInfo':{'name':'source-fixture','version':'1'}}
 else:
  if KIND=='partial':
   sys.stdout.buffer.write(b'partial');sys.stdout.buffer.flush()
   sys.stderr.buffer.write(b'original-partial-stderr');sys.stderr.buffer.flush()
   sys.stdin.buffer.read();break
  if KIND=='wrong-id':
   print(json.dumps({'jsonrpc':'2.0','id':q['id']+1,'result':{}}),flush=True);continue
  if KIND=='duplicate':
   print('{"jsonrpc":"2.0","id":%%d,"result":{},"result":{}}'%%q['id'],flush=True);continue
  result={'echo':q.get('params'),'fixture_only':True}
 print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':result},separators=(',',':')),flush=True)
"""%kind
        script.write_text(source);script.chmod(0o600)
        session=transport.Session([sys.executable,"-I","-B",str(script)],cwd=str(self.root),
            environment={"PATH":"","LANG":"C","LC_ALL":"C"},output=self.root/("session-%d"%self.counter),
            deadline=time.monotonic()+seconds,initialize=initialize,role=role)
        self.sessions.append(session);return session

    def test_real_three_pipes_and_exact_original_request(self):
        session=self.session()
        self.assertEqual(session.rpc("source/echo",{"x":"中文"})["echo"],{"x":"中文"})
        session.close()
        self.assertEqual(session.receipt["returncode"],0)
        self.assertTrue(session.receipt["child_reaped"] and session.receipt["echild_confirmed"])
        self.assertFalse(session.receipt["runtime_process_started"])
        request=(session.output/"rpc-002.request.json").read_bytes()
        self.assertIn(request,(session.output/"stdin.bin").read_bytes())
        self.assertTrue(all(session.receipt["output_eof"].values()))

    def test_wrong_id_and_duplicate_json_never_retry(self):
        for kind in ("wrong-id","duplicate"):
            session=self.session(kind)
            with self.subTest(kind=kind),self.assertRaises(p.Refusal):session.rpc("source/echo",{})
            session.close()
            self.assertEqual(len(list(session.output.glob("rpc-*.request.json"))),2)
            self.assertFalse(session.receipt["automatic_retry"])

    def test_partial_streams_survive_original_deadline(self):
        session=self.session("partial")
        # Observe the peer's original partial bytes before testing a read deadline.
        # This separates pipe preservation from scheduler-dependent request delivery.
        session._send({"jsonrpc":"2.0","id":2,"method":"source/echo","params":{}},session.deadline)
        while b"partial" not in session.pending or session.counts["stderr"]<len(b"original-partial-stderr"):
            session._pump(session.deadline)
        session.deadline=time.monotonic()+0.12
        with self.assertRaises((p.Refusal,TimeoutError)):session._message(session.deadline)
        session.close()
        self.assertEqual((session.output/"stdout.bin").read_bytes().splitlines()[-1],b"partial")
        self.assertEqual((session.output/"stderr.bin").read_bytes(),b"original-partial-stderr")
        self.assertTrue(session.receipt["echild_confirmed"])

    def test_observer_two_megabytes_is_separate_from_public_request(self):
        request={"jsonrpc":"2.0","id":1,"method":"source","params":{"rows":"x"*(700<<10)}}
        session=self.session(initialize=False)
        with self.assertRaises(p.Refusal):session._send(request,session.deadline)
        session.close()
        observer=self.session(initialize=False,role="readonly-ssh")
        observer._send(request,observer.deadline)
        self.assertEqual(len(observer._message(observer.deadline)["result"]["echo"]["rows"]),700<<10)
        observer.close()
        self.assertEqual(observer.receipt["request_frame_bytes"],2<<20)

    def test_original_primary_survives_secondary_receipt_enospc(self):
        session=self.session()
        primary=TimeoutError("original observation deadline")
        original_save=transport.save
        def save(path,raw):
            if str(path).endswith(".receipt.json"):raise OSError(errno.ENOSPC,"receipt fixture full")
            return original_save(path,raw)
        with mock.patch.object(session,"_message",side_effect=primary),mock.patch.object(transport,"save",save):
            with self.assertRaises(TimeoutError) as found:session.rpc("source/echo",{})
        self.assertIs(found.exception,primary)
        self.assertTrue(any("receipt" in note for note in primary.__notes__))
        session.close(primary)
        self.assertTrue(session.receipt["echild_confirmed"])

    def test_initial_fd_setup_failure_reaps_same_child(self):
        original=os.set_blocking;calls=0;before=set(os.listdir("/proc/self/fd"))
        def fail_first(fd,blocking):
            nonlocal calls
            calls+=1
            if calls==1:raise OSError(errno.EMFILE,"source fixture")
            return original(fd,blocking)
        with mock.patch.object(transport.os,"set_blocking",fail_first),self.assertRaises(OSError):
            self.session(initialize=False)
        receipt=p.decode((self.root/"session-1/RECEIPT.json").read_bytes())
        self.assertTrue(receipt["child_reaped"] and receipt["echild_confirmed"])
        self.assertEqual(set(os.listdir("/proc/self/fd")),before)

    def test_selector_close_failure_does_not_skip_pipes_or_reap(self):
        session=self.session();original=session.selector.close
        try:
            with mock.patch.object(session.selector,"close",side_effect=OSError(errno.EIO,"selector fixture")):
                with self.assertRaises(RuntimeError):session.close()
            self.assertTrue(session.receipt["child_reaped"] and session.receipt["echild_confirmed"])
            self.assertTrue(all(stream.closed for stream in session.streams.values()))
            self.assertTrue(all(stream.closed for stream in session.logs.values()))
        finally:original()

def main():
    global FIXTURES
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--fixtures",required=True)
    parser.add_argument("--output",required=True)
    args=parser.parse_args();FIXTURES=Path(args.fixtures)
    suite=unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result=unittest.TextTestRunner(stream=sys.stderr,verbosity=2).run(suite)
    report={"schema":"hepta.native-read-live-driver-source-controls.v1","tests_run":result.testsRun,
        "failures":len(result.failures),"errors":len(result.errors),"skips":len(result.skipped),
        "passed":result.wasSuccessful() and not result.skipped,"native_target_entries":0,
        "runtime_binary_executed":False,"manager_invoked":False,"lease_acquired":False,
        "live_qualified":False,"cross_catalog_release_qualified":False,
        "fixtures":"synthetic wire + retained actual source data; never execution authority"}
    transport.save(args.output,p.wire(report,True))
    print(p.wire(report).decode(),end="")
    raise SystemExit(0 if report["passed"] else 1)

if __name__=="__main__":main()
