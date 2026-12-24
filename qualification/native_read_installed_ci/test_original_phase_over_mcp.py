#!/usr/bin/env python3
"""Inert protocol/file controls; no Runtime, HIA, manager or network execution."""
import argparse, errno, importlib.util, json, os, pathlib, queue, sys, tempfile, types, unittest
from unittest import mock
SOURCE=pathlib.Path(__file__).with_name("run_original_phase_over_mcp.py")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--source",type=pathlib.Path,required=True)
    a,rest=p.parse_known_args();SOURCE=a.source;sys.argv=[sys.argv[0],*rest]
spec=importlib.util.spec_from_file_location("_original_bridge_control",SOURCE)
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
class Controls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="bridge-inert-");self.root=pathlib.Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def stream(self,b):
        return {"offset":0,"next_offset":len(b),"size":len(b),"eof":True,"bytes_hex":b.hex(),"text":b.decode()}
    def fixture(self):
        report=b'{"inert":true}\n'
        c={"discriminator":"phase","value":"inert","report":str(self.root/"producer.json")}
        out=json.dumps({"status":"PASS","phase":"inert","report":c["report"],"bytes":len(report),"sha256":m.sha(report)}).encode()+b"\n"
        r={"job_id":"inert-job","stdout":self.stream(out),"stderr":self.stream(b"")}
        s={"job_id":"inert-job","state":"succeeded","exit_code":0,"cancelled":False,"timed_out":False,
           "output_complete":True,"output_durable":True,"terminal_publication_confirmed":True,
           "log_bytes":{n:{"seen":len(b),"stored":len(b)}for n,b in(("stdout",out),("stderr",b""))},
           "log_synced":{"stdout":True,"stderr":True},"log_truncated":{"stdout":False,"stderr":False},
           "log_errors":{"stdout":None,"stderr":None}}
        return s,r,c,report
    def check(self,v):return m.validate_terminal(v[0],v[1],"inert-job",v[2],v[3])
    def test_original_complete_shape(self):
        v=self.fixture();self.assertEqual(self.check(v)["sha256"],m.sha(v[3]))
    def test_failed_and_bool_exit(self):
        for k,x in(("state","failed"),("exit_code",False),("exit_code",1),("timed_out",True),("cancelled",True)):
            v=self.fixture();v[0][k]=x
            with self.assertRaises(ValueError):self.check(v)
    def test_publication_flags(self):
        for k in("output_complete","output_durable","terminal_publication_confirmed"):
            v=self.fixture();v[0][k]=False
            with self.assertRaises(ValueError):self.check(v)
    def test_original_job_identity(self):
        for i in(0,1):
            v=self.fixture();v[i]["job_id"]="other"
            with self.assertRaises(ValueError):self.check(v)
    def test_incomplete_stream(self):
        for k,x in(("offset",1),("offset",False),("eof",False),("size",1),("next_offset",0)):
            v=self.fixture();v[1]["stdout"][k]=x
            with self.assertRaises(ValueError):self.check(v)
    def test_original_bytes_text(self):
        v=self.fixture();v[1]["stdout"]["text"]="changed"
        with self.assertRaises(ValueError):self.check(v)
    def test_durable_log_fields(self):
        for k,x in(("log_synced",False),("log_truncated",True),("log_errors","fsync failure")):
            v=self.fixture();v[0][k]["stdout"]=x
            with self.assertRaises(ValueError):self.check(v)
    def test_seen_stored_exact_integers(self):
        for x in({"seen":0,"stored":0},{"seen":True,"stored":True}):
            v=self.fixture();v[0]["log_bytes"]["stdout"]=x
            with self.assertRaises(ValueError):self.check(v)
    def test_stderr_is_not_ignored(self):
        v=self.fixture();v[1]["stderr"]=self.stream(b"error\n");v[0]["log_bytes"]["stderr"]={"seen":6,"stored":6}
        with self.assertRaises(ValueError):self.check(v)
    def test_report_and_discriminator(self):
        for k,x in(("report",str(self.root/"other")),("value","other"),("discriminator","kind")):
            v=self.fixture();v[2][k]=x
            with self.assertRaises(ValueError):self.check(v)
        v=self.fixture()
        with self.assertRaises(ValueError):self.check((v[0],v[1],v[2],v[3]+b"changed"))
    def test_completion_extra_fields(self):
        v=self.fixture();o=json.loads(v[1]["stdout"]["text"]);o["passed"]=True;b=json.dumps(o).encode()
        v[1]["stdout"]=self.stream(b);v[0]["log_bytes"]["stdout"]={"seen":len(b),"stored":len(b)}
        with self.assertRaises(ValueError):self.check(v)

    def config(self):
        return {"state_dir":str(self.root/"controller"),"hosts":{"ci":{"execution_mode":"operator",
            "platform":"linux","allow_execute":True,"allow_job_network":True,"allow_detached_fallback":False,
            "ssh_config_file":str(self.root/"ssh/config"),"ssh_target":"ssh://inert@127.0.0.1:22022",
            "remote_state_dir":str(self.root/"jobs")}}}
    def input(self):
        exe=str(self.root/"python");entry=str(self.root/"observer.py")
        return {"schema":m.SCHEMA+".input","driver":{},"binary":{},"build_receipt":{},
            "runtime_source":{},"core_source":{},"runtime_config":{},"host":"ci",
            "command":{"host":"ci","executable":exe,"args":["-I","-B",entry],"cwd":str(self.root),
            "env":{"PYTHONDONTWRITEBYTECODE":"1"},"timeout_seconds":60,"cpu_quota_percent":100,
            "memory_max_bytes":2<<30,"nice":19,"idempotency_key":"hia-ci-producer-inert-1"},
            "command_inputs":[{"path":p,"bytes":0,"sha256":"0"*64}for p in(exe,entry)],
            "producer_owner":{"qualification_seconds":20,"cleanup_seconds":3},
            "completion":{"discriminator":"kind","value":"inert","report":str(self.root/"report")},
            "output":str(self.root/"new")}
    def test_payload_exact_original(self):
        raw=' { "job_id" : "inert" }\n'
        value,b=m.original_payload({"content":[{"type":"text","text":raw}]})
        self.assertEqual(b,raw.encode());self.assertEqual(value,{"job_id":"inert"})
    def test_payload_closed_json(self):
        for result in(
            {"content":[{"type":"text","text":'{"x":1,"x":2}'}]},
            {"content":[{"type":"text","text":'{"x":1}'}],"structuredContent":{"x":2}},
            {"content":[{"type":"text","text":"{}"}],"isError":True},
            {"content":[{"type":"text","text":"{}"},{"type":"text","text":"{}"}]}):
            with self.assertRaises(ValueError):m.original_payload(result)
    def test_private_ssh_real_string(self):
        v=self.config();self.assertEqual(m.validate_operator_config(v,"ci")["execution_mode"],"operator")
        v["hosts"]["ci"]["ssh_config_file"]={"path":"fabricated"}
        with self.assertRaises(ValueError):m.validate_operator_config(v,"ci")
    def test_bootstrap_never_enables_hia_or_fallback(self):
        for k in("hia_worker","hia_native_read","hia_worker_terminal","hia_legacy_observation"):
            v=self.config();v[k]=None
            with self.assertRaises(ValueError):m.validate_operator_config(v,"ci")
        v=self.config();v["hosts"]["ci"]["allow_detached_fallback"]=True
        with self.assertRaises(ValueError):m.validate_operator_config(v,"ci")
    def test_original_three_deadlines(self):
        for owner,outer in((20,60),(90,120),(150,180)):
            v=self.input();v["producer_owner"]["qualification_seconds"]=owner;v["command"]["timeout_seconds"]=outer
            self.assertIs(m.validate_input(v),v)
            v["command"]["timeout_seconds"]=outer+1
            with self.assertRaises(ValueError):m.validate_input(v)
    def test_no_new_request_or_unpinned_entry(self):
        v=self.input();v["command"]["stdin"]="new source"
        with self.assertRaises(ValueError):m.validate_input(v)
        v=self.input();v["command_inputs"][1]["path"]=str(self.root/"unselected")
        with self.assertRaises(ValueError):m.validate_input(v)
    def test_capture_extent_and_link(self):
        p=self.root/"input";p.write_bytes(b"original")
        self.assertEqual(m.capture(p,8,{"bytes":8,"sha256":m.sha(b"original")})[0],b"original")
        with self.assertRaises(ValueError):m.capture(p,7)
        os.link(p,self.root/"hardlink")
        with self.assertRaises(ValueError):m.capture(p,8)
    def test_symlink_refused(self):
        p=self.root/"input";p.write_bytes(b"data");alias=self.root/"alias";alias.symlink_to(p)
        with self.assertRaises(OSError):m.capture(alias,32)
    def test_create_only_complete_save(self):
        p=self.root/"out";r=m.save(p,b"whole")
        self.assertEqual(p.read_bytes(),b"whole");self.assertEqual(r["sha256"],m.sha(b"whole"))
        with self.assertRaises(FileExistsError):m.save(p,b"other")

    def test_capture_preserves_primary_close_failure(self):
        p=self.root/"input";p.write_bytes(b"x")
        primary=OSError(errno.EIO,"read-primary");secondary=OSError(errno.EIO,"close-secondary")
        close=os.close
        def failed_close(fd):
            close(fd);raise secondary
        with mock.patch.object(m.os,"read",side_effect=primary),mock.patch.object(m.os,"close",side_effect=failed_close):
            with self.assertRaises(OSError)as got:m.capture(p,16)
        self.assertIs(got.exception,primary);self.assertIn("close-secondary"," ".join(primary.__notes__))
    def test_save_preserves_primary_close_failure(self):
        primary=OSError(errno.ENOSPC,"write-primary");secondary=OSError(errno.EIO,"close-secondary")
        close=os.close
        def failed_close(fd):
            close(fd);raise secondary
        with mock.patch.object(m.os,"write",side_effect=primary),mock.patch.object(m.os,"close",side_effect=failed_close):
            with self.assertRaises(OSError)as got:m.save(self.root/"out",b"x")
        self.assertIs(got.exception,primary);self.assertIn("close-secondary"," ".join(primary.__notes__))
    def test_close_only_is_not_success(self):
        close=os.close;secondary=OSError(errno.EIO,"close-only")
        def failed_close(fd):
            close(fd);raise secondary
        with mock.patch.object(m.os,"close",side_effect=failed_close):
            with self.assertRaises(OSError)as got:m.save(self.root/"out",b"x")
        self.assertIs(got.exception,secondary)
    def fake_client(self,raw):
        class Base:
            def send(self,value):self.sent.append(value)
            def record(self,*args):self.recorded.append(args)
        original=types.SimpleNamespace(Mcp=Base,wire=lambda v:json.dumps(v,separators=(",",":")).encode(),
            decode=m.decode,RpcError=type("OriginalRpcError",(Exception,),{}))
        C=m.client_type(original);client=C.__new__(C)
        client.pending=None;client.sequence=0;client.out=self.root;client.session="inert"
        client.lines=queue.Queue();client.lines.put(raw);client.reader_error=None
        client.frame_records=[];client.last_original_response=None;client.sent=[];client.recorded=[]
        return client
    def test_original_frame_and_payload_are_preserved(self):
        payload=' { "job_id" : "inert-job" }\n'
        frame=json.dumps({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":payload}]}},
            indent=2).encode()+b"\n"
        client=self.fake_client(frame);v,p=client.call_preserved("process_status",{"host":"ci","job_id":"inert-job"},"terminal")
        self.assertEqual(v,{"job_id":"inert-job"});self.assertEqual(pathlib.Path(p["path"]).read_bytes(),payload.encode())
        self.assertEqual(pathlib.Path(p["extraction"]["original_frame"]["response"]["path"]).read_bytes(),frame)
        self.assertEqual(p["extraction"]["json_pointer"],"/result/content/0/text")
        self.assertEqual(client.sent[0]["params"]["arguments"],{"host":"ci","job_id":"inert-job"})
        self.assertIsNone(client.pending)
    def test_unrelated_response_fails_without_fabricated_terminal(self):
        frame=b'{"jsonrpc":"2.0","id":2,"result":{}}\n'
        client=self.fake_client(frame)
        with self.assertRaisesRegex(ValueError,"another request"):
            client.call_preserved("process_status",{"host":"ci","job_id":"inert-job"},"terminal")
        self.assertIsNone(client.pending);self.assertFalse((self.root/"terminal.json").exists())
        self.assertEqual(pathlib.Path(client.frame_records[0]["response"]["path"]).read_bytes(),frame)
    def test_unreviewed_driver_fails_before_any_import(self):
        with mock.patch.object(m,"pin",side_effect=AssertionError("must not read")):
            with self.assertRaisesRegex(ValueError,"reviewed driver pin"):
                m.load_driver({"path":str(self.root/"driver.py"),"bytes":m.DRIVER_BYTES,
                    "sha256":"0"*64},[])

class PureCaptureControls(unittest.TestCase):
    def stream(self,raw):return Controls.stream(self,raw)
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="ci-pure-capture-")
        self.root=pathlib.Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def value(self,kind="word_source"):
        v=Controls.input(self);v["producer_owner"]=None
        entry=str(self.root/"capture_word_contract.py")
        v["command"]["args"]=["-I","-B",entry,"--kind",kind]
        v["command_inputs"][1]["path"]=entry
        v["command"].update(timeout_seconds=180,cpu_quota_percent=200,memory_max_bytes=4<<30,nice=10)
        v["completion"].update(discriminator="kind",value=kind)
        return v
    def test_both_actual_pure_capture_kinds(self):
        for kind in("word_source","file_resource"):
            v=self.value(kind);self.assertIs(m.validate_input(v),v)
            self.assertIsNone(v["producer_owner"])
    def test_no_other_ownerless_producer(self):
        for kind in("ordinary","word_launcher","inventory",""):
            with self.assertRaises(ValueError):m.validate_input(self.value(kind))
    def test_no_wrong_entry_or_unpinned_capture(self):
        for which in("entry","pin"):
            v=self.value()
            if which=="entry":v["command"]["args"][2]=str(self.root/"other.py")
            else:v["command_inputs"][1]["path"]=str(self.root/"other.py")
            with self.assertRaises(ValueError):m.validate_input(v)
    def test_no_missing_repeated_or_different_kind(self):
        for args in([],["--kind","word_source","--kind","word_source"],["--kind","file_resource"],["--kind"]):
            v=self.value();v["command"]["args"]=v["command"]["args"][:3]+args
            with self.assertRaises(ValueError):m.validate_input(v)
    def test_capture_resources_are_explicit(self):
        for key,value in(("timeout_seconds",20),("timeout_seconds",181),("cpu_quota_percent",100),
          ("memory_max_bytes",2<<30),("memory_max_bytes",(4<<30)+1),("nice",0)):
            v=self.value();v["command"][key]=value
            with self.assertRaises(ValueError):m.validate_input(v)
    def test_null_is_not_an_empty_or_false_owner(self):
        for owner in({},False,{"qualification_seconds":None,"cleanup_seconds":3}):
            v=self.value();v["producer_owner"]=owner
            with self.assertRaises(ValueError):m.validate_input(v)
    def test_owned_routes_keep_original_memory_and_deadline(self):
        for seconds,deadline in((20,60),(90,120),(150,180)):
            v=Controls.input(self);v["producer_owner"]["qualification_seconds"]=seconds
            v["command"]["timeout_seconds"]=deadline
            self.assertIs(m.validate_input(v),v)
            v["command"]["memory_max_bytes"]=4<<30
            with self.assertRaises(ValueError):m.validate_input(v)
    def test_capture_still_requires_exact_terminal_records(self):
        status,read,completion,report=Controls.fixture(self)
        status["terminal_publication_confirmed"]=False
        with self.assertRaises(ValueError):m.validate_terminal(status,read,"inert-job",completion,report)

if __name__=="__main__":unittest.main()

