#!/usr/bin/env python3
"""Finite hosted-source controls. No Worker/native/VM qualification is implied."""
from __future__ import annotations
import ast, base64, contextlib, copy, dataclasses, fcntl, hashlib, importlib.util
import json, os, pathlib, struct, sys, tempfile, threading, time, types, unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
def module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value
    spec.loader.exec_module(value);return value
r=module(ROOT/"src/mcp/runtime/hia_reviewed_program.py","reviewed_resource_controls")
h=module(ROOT/"src/mcp/runtime/hia_reviewed_program_host.py","reviewed_host_controls")
entry=module(ROOT/"src/mcp/runtime/hia_worker_entry.py","reviewed_original_entry_controls")
cli=module(ROOT/"deploy/worker-connected-verity/reviewed_program.py","reviewed_cli_controls")
PAIR={"runtime":{"commit":"1"*40,"tree":"2"*40},"hepta":{"commit":"3"*40,"tree":"4"*40}}
def future():return time.monotonic()+20
def image_bytes(name):return (b"\x7fELF"+name.encode()+b"\0"*280)
def descriptor(name="probe_zero",image=None):
    count,expected=next((count,expected)for n,count,expected in r.CASES if n==name)
    image=image_bytes(name)if image is None else image
    return r.canonical({"schema":r.SCHEMA,"profile":r.PROFILE,"entry":name,"loop_count":count,
        "expected_exit":expected,"image":r.pin(image),"source_pair":PAIR,
        "runtime_binary_sha256":"5"*64,"execution_authority":"separate_root_installed_image_required",
        "whole_business_worker_qualified":False,"connected_fsverity_execution_qualified":False,
        "execution_consumer_recovery_qualified":False})
def program(name="probe_zero"):
    raw=descriptor(name);d=r.decode(raw)
    return r.Program(name,d["expected_exit"],image_bytes(name),raw,tuple(PAIR.items()),
        os.getpid(),threading.get_ident(),r._TOKEN)
class FixtureReviewed:
    """Wire fixture only: validates its full fixed synthetic bytes, never runs native."""
    PROFILE="hepta.runtime.complete-pipeline-object-consumer.v1"
    CASES=r.CASES;EXECUTION_SECONDS=5
    @staticmethod
    def fixture():return b"synthetic-source-control"
    @staticmethod
    def reference_observations(_):return {"core_sha256":"6"*64,"fixture":True}
    @staticmethod
    def bind_object(raw):
        if raw!=b"fixed-object":raise ValueError("fixture object bytes")
        return raw
    @staticmethod
    def bind_linked(raw,obj,name):
        if obj!=b"fixed-object"or raw!=image_bytes(name):raise ValueError("fixture whole image")
        return {"image":r.pin(raw),"entry":name}
    @staticmethod
    def validate_link_capture(capture,wire,image):
        if capture!={"input":r.pin(wire),"output":r.pin(image)}:raise ValueError("fixture link capture")
def originals():
    f=FixtureReviewed;values={name:b""for name in r.required_names()}
    values["producer-input/B3.bin"]=b"fixed-compiler"
    values["producer-input/cold-report.json"]=b'{"wire_fixture":true}'
    values["object-consumer/delivered-core.o"]=b"fixed-object"
    inner={"output_sha256":r.digest(b"fixed-object"),
        "source_export":{"object_only":True,"generated_object_executed":False}}
    values["object-consumer/delivered-workspace.receipt.json"]=r.canonical(inner)
    linker=b"fixed-linker";values["object-consumer/linker/hia-elf-link"]=linker
    built={"schema":"hepta.hia.elf-static-linker-build.v1","status":"NATIVE_ELF_LINKER_BUILT",
        "runtime_Python_or_external_linker_required":False,
        "compiler_sha256":r.digest(values["producer-input/B3.bin"]),
        "cold_report_sha256":r.digest(values["producer-input/cold-report.json"]),
        "executable":r.pin(linker)}
    values["object-consumer/linker/build.json"]=r.canonical(built)
    ref=f.reference_observations(None);values["object-consumer/reference.json"]=r.canonical(ref)
    consumer={"schema":f.PROFILE,"status":"PASS","cases_passed":3,"reference":ref,
        "candidate":{"sha256":"6"*64},"installation":{"wire_fixture":True},
        "object_sha256":r.digest(b"fixed-object"),
        "producer_receipt_sha256":r.digest(values["object-consumer/delivered-workspace.receipt.json"]),
        "linker_sha256":r.digest(linker),"linker_build_sha256":r.digest(values["object-consumer/linker/build.json"]),
        "MCP_emit_remains_object_only":True,"source_receipt_rewritten":False,
        "external_host_linker_used":False,"external_host_assembler_used":False,
        "generated_object_executed":True,"machine_refinement_proved":False,
        "arbitrary_program_execution_authorized":False,"production_deployed":False,"cases":[]}
    for name,count,expected in r.CASES:
        stem="object-consumer/"+name;image=image_bytes(name);values[stem+".elf"]=image
        binding=f.bind_linked(image,b"fixed-object",name);values[stem+".binding.json"]=r.canonical(binding)
        wire=struct.pack("<4Q",123,1,len(name),0)+name.encode()+struct.pack("<Q",12)+b"fixed-object"
        values[stem+".link-input"]=wire
        values[stem+".link.json"]=r.canonical({"seals":15,"linker_sha256":r.digest(linker),
            "capture":{"input":r.pin(wire),"output":r.pin(image)}})
        executed={"schema":f.PROFILE+".execution","status":"PASS","expected_exit":expected,
            "returncode":expected,"final_sha256":r.digest(image),"wall_limit_seconds":5,
            "stream_limit_bytes":0,"capture_scope":"owned_process_group_and_direct_leader",
            "arbitrary_code_sandbox":False,"execution":"held-parent-sealed-memfd-exec",
            "descriptor_seals":15}
        for key in ("stream_bodies_retained","executable_process_observed","leader_reaped",
            "owned_process_group_cleanup_returned","exact_sealed_bytes_before_and_after"):executed[key]=True
        for stream in ("stdout","stderr"):
            executed[stream]={"bytes":0,"sha256":r.digest(b""),"observed_total_bytes":0,
                "prefix_complete":True,"evidence_scope":"completed_bounded_capture"}
        values[stem+".execute.json"]=r.canonical(executed)
        consumer["cases"].append({"entry":name,"binding":binding,"execution_attempted":True,"execution":executed})
    values["object-consumer/report.json"]=r.canonical(consumer)
    outer={"schema":"hepta.runtime.complete-pipeline-source-mcp.v1","status":"PASS",
        "cleanup_errors":[],"sources":PAIR,"sources_after":PAIR,"runtime_binary_sha256":"5"*64,
        "checks":{name:True for name in r.REQUIRED_CHECKS},"installation":consumer["installation"],
        "scope":{"worker_json_and_journal":"hosted_python","whole_worker_native":False,
            "production_deployed":False,"generated_object_executed":True,
            "execution_authority":"separate_explicit_reviewed_fixture_consumer"},
        "external_object_consumer":consumer,"scene":{"external_object_consumer":consumer,
            "generated_object_executed":True,"inner_receipt":inner,
            "original_calls":[{"tool":name}for name in ("hia_candidate","hia_verify","hia_emit")]}}
    values["report.json"]=r.canonical(outer);return values
@contextlib.contextmanager
def wire_dependencies():
    tools=types.ModuleType("tools");tools.__path__=[]
    inspect=types.ModuleType("tools.qualify_hia_selfhost_cli");inspect.inspect_executable=r.pin
    generate=types.ModuleType("tools.generate_hia_elf_linker");generate.MAGIC=123
    with patch.dict(sys.modules,{"tools":tools,"tools.qualify_hia_selfhost_cli":inspect,
        "tools.generate_hia_elf_linker":generate}):yield
def admit(values):
    with wire_dependencies():
        return r.admit(values,source_pair=PAIR,runtime_binary_sha256="5"*64,
            reviewed=FixtureReviewed,deadline=future())
def rewrite_consumer(values,change):
    outer=r.decode(values["report.json"]);consumer=r.decode(values["object-consumer/report.json"])
    change(consumer);outer["external_object_consumer"]=consumer
    outer["scene"]["external_object_consumer"]=consumer
    values["report.json"]=r.canonical(outer);values["object-consumer/report.json"]=r.canonical(consumer)
class AdmissionTests(unittest.TestCase):
    def test_all_three_closed_wire_fixture_and_delivery_scope(self):
        got=admit(originals());self.assertEqual([v.expected_exit for v in got],[37,47,65])
        for p in got:p.check();self.assertFalse(r.decode(p.descriptor)["whole_business_worker_qualified"])
    def test_exact_original_member_set(self):
        for action in ("missing","extra"):
            with self.subTest(action=action):
                x=originals()
                if action=="missing":x.pop("producer-input/B3.bin")
                else:x["extra"]=b""
                with self.assertRaises(ValueError):admit(x)
    def test_mcp_original_calls_cannot_be_relabelled(self):
        x=originals();outer=r.decode(x["report.json"]);outer["scene"]["original_calls"][0]["tool"]="hia_emit"
        x["report.json"]=r.canonical(outer)
        with self.assertRaisesRegex(ValueError,"call set"):admit(x)
    def test_replay_check_is_required(self):
        x=originals();outer=r.decode(x["report.json"]);outer["checks"][r.REQUIRED_CHECKS[5]]=False
        x["report.json"]=r.canonical(outer)
        with self.assertRaisesRegex(ValueError,"replay check"):admit(x)
    def test_source_after_and_binary_are_bound(self):
        for field in ("sources_after","runtime_binary_sha256"):
            with self.subTest(field=field):
                x=originals();outer=r.decode(x["report.json"])
                outer[field]=PAIR if field=="runtime_binary_sha256"else {}
                x["report.json"]=r.canonical(outer)
                with self.assertRaisesRegex(ValueError,"this pair"):admit(x)
    def test_linker_compiler_drift_is_rejected(self):
        x=originals();x["producer-input/B3.bin"]+=b"x"
        with self.assertRaisesRegex(ValueError,"linker or cold"):admit(x)
    def test_whole_image_change_rejected(self):
        x=originals();x["object-consumer/probe_five.elf"]+=b"x"
        with self.assertRaisesRegex(ValueError,"whole image"):admit(x)
    def test_link_wire_change_rejected(self):
        x=originals();x["object-consumer/probe_zero.link-input"]+=b"x"
        with self.assertRaisesRegex(ValueError,"linker input"):admit(x)
    def test_original_native_reap_is_not_inferred(self):
        x=originals()
        def changed(c):
            c["cases"][0]["execution"]["leader_reaped"]=False
            x["object-consumer/probe_zero.execute.json"]=r.canonical(c["cases"][0]["execution"])
        rewrite_consumer(x,changed)
        with self.assertRaisesRegex(ValueError,"leader_reaped"):admit(x)
    def test_original_native_stream_completeness(self):
        x=originals();x["object-consumer/probe_zero.execute.stderr"]=b"unexpected"
        with self.assertRaisesRegex(ValueError,"stream is incomplete"):admit(x)
    def test_delivery_does_not_grant_execution(self):
        p=program();d=r.decode(p.descriptor);d["connected_fsverity_execution_qualified"]=True
        p=dataclasses.replace(p,descriptor=r.canonical(d))
        with self.assertRaisesRegex(ValueError,"cannot grant"):p.check()
    def test_json_duplicate_and_nonfinite_rejected(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":Infinity}'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):r.decode(raw)
    def test_actual_fixed_identity_required(self):
        for value in (None,{"commit":"0"*40,"tree":"1"*40},{"commit":"a"*40,"tree":None}):
            with self.subTest(value=value),self.assertRaises(ValueError):r.identity(value)
class ResourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.file=pathlib.Path(self.tmp.name)/"image";self.file.write_bytes(program().image)
        self.source={"fixed":{"bytes":1,"sha256":"a"*64}};self.manifest={"runtime_sources":self.source}
        self.failure=False;outer=self
        class Images:
            physical=staticmethod(h.stamp)
            @staticmethod
            def validate_capture(value):return outer.manifest
            @staticmethod
            @contextlib.contextmanager
            def selected_image(*args):
                fd=os.open(outer.file,os.O_RDONLY|os.O_NOFOLLOW)
                try:
                    yield fd,outer.file.read_bytes(),h.stamp(os.fstat(fd)),{},outer.manifest
                    if outer.failure:raise ValueError("injected original image closure")
                finally:os.close(fd)
        self.images=Images;self.installation={"sha256":"9"*64}
    def prepare(self,p=None,**options):
        return r.prepare_entry(p or program(),installation=self.installation,
            runtime_sources=self.source,images=self.images,entry_api=entry,deadline=future(),**options)
    def test_factory_real_sealed_fds_no_native(self):
        resource,receipt=self.prepare()
        try:
            self.assertEqual(os.pread(resource.image,10000,0),program().image)
            self.assertEqual(fcntl.fcntl(resource.image,fcntl.F_GET_SEALS),15)
            self.assertEqual(os.pread(resource.stdin,1,0),b"")
            self.assertFalse(os.get_inheritable(resource.anchor))
            self.assertFalse(receipt["native_program_started"])
            self.assertFalse(receipt["legacy_worker_envelope_qualified"])
        finally:
            for fd in (resource.image,resource.anchor,resource.stdin):os.close(fd)
    def test_factory_rejects_different_complete_image(self):
        self.file.write_bytes(program().image+b"x")
        with self.assertRaisesRegex(ValueError,"differs from original"):self.prepare()
    def test_factory_rejects_other_source_closure(self):
        with self.assertRaisesRegex(ValueError,"source closure"):
            r.prepare_entry(program(),installation=self.installation,runtime_sources={},
                images=self.images,entry_api=entry,deadline=future())
    def test_factory_original_cancel_and_deadline(self):
        with self.assertRaises(InterruptedError):self.prepare(cancelled=lambda:True)
        with self.assertRaises(TimeoutError):
            r.prepare_entry(program(),installation=self.installation,runtime_sources=self.source,
                images=self.images,entry_api=entry,deadline=time.monotonic()-1)
    def test_factory_cleanup_on_selected_image_finally_failure(self):
        before=set(os.listdir("/proc/self/fd"));self.failure=True
        with self.assertRaisesRegex(ValueError,"injected"):self.prepare()
        self.assertEqual(set(os.listdir("/proc/self/fd")),before)
    def test_factory_process_and_thread_scope(self):
        with self.assertRaisesRegex(ValueError,"another scope"):
            self.prepare(dataclasses.replace(program(),owner_pid=os.getpid()+1))
        got=[];p=program()
        def wrong_thread():
            try:self.prepare(p)
            except ValueError:got.append(True)
        thread=threading.Thread(target=wrong_thread);thread.start();thread.join()
        self.assertEqual(got,[True])
class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=pathlib.Path(self.tmp.name)/"input";self.path.write_bytes(b"original")
    def test_capture_same_bytes_path_swap_rejected(self):
        with self.assertRaisesRegex(ValueError,"changed while held"):
            with h.capture(str(self.path),h.pin(b"original"),future()):
                replacement=self.path.with_name("replacement");replacement.write_bytes(b"original")
                os.replace(replacement,self.path)
    def test_capture_hardlink_and_symlink_rejected(self):
        hard=self.path.with_name("hard");os.link(self.path,hard)
        with self.assertRaises(ValueError):
            with h.capture(str(self.path),h.pin(b"original"),future()):pass
        hard.unlink();link=self.path.with_name("link");link.symlink_to(self.path)
        with self.assertRaises(OSError):
            with h.capture(str(link),h.pin(b"original"),future()):pass
    def test_capture_closure_preserves_original_exception(self):
        with self.assertRaisesRegex(RuntimeError,"primary")as caught:
            with h.capture(str(self.path),h.pin(b"original"),future()):
                self.path.write_bytes(b"mutation");raise RuntimeError("primary")
        self.assertTrue(any("closure" in x for x in caught.exception.__notes__))
    def test_observe_missing_namespace_creates_nothing(self):
        missing=pathlib.Path(self.tmp.name)/"missing"
        with self.assertRaises(FileNotFoundError):
            with h.namespace(str(missing),create=False,deadline=future()):pass
        self.assertFalse(missing.exists())
    def test_create_only_authority_never_overwrites(self):
        fd=os.open(self.tmp.name,os.O_RDONLY|os.O_DIRECTORY)
        try:
            h.create_file(fd,"fixed",b"one")
            with self.assertRaises(FileExistsError):h.create_file(fd,"fixed",b"two")
            self.assertEqual((pathlib.Path(self.tmp.name)/"fixed").read_bytes(),b"one")
        finally:os.close(fd)
class HostTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=pathlib.Path(self.tmp.name);self.ns=self.base/"namespace"
        self.sources={name:(ROOT/name).read_bytes()for name in h.SOURCE_PATHS}
        self.config={"schema":h.SCHEMA,"mode":h.MODE,"source_pair":PAIR,
            "runtime_binary_sha256":"5"*64,"runtime_root":str(ROOT),
            "source_pins":{name:h.pin(raw)for name,raw in self.sources.items()},
            "installation":{"path":"/etc/hepta-worker-connected-verity/fixture/manifest.json",
                "bytes":1,"sha256":"8"*64},"python":{"path":sys.executable,
                **h.pin(pathlib.Path(sys.executable).read_bytes())},
            "namespace":{"path":str(self.ns),"owner":"control-owner","uid":os.geteuid(),"gid":os.getegid()},
            "programs":{name:{"key":"key-"+name,"descriptor_json":descriptor(name).decode()}
                for name,_,_ in r.CASES}}
        self.raw=h.canonical(self.config);self.cfgpath=self.base/"operator.json"
        self.cfgpath.write_bytes(self.raw)
    def frozen(self,key=None):
        name="probe_zero";key=key or self.config["programs"][name]["key"]
        selected=h.frozen_selection(self.config,name,h.sha(self.raw));params=h.parameters(self.config)
        selection={"wire_fixture_only":True}
        digest=h.sha(h.canonical({**params,"hia_reviewed_program":selected,
            "hia_worker_verity_protocol":selection}))
        jid=h.job_id(self.config["namespace"]["owner"],key)
        request={**params,"job_id":jid,"job_dir":str(self.ns)+"/jobs/"+jid,
            "unit":"hepta-runtime-job-"+jid,"request_digest":digest,"request_fingerprint":digest,
            "hia_reviewed_program":selected,"hia_worker_verity_protocol":selection}
        return {"schema":"hepta.hia.reviewed-program-intent.v1","job_id":jid,"key":key,
            "owner":self.config["namespace"]["owner"],"operator_sha256":h.sha(self.raw),
            "program":name,"request":request,"request_digest":digest,"source_pair":PAIR}
    def persist(self,intent):
        with h.namespace(str(self.ns),create=True,deadline=future())as fd:
            h.initial_namespace(fd,self.raw,self.config,self.sources,future())
            h.create_file(fd,"intent-"+intent["job_id"]+".json",h.canonical(intent))
    def test_operator_key_alias_and_unknown_fields_rejected(self):
        for change in (lambda v:v["programs"]["probe_five"].update(key="key-probe_zero"),
            lambda v:v.update(ambient_authority=True),
            lambda v:v["source_pins"].pop(h.SOURCE_PATHS[-1])):
            value=copy.deepcopy(self.config);change(value)
            with self.assertRaises(ValueError):h.validate_operator(value,r)
    def test_exact_intent_binds_owner_key_and_limits(self):
        intent=self.frozen();h.validate_intent(intent,self.config,intent["key"],h.sha(self.raw))
        for field,value in (("owner","other"),("key","other"),("job_id","other")):
            x=copy.deepcopy(intent);x[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                h.validate_intent(x,self.config,intent["key"],h.sha(self.raw))
        x=copy.deepcopy(intent);x["request"]["timeout_seconds"]=6
        with self.assertRaises(ValueError):h.validate_intent(x,self.config,intent["key"],h.sha(self.raw))
    def test_source_snapshot_full_bytes_and_domain(self):
        snap=h.source_snapshot(self.sources)
        self.assertEqual(h.restore_sources(snap,self.config["source_pins"]),self.sources)
        snap[h.SOURCE_PATHS[0]]["base64"]=base64.b64encode(b"other").decode()
        with self.assertRaises(ValueError):h.restore_sources(snap,self.config["source_pins"])
    def test_recovery_unknown_never_creates_job_or_launches(self):
        intent=self.frozen();self.persist(intent)
        before={p.name:p.read_bytes()for p in self.ns.iterdir()if p.is_file()}
        with patch.object(h,"command",side_effect=AssertionError("no process command allowed")):
            result=h.recover(str(self.ns),intent["owner"],intent["key"],h.sha(self.raw),r,future())
        self.assertEqual(result["state"],"effect_unknown")
        self.assertFalse(result["process_launch_authorized"]);self.assertFalse((self.ns/"jobs").exists())
        self.assertEqual(before,{p.name:p.read_bytes()for p in self.ns.iterdir()if p.is_file()})
    def test_recovery_existing_job_uses_frozen_status_only(self):
        intent=self.frozen();self.persist(intent);pathlib.Path(intent["request"]["job_dir"]).mkdir(parents=True)
        seen=[]
        def command(argv,stdin,*args,**kwargs):
            seen.append((argv,stdin));query=h.decode(stdin)
            self.assertIn('status = one_status()',argv[-1]);self.assertNotIn('runner = r',argv[-1])
            self.assertEqual(query["job_id"],intent["job_id"])
            return {"returncode":0,"observed_echild":True},h.canonical({
                "job_id":intent["job_id"],"state":"failed","exit_code":37,
                "terminal_publication_confirmed":True}),b""
        with patch.object(h,"command",command),patch.object(h,"bundle",side_effect=AssertionError("no START")):
            result=h.recover(str(self.ns),intent["owner"],intent["key"],h.sha(self.raw),r,future())
        self.assertEqual(len(seen),1);self.assertEqual(result["exit_code"],37)
        self.assertEqual(result["state"],"failed");self.assertFalse(result["native_worker_ledger_release_authorized"])
    def test_recovery_other_boot_owner_and_key_refused(self):
        intent=self.frozen();self.persist(intent)
        with patch.object(h,"boot_id",return_value="other"):
            with self.assertRaises(ValueError):h.recover(str(self.ns),intent["owner"],intent["key"],h.sha(self.raw),r,future())
        with self.assertRaises(ValueError):h.recover(str(self.ns),"other",intent["key"],h.sha(self.raw),r,future())
        with self.assertRaises(FileNotFoundError):h.recover(str(self.ns),intent["owner"],"unknown-key",h.sha(self.raw),r,future())
    def test_start_with_retained_intent_is_observation_only(self):
        intent=self.frozen();self.persist(intent)
        original_capture=h.capture
        @contextlib.contextmanager
        def capture(path,pin,deadline,**options):
            if path==str(self.cfgpath):options["root_owned"]=False
            with original_capture(path,pin,deadline,**options)as raw:yield raw
        with patch.object(h,"capture",capture),patch.object(h,"bundle",side_effect=AssertionError("no re-dispatch")):
            result=h.start(str(self.cfgpath),h.pin(self.raw),"probe_zero",r,future())
        self.assertEqual(result["state"],"effect_unknown")
    def test_start_persists_intent_before_uncertain_ack(self):
        original_capture=h.capture
        @contextlib.contextmanager
        def capture(path,pin,deadline,**options):
            if path==str(self.cfgpath):options["root_owned"]=False
            with original_capture(path,pin,deadline,**options)as raw:yield raw
        images=types.SimpleNamespace(capture_installation=lambda *a:{"bytes":1})
        intent=self.frozen();calls=[]
        def bundle(*args):
            return {"request_digest":intent["request_digest"],
                "selection":intent["request"]["hia_worker_verity_protocol"],"launch":"controlled START"}
        def command(*args,**kwargs):
            calls.append(True)
            retained=h.decode((self.ns/("intent-"+intent["job_id"]+".json")).read_bytes())
            self.assertEqual(retained["request_digest"],intent["request_digest"])
            raise RuntimeError("original ACK lost")
        with patch.object(h,"capture",capture),patch.object(h,"compile_module",return_value=images),\
             patch.object(h,"bundle",bundle),patch.object(h,"command",command):
            with self.assertRaisesRegex(RuntimeError,"ACK lost"):
                h.start(str(self.cfgpath),h.pin(self.raw),"probe_zero",r,future())
            result=h.start(str(self.cfgpath),h.pin(self.raw),"probe_zero",r,future())
        self.assertEqual(calls,[True]);self.assertEqual(result["state"],"effect_unknown")
class ProjectionTests(unittest.TestCase):
    def test_original_start_exact_five_boundary_inverse(self):
        sources={name:(ROOT/name).read_bytes()for name in h.SOURCE_PATHS}
        adapter=h.compile_module(sources[h.VERITY_SOURCES[1]]+b"\n"+sources[h.VERITY_SOURCES[3]],
                                 "reviewed_projection_controls")
        original=h.extract(sources["src/mcp/runtime/jobs.rs"].decode(),"START_CODE")
        changed,pairs=h.project_start(original,adapter);self.assertEqual(len(pairs),5)
        for before,after in reversed(pairs):changed=changed.replace(after,before,1)
        self.assertEqual(changed,adapter.project_hia_connected_verity_start(original))
    def test_changed_original_boundary_is_rejected(self):
        sources={name:(ROOT/name).read_bytes()for name in h.SOURCE_PATHS}
        adapter=h.compile_module(sources[h.VERITY_SOURCES[1]]+b"\n"+sources[h.VERITY_SOURCES[3]],
                                 "reviewed_projection_negative_controls")
        original=h.extract(sources["src/mcp/runtime/jobs.rs"].decode(),"START_CODE")
        with self.assertRaises(Exception):h.project_start(original.replace("RemainAfterExit=yes","RemainAfterExit=no"),adapter)
    def test_native_and_owner_budgets_preserved(self):
        self.assertEqual((h.NATIVE_SECONDS,h.LAUNCH_SECONDS,h.OBSERVE_SECONDS,h.CLEANUP_SECONDS,h.PHASE_SECONDS),
                         (5,25,15,3,600))
    def test_administrator_is_not_the_unprivileged_operator(self):
        with patch.object(cli.os,"getuid",return_value=1000),self.assertRaisesRegex(ValueError,"administrator"):
            cli.authorize({},r,h,future(),pathlib.Path("/nonexistent/control"))
    def test_legacy_entry_parser_bytes_are_original(self):
        raw=(ROOT/"src/mcp/runtime/hia_worker_entry.py").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
            "8001508ae7a09753e8061a014d5efba80867c453fbb4b61e91590a054a0a41de")

class AdditionalExecutionBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources={name:(ROOT/name).read_bytes()for name in h.SOURCE_PATHS}
        cls.contract=module(ROOT/"deploy/worker-connected-verity/test_contract.py","reviewed_original_contract_fixture")
        cls.integration=module(ROOT/"tests/hia_reviewed_program_integration.py","reviewed_integration_controls")
    def prepared(self,tag):
        capture=self.contract.capture()
        frozen={"schema":h.SELECTION_SCHEMA,"profile":h.MODE,"subject_sha256":r.digest(descriptor()),
            "descriptor_json":descriptor().decode(),"operator_sha256":"9"*64,"owner":"wire-control","key":"fixed"}
        params={"executable":"/usr/bin/python3","args":[],"cwd":"/tmp/controlled","env":{},
            "timeout_seconds":5,"cpu_quota_percent":100,"memory_max_bytes":268435456,"nice":10}
        return h.bundle(self.sources,capture,frozen,params,tag),frozen,params
    def adapter_request(self,tag):
        bundle,frozen,params=self.prepared(tag)
        adapter=h.compile_module(self.sources["src/mcp/runtime/hia_worker_entry.py"]+b"\n"
            +self.sources["src/mcp/runtime/hia_worker_connected_exec_v2.py"]+b"\n"
            +self.sources["src/mcp/runtime/hia_worker_verity_exec_v1.py"],tag+"_caller")
        adapter.bind_hia_connected_verity(self.contract.image,
            {name:h.pin(self.sources[name])for name in h.VERITY_SOURCES},
            bundle["selection"]["projected_start_sha256"])
        request={**params,"job_id":tag,"request_digest":bundle["request_digest"],
            "platform":"linux","execution_mode":"operator",
            "hia_worker_verity_protocol":bundle["selection"],"hia_reviewed_program":frozen}
        selected=adapter.HiaCapturedWorkerEntry(-1,-1,-1,frozen["subject_sha256"],"7"*64,"8"*64,future())
        return adapter,request,selected
    def test_source_bound_bundle_preserves_original_status(self):
        bundle,frozen,params=self.prepared("bundle_positive")
        self.assertEqual(bundle["status"],h.extract(self.sources["src/mcp/runtime/jobs.rs"].decode(),
            "PRIVATE_DIRECTORY_CODE")+"\n"+h.extract(self.sources["src/mcp/runtime/jobs.rs"].decode(),"STATUS_CODE"))
        self.assertEqual(bundle["request_digest"],h.sha(h.canonical({
            **params,"hia_reviewed_program":frozen,"hia_worker_verity_protocol":bundle["selection"]})))
        self.assertEqual(len(bundle["changes"]),5);ast.parse(bundle["launch"])
    def test_selected_entry_refuses_legacy_subject_mix_before_context(self):
        adapter,request,selected=self.adapter_request("bundle_mixed")
        request["hia_worker_release"]={"subject_sha256":selected.subject_sha256}
        with patch.object(adapter,"_hc_context",side_effect=AssertionError("must not inspect native")),\
             self.assertRaisesRegex(Exception,"authority differs"):
            adapter.prepare_hia_connected_verity_worker(selected,request,{},-1,lambda:None,-1,lambda *x:None,
                lambda:False,entry_capture_schema=r.CAPTURE_SCHEMA)
    def test_legacy_capture_does_not_implicitly_select_program(self):
        adapter,request,selected=self.adapter_request("bundle_default")
        with patch.object(adapter,"_hc_context",side_effect=AssertionError("must not inspect native")),\
             self.assertRaisesRegex(Exception,"original Worker capture schema"):
            adapter.prepare_hia_connected_verity_worker(selected,request,{},-1,lambda:None,-1,lambda *x:None,
                lambda:False)
    def test_original_default_passes_unchanged_schema_guard(self):
        adapter,request,selected=self.adapter_request("bundle_legacy")
        request.pop("hia_reviewed_program")
        with patch.object(adapter,"_hc_context",side_effect=RuntimeError("original context reached")),\
             self.assertRaisesRegex(RuntimeError,"original context reached"):
            adapter.prepare_hia_connected_verity_worker(selected,request,{},-1,lambda:None,-1,lambda *x:None,
                lambda:False)
    def test_direct_owner_reaps_actual_success_and_nonzero(self):
        for code in (0,37):
            with self.subTest(code=code):
                receipt,stdout,stderr=h.command([sys.executable,"-I","-S","-B","-c",
                    "raise SystemExit("+str(code)+")"],b"",future(),3,cwd=str(ROOT))
                self.assertEqual(receipt["returncode"],code);self.assertTrue(receipt["observed_echild"])
                self.assertEqual(receipt["signals"],[]);self.assertEqual((stdout,stderr),(b"",b""))
    def test_direct_owner_timeout_keeps_error_and_reap(self):
        with self.assertRaises(RuntimeError)as caught:
            h.command([sys.executable,"-I","-S","-B","-c","import time;time.sleep(5)"],
                b"",future(),0.2,cwd=str(ROOT))
        receipt=caught.exception.receipt
        self.assertTrue(any(x.get("type")=="TimeoutExpired"for x in receipt["errors"]))
        self.assertTrue(receipt["observed_echild"]);self.assertEqual(receipt["returncode"],-9)
        self.assertEqual(receipt["signals"],["SIGKILL_ORIGINAL_UNREAPED_GROUP"])
    def status_fixture(self):
        return {"job_id":"finite-control","state":"failed","exit_code":37,
            "terminal_publication_confirmed":True,"output_complete":True,"output_durable":True,
            "timed_out":False,"cancelled":False,"process_launch_authorized":False,
            "log_errors":{"stdout":None,"stderr":None},"log_truncated":{"stdout":False,"stderr":False},
            "log_synced":{"stdout":True,"stderr":True},
            "log_bytes":{"stdout":{"seen":0,"stored":0},"stderr":{"seen":0,"stored":0}}}
    def test_assessor_keeps_original_nonzero_process_state(self):
        value=self.status_fixture();original=copy.deepcopy(value)
        self.integration.terminal(value,{"job_id":"finite-control"},37)
        self.assertEqual(value,original);self.assertEqual(value["state"],"failed")
    def test_assessor_requires_full_durable_original_terminal(self):
        for field in ("terminal_publication_confirmed","output_complete","output_durable"):
            value=self.status_fixture();value[field]=False
            with self.subTest(field=field),self.assertRaises(ValueError):
                self.integration.terminal(value,{"job_id":"finite-control"},37)


class AuthorizeDescriptorTests(unittest.TestCase):
    """Exercise the real authorize path; only administrator/kernel custody is a fixture."""
    def setUp(self):
        HostTests.setUp(self)
        self.config["namespace"].update(uid=1000, gid=1000)
        self.output=self.base/"authority.json"
    def authorize(self, *, missing=False, changed=False):
        rows=[]
        for name,_,_ in r.CASES:
            raw=image_bytes(name)
            if changed and name=="probe_zero":
                raw=raw[:-1]+b"\x01"
            path=self.base/(name+".elf");path.write_bytes(raw)
            if not (missing and name=="probe_eight"):
                rows.append({"path":str(path),**r.pin(raw)})
        userns=os.readlink("/proc/self/ns/user")
        manifest={"deployment":"fixture","boot_id":h.boot_id(),
            "initial_user_namespace":userns,"uid":1000,"gid":1000,
            "tools":{"python":self.config["python"]},
            "runtime_sources":{name:h.pin(self.sources[name])for name in h.VERITY_SOURCES},
            "images":rows}
        manifest_raw=h.canonical(manifest)
        self.config["installation"].update(h.pin(manifest_raw))
        delivery={"schema":"hepta.hia.reviewed-program-admission.v1",
            "status":"PASS_REVIEWED_PROGRAM_DELIVERY","source_pair":PAIR,
            "runtime_binary":{"sha256":self.config["runtime_binary_sha256"]},
            "execution_consumer_recovery_qualified":False,
            "connected_fsverity_execution_qualified":False,
            "programs":copy.deepcopy(self.config["programs"])}
        delivery_path=self.base/"delivery.json";delivery_path.write_bytes(h.canonical(delivery))
        plan={"ready":True,"operator":self.config,"delivery":{
            "path":str(delivery_path),**h.pin(delivery_path.read_bytes())}}
        original_capture=h.capture;captures=[]
        @contextlib.contextmanager
        def capture(path,expected,deadline,**options):
            if path==self.config["installation"]["path"]:
                self.assertTrue(options.get("root_owned"))
                self.assertEqual(expected,h.pin(manifest_raw))
                yield manifest_raw
            else:
                with original_capture(path,expected,deadline,**options)as raw:yield raw
        @contextlib.contextmanager
        def open_image(path,uid,gid,deadline):
            self.assertEqual((uid,gid),(0,0))
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:yield fd
            finally:os.close(fd)
        def capture_image(fd,row,identity,deadline):
            self.assertEqual(identity,(0,0));raw=os.pread(fd,row["bytes"]+1,0)
            self.assertEqual(h.pin(raw),{key:row[key]for key in("bytes","sha256")})
            captures.append(row["path"])
            return raw,h.stamp(os.fstat(fd))
        images=types.SimpleNamespace(parse=r.decode,validate_manifest=lambda value:value,
            canonical=h.canonical,open_root_path=open_image,capture_image=capture_image)
        def loaded(raw,name,filename):
            self.assertEqual(name,"_administrator_reviewed_program_images")
            self.assertEqual(raw,self.sources["src/mcp/runtime/hia_worker_verity_image_v1.py"])
            return images
        def readlink(path):
            self.assertIn(path,("/proc/self/ns/user","/proc/1/ns/user"));return userns
        def root_fstat(fd):
            actual=os.fstat(fd)
            return types.SimpleNamespace(st_uid=0,st_mode=actual.st_mode&~0o022)
        admin=types.SimpleNamespace(getuid=lambda:0,geteuid=lambda:0,getgid=lambda:0,
            getegid=lambda:0,readlink=readlink,open=os.open,close=os.close,
            fstat=root_fstat,**{key:getattr(os,key)for key in(
                "O_RDONLY","O_DIRECTORY","O_NOFOLLOW","O_CLOEXEC")})
        with patch.object(cli,"os",admin),patch.object(cli,"load",loaded),\
             patch.object(h,"capture",capture):
            result=cli.authorize(plan,r,h,future(),self.output)
        self.assertEqual(len(captures),6)
        return result
    def test_authorize_decodes_original_utf8_descriptors_and_publishes(self):
        result=self.authorize()
        self.assertEqual(result["status"],"PASS_CREATE_ONLY_OPERATOR_AUTHORITY")
        self.assertEqual(self.output.read_bytes(),h.canonical(self.config))
        self.assertEqual(self.output.stat().st_mode&0o777,0o444)
        self.assertEqual(result["native_executions"],0)
        self.assertFalse(result["whole_business_worker_qualified"])
    def test_authorize_refuses_missing_exact_image_before_publication(self):
        with self.assertRaisesRegex(ValueError,"did not install every exact HIA-linked image"):
            self.authorize(missing=True)
        self.assertFalse(self.output.exists())
    def test_authorize_refuses_same_extent_different_image_bytes(self):
        with self.assertRaisesRegex(ValueError,"did not install every exact HIA-linked image"):
            self.authorize(changed=True)
        self.assertFalse(self.output.exists())


class EntrySourceBindingTests(unittest.TestCase):
    def test_changed_complete_entry_bytes_are_rejected_before_projection(self):
        case=AdditionalExecutionBoundaryTests("test_source_bound_bundle_preserves_original_status")
        case.contract=module(ROOT/"deploy/worker-connected-verity/test_contract.py",
                             "reviewed_entry_source_binding_fixture")
        sources={name:(ROOT/name).read_bytes()for name in h.SOURCE_PATHS}
        name="src/mcp/runtime/hia_worker_entry.py";original=sources[name]
        for altered in (b"!" + original[1:], original + b"\n"):
            with self.subTest(extent=len(altered)):
                self.assertNotEqual(altered,original)
                case.sources={**sources,name:altered}
                with patch.object(h,"project_start",side_effect=AssertionError("unbound entry reached projection")) as projected:
                    with self.assertRaisesRegex(ValueError,"original sealed resource class changed"):
                        case.prepared("changed_complete_entry_" + str(len(altered)))
                    projected.assert_not_called()

if __name__=="__main__":unittest.main(verbosity=2)
