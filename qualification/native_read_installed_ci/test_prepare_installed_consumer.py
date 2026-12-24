#!/usr/bin/env python3
"""Inert controls for input preparation; none confer native qualification."""
import ast,copy,json,os,tempfile,types,unittest
from pathlib import Path
from unittest import mock
SOURCE=Path(__file__).absolute().with_name("prepare_installed_consumer.py")
M=types.ModuleType("consumer_preparation_under_test");M.__file__=str(SOURCE)
exec(compile(SOURCE.read_bytes(),str(SOURCE),"exec"),M.__dict__)
def owner(seconds=20):
    return {"schema":"hepta.hia.selfhost-process-owner.v1","status":"OWNED_PROCESS_COMPLETED",
        "qualification_seconds":seconds,"cleanup_seconds":3,"returncode":0,"supervisor_returncode":0,
        "qualification_started":True,"subreaper_enabled":True,"exit_observed_before_deadline":True,
        "timed_out":False,"interrupted_signals":[],"event_overflow":False,
        "cleanup":{"complete":True,"observed_echild":True,"leader_reaped":True,
                   "deadline_exceeded":False,"errors":[],"remaining_direct_children":[]}}
DOMAIN=json.loads("{\"evidence\":{\"capsule\":{\"producer\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"},\"profile\":\"declared-native-word-read-capsule-development-v1\",\"schema\":\"hepta.hia.declared-native-word-read-capsule.v1\"},\"installation\":{\"producer\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"},\"profile\":\"declared-native-word-read-set-install-development-v1\",\"schema\":\"hepta.hia.declared-word-read-set-install-development.v1\"},\"ordinary_read\":{\"producer\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"},\"profile\":\"declared-native-word-read-worker-development-v1\",\"schema\":\"hepta.hia.declared-word-read-worker-development.v1\"}},\"profile\":\"native-read-word-declared-source-domain-v1\",\"schema\":\"hepta.hia.native-read-evidence-domain.v1\",\"source\":{\"catalog\":{\"bytes\":452436,\"sha256\":\"a05277154cb444dafa2b986f53df6110a0949fbce15d2e0cf38e4c191ca76394\"},\"core\":{\"commit\":\"c55348220e0195db2ba6c14cf171e3a92dbe392d\",\"tree\":\"3ff1ad07a5a9665ce055f954b0fa3cc12295d8e1\"},\"core_snapshot\":{\"bytes\":810134,\"sha256\":\"7e7751666ea6457f83a16333820a65d01c751824e6f1bdcbfa11d7a150596c11\"},\"retained_b3\":{\"bytes\":628108,\"sha256\":\"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96\"},\"source_profiles\":{\"artifact\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"},\"business\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"},\"carrier\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"},\"launcher\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"},\"request\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"},\"store\":{\"commit\":\"0f10c8915f4519a469717b79971809c67853bc00\",\"tree\":\"a3ef8f95facdcad4d3b3698305783cd1146de9c1\"}}},\"source_files\":4781,\"source_prefix\":\"experiments/hia_native_worker_read_declared_v1/\"}\n")
class Controls(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="inert-consumer-preparation-")
        self.root=Path(self.temp.name);self.number=0
    def tearDown(self):self.temp.cleanup()
    def put(self,raw,name=None,mode=0o600):
        self.number+=1;p=self.root/(name or ("file-"+str(self.number)))
        p.write_bytes(raw);p.chmod(mode);return M.measure(p,raw)
    def doc(self,value,name=None):return self.put(M.canonical(value),name)
    def read(self,row):return json.loads(Path(row["path"]).read_bytes())
    def update(self,row,value):
        raw=M.canonical(value);Path(row["path"]).write_bytes(raw);row.update(M.measure(row["path"],raw))
    def authority(self):
        authority={"host":"actual-fixture-host","ssh_target":"operator@127.0.0.1",
            "remote_state_dir":str(self.root/"remote"),"execution_mode":"operator",
            "controller_state_dir":str(self.root/"controller"),"worker_state_root":str(self.root/"store")}
        base={"state_dir":authority["controller_state_dir"],"hosts":{authority["host"]:{
            "ssh_target":authority["ssh_target"],"remote_state_dir":authority["remote_state_dir"],
            "execution_mode":"operator","ssh_config_file":str(self.root/"private-ssh.conf"),
            "allow_execute":True,"allow_write":True,"allow_pty":False,
            "allow_detached_fallback":False,"preserved_original_option":"opaque"}}}
        return authority,base,{"authority":self.put(M.wire(authority)),
                              "ordinary_runtime_config":self.doc(base)}
    def source_pair(self):
        result={}
        for name,commit,tree,count in (("core",M.CORE_COMMIT,M.CORE_TREE,4781),
                ("runtime",M.RUNTIME_COMMIT,M.RUNTIME_TREE,11702)):
            path=self.root/name;path.mkdir(exist_ok=True)
            result[name+"_source"]={"path":str(path),"commit":commit,"tree":tree,"file_count":count}
        return result
    def driver_result(self):
        qc={key:None for key in ("runtime_source","core_source","binary","build_receipt",
            "expected_authority","runtime_config","artifacts")}
        qc.update(schema=M.DRIVER_SCHEMA+".input",output=str(self.root/"execution"))
        qr={"schema":M.DRIVER_SCHEMA,"passed":True,"complete_source_pair_unchanged":True,
            "actual_rust_owner_capture_observed":True,"same_request_same_owner_after_rust_restart":True,
            "sessions":[{"returncode":0,"actions":["stdin_eof"],"reader_closed":True} for _ in range(2)],
            "cases":[{"name":name} for name in ("text-first","text-same-request-after-rust-restart",
                                               "binary","resource","missing-artifact")]}
        return qr,qc,{"path":qc["output"]+"/REPORT.json"},{"path":qc["output"]+"/INPUT.json"}


    def test_duplicate_json_key(self):
        with self.assertRaises(ValueError):M.decode(b'{"a":1,"a":2}')
    def test_nonfinite_json(self):
        with self.assertRaises(ValueError):M.decode(b'{"a":NaN}')
    def test_real_single_link_capture_and_closure(self):
        row=self.put(b"original")
        captured=M.Inputs();self.assertEqual(captured.read(row),b"original");captured.finish()
    def test_hardlink_refused(self):
        row=self.put(b"one");os.link(row["path"],self.root/"alias")
        with self.assertRaises(ValueError):M.Inputs().read(row)
    def test_symlink_ancestor_refused(self):
        p=self.root/"real";p.mkdir();(p/"f").write_bytes(b"one")
        (self.root/"alias").symlink_to(p,target_is_directory=True)
        with self.assertRaises(ValueError):M.Inputs().read(M.measure(self.root/"alias"/"f",b"one"))
    def test_fifo_refused_without_open_blocking(self):
        p=self.root/"fifo";os.mkfifo(p)
        with self.assertRaises(ValueError):M.read_regular(p,100,1)
    def test_extent_cap_refused(self):
        row=self.put(b"1234")
        with self.assertRaises(ValueError):M.Inputs().read(row,3)
    def test_input_changed_after_capture_refused(self):
        row=self.put(b"original");captured=M.Inputs();captured.read(row)
        Path(row["path"]).write_bytes(b"changed!")
        with self.assertRaises(ValueError):captured.finish()
    def test_same_bytes_inode_replacement_refused(self):
        row=self.put(b"original");captured=M.Inputs();captured.read(row)
        replacement=self.put(b"original");os.replace(replacement["path"],row["path"])
        with self.assertRaises(ValueError):captured.finish()
    def test_noncanonical_path_refused(self):
        with self.assertRaises(ValueError):M.absolute(str(self.root)+"/../other")
    def test_exact_authority_preserves_ssh_options(self):
        authority,base,cfg=self.authority();actual,kept=M.validate_authority(M.Inputs(),cfg)
        self.assertEqual(actual,authority);self.assertEqual(kept,base)
    def test_authority_lf_refused(self):
        authority,_,cfg=self.authority();cfg["authority"]=self.doc(authority)
        with self.assertRaises(ValueError):M.validate_authority(M.Inputs(),cfg)
    def test_authority_missing_field_refused(self):
        authority,_,cfg=self.authority();del authority["worker_state_root"]
        cfg["authority"]=self.put(M.wire(authority))
        with self.assertRaises(ValueError):M.validate_authority(M.Inputs(),cfg)
    def test_mismatched_ssh_target_refused(self):
        authority,base,cfg=self.authority();base["hosts"][authority["host"]]["ssh_target"]="another"
        cfg["ordinary_runtime_config"]=self.doc(base)
        with self.assertRaises(ValueError):M.validate_authority(M.Inputs(),cfg)
    def test_implicit_legacy_selection_refused(self):
        _,base,cfg=self.authority();base["hia_worker"]=None;cfg["ordinary_runtime_config"]=self.doc(base)
        with self.assertRaises(ValueError):M.validate_authority(M.Inputs(),cfg)
    def test_detached_fallback_refused(self):
        authority,base,cfg=self.authority();base["hosts"][authority["host"]]["allow_detached_fallback"]=True
        cfg["ordinary_runtime_config"]=self.doc(base)
        with self.assertRaises(ValueError):M.validate_authority(M.Inputs(),cfg)
    def test_source_pair_does_not_accept_older_runtime(self):
        cfg=self.source_pair();cfg["runtime_source"]["commit"]="76cfb85fb72ac0ffd6bba1e537fcd6fdd303e5b2"
        with self.assertRaises(ValueError):M.source_pair(cfg)
    def test_source_count_does_not_accept_boolean(self):
        cfg=self.source_pair();cfg["core_source"]["file_count"]=True
        with self.assertRaises(ValueError):M.source_pair(cfg)


    def test_original_owner_budget_and_echild(self):
        self.assertTrue(M.owner_completed(owner(),20))
        self.assertFalse(M.owner_completed(owner(21),20))
        bad=owner();bad["cleanup"]["observed_echild"]=False;self.assertFalse(M.owner_completed(bad,20))
        bad=owner();bad["timed_out"]=True;self.assertFalse(M.owner_completed(bad,20))
    def test_driver_result_normal_eof_and_complete_cases(self):
        M.validate_driver_result(*self.driver_result())
    def test_driver_forced_close_refused(self):
        qr,qc,rp,ip=self.driver_result();qr["sessions"][1]["actions"].append("kill")
        with self.assertRaises(ValueError):M.validate_driver_result(qr,qc,rp,ip)
    def test_driver_unclosed_source_refused(self):
        qr,qc,rp,ip=self.driver_result();qr["complete_source_pair_unchanged"]=False
        with self.assertRaises(ValueError):M.validate_driver_result(qr,qc,rp,ip)
    def test_driver_different_original_report_path_refused(self):
        qr,qc,rp,ip=self.driver_result();rp["path"]=str(self.root/"future-report.json")
        with self.assertRaises(ValueError):M.validate_driver_result(qr,qc,rp,ip)
    def test_driver_missing_original_case_refused(self):
        qr,qc,rp,ip=self.driver_result();qr["cases"].pop()
        with self.assertRaises(ValueError):M.validate_driver_result(qr,qc,rp,ip)
    def test_production_source_has_no_process_or_state_mutation_entry(self):
        tree=ast.parse(SOURCE.read_bytes())
        imports={node.name for statement in ast.walk(tree) if isinstance(statement,ast.Import)
                 for node in statement.names}
        self.assertFalse(imports & {"subprocess","signal","socket","sqlite3","shutil"})
        names={node.func.attr for node in ast.walk(tree) if isinstance(node,ast.Call)
               and isinstance(node.func,ast.Attribute)}
        self.assertFalse(names & {"system","popen","fork","execv","execve","spawnv","kill","killpg","unlink","remove","rmdir"})
    def test_terminal_refuses_future_report_before_writing(self):
        original=self.put(b"retained")
        held=M.Inputs();held.read(original)
        previous={"schema":M.SCHEMA,"stage":"driver","passed":True,"original_inputs_unchanged":True,
            "native_execution_started":False,"original_inputs":held.retained(),
            "consumer_input":self.doc({"inert":"input"})}
        prep=self.doc(previous);missing=M.measure(self.root/"not-created-report",b"")
        cfg={"schema":M.SCHEMA+".terminal-input","driver_preparation":prep,
             "qualification_report":missing,"qualification_input":missing}
        out=self.root/"terminal";out.mkdir()
        with self.assertRaises(FileNotFoundError):M.prepare_terminal(M.Inputs(),cfg,out,{})
        self.assertEqual(list(out.iterdir()),[])
    def test_terminal_refuses_replaced_original_before_writing(self):
        original=self.put(b"retained");held=M.Inputs();held.read(original)
        previous={"schema":M.SCHEMA,"stage":"driver","passed":True,"original_inputs_unchanged":True,
            "native_execution_started":False,"original_inputs":held.retained()}
        prep=self.doc(previous);replacement=self.put(b"retained")
        os.replace(replacement["path"],original["path"])
        cfg={"schema":M.SCHEMA+".terminal-input","driver_preparation":prep,
             "qualification_report":original,"qualification_input":original}
        out=self.root/"terminal";out.mkdir()
        with self.assertRaises(ValueError):M.prepare_terminal(M.Inputs(),cfg,out,{})
        self.assertEqual(list(out.iterdir()),[])


    def domain_fixture(self,domain):
        pair=M.source_pair(self.source_pair())
        products={key:None for key in ("domain","subject","ledger_config","ordinary_report","store_seed",
            "installed_root","collection","capsule","native_identity")}
        products["domain"]=self.doc(domain)
        return {"native_products":products},pair
    def test_domain_rejects_runtime_count_as_core_count(self):
        domain=copy.deepcopy(DOMAIN);domain["source_files"]=11702
        cfg,pair=self.domain_fixture(domain)
        with self.assertRaisesRegex(ValueError,"declared source family"):
            M.validate_native(M.Inputs(),cfg,pair,{})
    def test_domain_rejects_mixed_runtime_component(self):
        domain=copy.deepcopy(DOMAIN)
        domain["source"]["source_profiles"]["store"]["commit"]="76cfb85fb72ac0ffd6bba1e537fcd6fdd303e5b2"
        cfg,pair=self.domain_fixture(domain)
        with self.assertRaisesRegex(ValueError,"Runtime producers"):
            M.validate_native(M.Inputs(),cfg,pair,{})
    def test_domain_rejects_another_core(self):
        domain=copy.deepcopy(DOMAIN);domain["source"]["core"]["commit"]="0"*40
        cfg,pair=self.domain_fixture(domain)
        with self.assertRaisesRegex(ValueError,"Core source"):
            M.validate_native(M.Inputs(),cfg,pair,{})


    def policy_fixture(self):
        compiler=self.put(b"inert compiler");source=self.put(b"inert policy source")
        image=self.put(b"inert image");installation=self.doc({"inert":"not installed"})
        input_file=self.put(Path(source["path"]).read_bytes())
        output=self.put(Path(image["path"]).read_bytes()+b"padding")
        native_request=self.doc({"image":compiler["path"],"image_sha256":compiler["sha256"],
            "source":input_file["path"],"source_sha256":source["sha256"],"output":output["path"]})
        native_receipt=self.doc({"status":"returned","abi_status":0,"source_unchanged":True,
            "forbidden_compiler_modules_loaded":[],"produced_sha256":image["sha256"],
            "produced_bytes":image["bytes"],"input_sha256":source["sha256"],"artifact_sha256":compiler["sha256"]})
        empty_a=self.put(b"");empty_b=self.put(b"")
        native={"image.bin":image,"input.bin":input_file,"output.bin":output,
            "request.json":native_request,"receipt.json":native_receipt,
            "stdout.log":empty_a,"stderr.log":empty_b}
        request=self.doc({"qualification_seconds":20,"cleanup_seconds":3,
            "started_ns":9007199254740993,"deadline_ns":9007219254740993,
            "command":["inert-never-executed"],"cwd":str(self.root),"env":{}})
        observed=owner();observed["request_sha256"]=request["sha256"]
        receipt=self.doc({key:value for key,value in observed.items() if key!="supervisor_returncode"})
        observed["receipt_sha256"]=receipt["sha256"]
        owner_files={"receipt":receipt,"request":request}
        for name in ("supervisor_stdout","supervisor_stderr","stdout","stderr"):
            owner_files[name]=self.put(b"")
        owned={"observed":observed,"qualification_seconds":20,"cleanup_seconds":3,
            "argv":["inert-never-executed"],"cwd":str(self.root),"env":{},"original_files":owner_files}
        snapshots={name:self.doc({"inert":"source snapshot"}) for name in ("core","runtime")}
        after={name:self.doc({"inert":"source snapshot"}) for name in ("core","runtime")}
        pair={name:{key:row[key] for key in ("commit","tree")}
              for name,row in ((name,self.source_pair()[name+"_source"]) for name in ("core","runtime"))}
        build={"schema":"hepta.audit.native-read-ci-success-policy-build.v1","status":"PASS","errors":[],
            "actual_policy_compile":True,"source_unchanged":True,"inputs_unchanged":True,
            "source_pair":pair,"owner":owned,"original_files":native,"compiler":compiler,
            "source":source,"image":image,"source_before":snapshots,"source_after":after}
        cfg={"success_policy":self.doc(build)}
        patches={"SUCCESS_COMPILER":compiler["sha256"],"SUCCESS_SOURCE":source["sha256"],
                 "SUCCESS_IMAGE":image["sha256"]}
        return cfg,build,pair,installation,patches
    def test_separate_native_receipt_and_original_owner(self):
        cfg,build,pair,installation,patches=self.policy_fixture()
        with mock.patch.multiple(M,**patches):
            manifest=M.validate_success_policy(M.Inputs(),cfg,pair,installation)
        self.assertEqual(manifest["compiler_receipt"],M.locator(build["original_files"]["receipt.json"]))
        self.assertNotEqual(manifest["compiler_receipt"]["path"],build["owner"]["original_files"]["receipt"]["path"])
        self.assertFalse(manifest["cold_qualified"]);self.assertFalse(manifest["whole_stack_closure"])
    def test_native_policy_abi_failure_refused(self):
        cfg,build,pair,installation,patches=self.policy_fixture()
        row=build["original_files"]["receipt.json"];receipt=self.read(row);receipt["abi_status"]=1
        self.update(row,receipt);self.update(cfg["success_policy"],build)
        with mock.patch.multiple(M,**patches),self.assertRaises(ValueError):
            M.validate_success_policy(M.Inputs(),cfg,pair,installation)
    def test_policy_owner_timeout_refused(self):
        cfg,build,pair,installation,patches=self.policy_fixture()
        build["owner"]["observed"]["timed_out"]=True;self.update(cfg["success_policy"],build)
        with mock.patch.multiple(M,**patches),self.assertRaises(ValueError):
            M.validate_success_policy(M.Inputs(),cfg,pair,installation)
    def test_policy_source_input_relation_refused(self):
        cfg,build,pair,installation,patches=self.policy_fixture()
        build["original_files"]["input.bin"]=self.put(b"another input");self.update(cfg["success_policy"],build)
        with mock.patch.multiple(M,**patches),self.assertRaises(ValueError):
            M.validate_success_policy(M.Inputs(),cfg,pair,installation)
    def test_policy_owner_native_receipt_substitution_refused(self):
        cfg,build,pair,installation,patches=self.policy_fixture()
        build["original_files"]["receipt.json"]=build["owner"]["original_files"]["receipt"]
        self.update(cfg["success_policy"],build)
        with mock.patch.multiple(M,**patches),self.assertRaises(ValueError):
            M.validate_success_policy(M.Inputs(),cfg,pair,installation)

    def test_discovery_rejects_same_bytes_replacement_between_reads(self):
        row=self.put(b"original");replacement=self.put(b"original")
        read=M.read_regular;calls=[]
        def raced(path,cap,links):
            result=read(path,cap,links);calls.append(str(path))
            if len(calls)==1:os.replace(replacement["path"],row["path"])
            return result
        with mock.patch.object(M,"read_regular",side_effect=raced):
            with self.assertRaisesRegex(ValueError,"replaced after discovery"):
                M.Inputs().discover(row["path"])
        self.assertEqual(len(calls),2)
    def build_owner_fixture(self):
        files={name:self.put(b"") for name in
               ("receipt","request","stdout","stderr","supervisor_stdout","supervisor_stderr")}
        implementation="f"*64;environment={"LANG":"C"}
        request={"command":["inert-cargo","--version","--verbose"],"cwd":str(self.root),
                 "env":environment,"qualification_seconds":30,"cleanup_seconds":3,
                 "started_ns":9007199254740993,"deadline_ns":9007229254740993,
                 "implementation_sha256":implementation,
                 **{name+"_path":files[name]["path"] for name in ("receipt","stdout","stderr")}}
        self.update(files["request"],request)
        observed=owner(30);observed.update(request_sha256=files["request"]["sha256"],
                                         implementation_sha256=implementation)
        item={"qualification_seconds":30,"cleanup_seconds":3,"observed":observed,
              "argv":request["command"],"cwd":str(self.root),"original_files":files}
        self.refresh_build_owner(item)
        return item,environment,implementation
    def refresh_build_owner(self,item):
        row=item["original_files"]["receipt"];observed=item["observed"]
        self.update(row,{key:value for key,value in observed.items()
                         if key not in ("receipt_sha256","supervisor_returncode")})
        observed["receipt_sha256"]=row["sha256"]
    def test_build_owner_complete_original_association(self):
        item,environment,implementation=self.build_owner_fixture()
        M.validate_build_owner(M.Inputs(),item,30,environment,implementation)
    def test_build_owner_uncompared_receipt_field_substitution_refused(self):
        item,environment,implementation=self.build_owner_fixture()
        row=item["original_files"]["receipt"];value=self.read(row);value["request_sha256"]="e"*64
        self.update(row,value)
        with self.assertRaisesRegex(ValueError,"receipt or request"):
            M.validate_build_owner(M.Inputs(),item,30,environment,implementation)
    def test_build_owner_rebound_request_argv_substitution_refused(self):
        item,environment,implementation=self.build_owner_fixture()
        row=item["original_files"]["request"];value=self.read(row);value["command"]=["another-inert-command"]
        self.update(row,value);item["observed"]["request_sha256"]=row["sha256"];self.refresh_build_owner(item)
        with self.assertRaisesRegex(ValueError,"invocation"):
            M.validate_build_owner(M.Inputs(),item,30,environment,implementation)


    def preflight_fixture(self):
        authority,base,authority_cfg=self.authority()
        for key in ("remote_state_dir","controller_state_dir","worker_state_root"):
            Path(authority[key]).mkdir()
        manager=self.root/"manager-package";manager.mkdir()
        installed=self.root/"native-installed";installed.mkdir()
        journal=self.root/"journal";journal.mkdir()
        state=self.root/"manager-state";state.mkdir()
        install_raw=M.canonical({"state_root":str(state)})
        install_path=manager/"INSTALLATION.json";install_path.write_bytes(install_raw)
        installation=M.measure(install_path,install_raw)
        pair=self.source_pair();source_pair={name:pair[name+"_source"] for name in ("core","runtime")}
        products={key:None for key in ("domain","subject","ledger_config","ordinary_report","store_seed",
            "installed_root","collection","capsule","native_identity")}
        products["ledger_config"]=self.doc({"journal_root":str(journal)})
        products["subject"]=self.doc({"installation":{"root":str(installed)}})
        cfg={"schema":M.SCHEMA+".input",**pair,**authority_cfg,"binary":None,
             "build_receipt":self.doc({"source_pair":source_pair}),
             "installation":installation,"installation_result":None,
             "success_policy":self.doc({"source_pair":source_pair}),"native_products":products}
        return cfg,authority
    def call_preflight_run(self,cfg,out,stage):
        pin=self.doc(cfg)
        return M.run(types.SimpleNamespace(stage=stage,input=pin["path"],
                      expected_input_sha256=pin["sha256"],output=str(out)))
    def test_output_under_transitive_worker_state_refused_before_mkdir(self):
        cfg,authority=self.preflight_fixture()
        out=Path(authority["worker_state_root"])/"new-evidence"
        with self.assertRaisesRegex(ValueError,"state or source root"):
            self.call_preflight_run(cfg,out,"driver")
        self.assertFalse(out.exists())
    def test_output_containing_transitive_state_refused_before_mkdir(self):
        cfg,authority=self.preflight_fixture();out=self.root/"absent-output"
        authority["worker_state_root"]=str(out/"state");cfg["authority"]=self.put(M.wire(authority))
        with self.assertRaisesRegex(ValueError,"state or source root"):
            self.call_preflight_run(cfg,out,"driver")
        self.assertFalse(out.exists())
    def test_terminal_transitive_journal_output_refused_before_mkdir(self):
        original,authority=self.preflight_fixture()
        previous={"schema":M.SCHEMA,"stage":"driver","passed":True,
                  "preparation_input":self.doc(original)}
        prep=self.root/"previous-preparation";prep.mkdir()
        execution=self.root/"previous-execution";execution.mkdir()
        cfg={"schema":M.SCHEMA+".terminal-input",
             "driver_preparation":M.save(prep/"REPORT.json",M.canonical(previous)),
             "qualification_report":M.save(execution/"REPORT.json",M.canonical({"inert":"report"})),
             "qualification_input":M.save(execution/"INPUT.json",M.canonical({"inert":"input"}))}
        out=Path(self.read(original["native_products"]["ledger_config"])["journal_root"])/"new-evidence"
        with self.assertRaisesRegex(ValueError,"state or source root"):
            self.call_preflight_run(cfg,out,"terminal")
        self.assertFalse(out.exists())
    def test_disjoint_output_preflight_preserves_transitive_inputs(self):
        cfg,_=self.preflight_fixture();inputs=M.Inputs();out=self.root/"new-evidence"
        roots=M.protected_output_roots(inputs,cfg,"driver")
        M.require_output_disjoint(out,roots);inputs.finish();self.assertFalse(out.exists())

if __name__=="__main__":unittest.main(verbosity=2)
