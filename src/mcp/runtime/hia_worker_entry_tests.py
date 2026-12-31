# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Linux transport controls; the exact supervisor source arrives on stdin."""
import ast,contextlib,errno,fcntl,json,os,pathlib,re,select,signal,stat,struct,subprocess,sys,tempfile,time,types,unittest
scope={"__name__":"_hia_selected_worker_capture_under_test"}
source_inputs=json.loads(sys.stdin.buffer.read())
exec(compile(source_inputs["capture"],"hia_worker_entry.py","exec"),scope)
# Parse the production supervisor literal and use its actual launch sequence.
# The test does not duplicate the ordering or deadline predicate under review.
matches=re.findall(r'const START_CODE: &str = r#"(.*?)"#;',source_inputs["supervisor_rust"],re.S)
assert len(matches)==1
start_module=ast.parse(matches[0])
runner_assignments=[node for node in start_module.body if isinstance(node,ast.Assign)
    and any(isinstance(target,ast.Name) and target.id=="runner" for target in node.targets)
    and isinstance(node.value,ast.Constant)]
assert len(runner_assignments)==1 and isinstance(runner_assignments[0].value,ast.Constant)
runner_module=ast.parse(runner_assignments[0].value.value)
launch_blocks=[node for node in runner_module.body if isinstance(node,ast.Try)
    and any(isinstance(child,ast.Assign) and any(isinstance(target,ast.Name) and target.id=="child" for target in child.targets)
        and isinstance(child.value,ast.Call) and isinstance(child.value.func,ast.Attribute)
        and isinstance(child.value.func.value,ast.Name) and child.value.func.value.id=="subprocess"
        and child.value.func.attr=="Popen" for child in node.body)]
assert len(launch_blocks)==1
production_launch=compile(ast.fix_missing_locations(ast.Module(body=launch_blocks[0].body,type_ignores=[])),
    "actual_START_CODE_launch_sequence","exec")
# Exercise the real durable staging and runner-open blocks as well. They are
# intentionally obtained from START_CODE, not rewritten as a test-only launcher.
stage_functions=[n for n in start_module.body if isinstance(n,ast.FunctionDef) and n.name=="stage_file"]
pop_nodes=[n for n in start_module.body if isinstance(n,ast.Assign)
    and any(isinstance(x,ast.Name) and x.id=="stdin_text" for x in n.targets)]
existing_nodes=[n for n in start_module.body if isinstance(n,ast.Assign)
    and any(isinstance(x,ast.Name) and x.id=="existing" for x in n.targets)]
stage_branches=[n for n in start_module.body if isinstance(n,ast.If)
    and isinstance(n.test,ast.Compare) and isinstance(n.test.left,ast.Name)
    and n.test.left.id=="existing"]
assert len(stage_functions)==len(pop_nodes)==len(existing_nodes)==len(stage_branches)==1
production_stage=compile(ast.fix_missing_locations(ast.Module(
    body=stage_functions+pop_nodes+existing_nodes+stage_branches,type_ignores=[])),
    "actual_START_CODE_stdin_staging","exec")
open_assignments=[n for n in runner_module.body if isinstance(n,ast.Assign)
    and any(isinstance(x,ast.Name) and x.id=="stdin_handle" for x in n.targets)]
open_branches=[n for n in runner_module.body if isinstance(n,ast.If)
    and isinstance(n.test,ast.Call) and isinstance(n.test.func,ast.Attribute)
    and isinstance(n.test.func.value,ast.Name) and n.test.func.value.id=="req"
    and n.test.func.attr=="get" and len(n.test.args)==1
    and isinstance(n.test.args[0],ast.Constant) and n.test.args[0].value=="stdin_path"]
assert len(open_assignments)==len(open_branches)==1
production_open=compile(ast.fix_missing_locations(ast.Module(
    body=open_assignments+open_branches,type_ignores=[])),
    "actual_START_CODE_stdin_open","exec")
assert len(source_inputs["stdin_bindings"])==3
@contextlib.contextmanager
def staged_input(directory,row):
    req=json.loads(json.dumps(row["request"],ensure_ascii=False))
    original=req["stdin"].encode("utf-8")
    req.pop("host")
    req.update(job_dir=str(directory),job_id="fixed-original-input",
        request_digest=row["request_digest"],request_fingerprint=row["request_digest"],
        platform="linux",execution_mode="operator",hia_worker_release=row["selection"],
        hia_worker_cgroup_protocol=1)
    pin=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    handle=None
    try:
        namespace={"os":os,"pathlib":pathlib,"json":json,"job":directory,
            "_hepta_directory_pins":[pin],"req":req,"read_json":lambda name:None}
        exec(production_stage,namespace)
        req=json.loads((directory/"request.json").read_bytes())
        assert "stdin" not in req and (directory/"stdin.bin").read_bytes()==original
        namespace.update(req=req,subprocess=subprocess)
        exec(production_open,namespace)
        handle=namespace["stdin_handle"]
        yield req,handle,row["profile"],original
    finally:
        if handle is not None:handle.close()
        os.close(pin)
def tiny_elf(code):
    body=b"\xb8\x3c\x00\x00\x00\xbf"+struct.pack("<I",code)+b"\x0f\x05"
    size=120+len(body)
    return (b"\x7fELF\x02\x01\x01\x00"+b"\0"*8+
        struct.pack("<HHIQQQIHHHHHH",2,62,1,0x400078,64,0,0,64,56,1,0,0,0)+
        struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,size,size,4096)+body)
def close_image_on_exec(fd):
    fcntl.fcntl(fd,fcntl.F_SETFD,fcntl.fcntl(fd,fcntl.F_GETFD)|fcntl.FD_CLOEXEC)
class PinnedEntryCaptureTests(unittest.TestCase):
    def test_execute_only_shared_ancestor_keeps_final_inventory_and_symlink_checks(self):
        with tempfile.TemporaryDirectory(prefix="hia-entry-traverse-") as raw:
            base=pathlib.Path(raw)
            shared=base/"shared";shared.mkdir(mode=0o700)
            final=shared/"installation";final.mkdir(mode=0o700)
            payload=final/"payload";payload.write_bytes(b"complete original bytes");payload.chmod(0o400)
            alias=shared/"alias";alias.symlink_to("installation",target_is_directory=True)
            # A root CI runner drops privilege only in this isolated child so
            # the actual kernel permission boundary cannot be bypassed by DAC.
            if os.geteuid()==0:
                for path in (base,shared,final,payload):os.chown(path,65534,65534)
            shared.chmod(0o111)
            read_fd,write_fd=os.pipe2(os.O_CLOEXEC)
            child=os.fork()
            if child==0:
                os.close(read_fd)
                try:
                    if os.geteuid()==0:
                        os.setgroups([]);os.setgid(65534);os.setuid(65534)
                    try:denied=os.open(shared,os.O_RDONLY|os.O_DIRECTORY)
                    except PermissionError:pass
                    else:
                        os.close(denied)
                        raise AssertionError("control ancestor was readable")
                    with scope["_hr_root"](str(final)) as held:
                        inventory=scope["_hr_inventory"](held,time.monotonic()+5)
                        opened=scope["_hr_open"](held,"payload")
                        try:
                            row,original=scope["_hr_capture"](opened,4096,time.monotonic()+5,True)
                            assert original==b"complete original bytes"
                            assert inventory["files"]==[{"path":"payload",**row}]
                        finally:os.close(opened)
                    try:
                        with scope["_hr_root"](str(alias)):pass
                    except OSError:pass
                    else:raise AssertionError("symbolic root was admitted")
                    os.write(write_fd,b"PASS")
                    os._exit(0)
                except BaseException as error:
                    os.write(write_fd,(type(error).__name__+": "+str(error)).encode()[:4096])
                    os._exit(1)
            os.close(write_fd)
            try:
                ready,_,_=select.select([read_fd],[],[],10)
                if not ready:
                    os.kill(child,signal.SIGKILL);os.waitpid(child,0)
                    self.fail("original permission-control child exceeded its deadline")
                result=os.read(read_fd,4096)
                waited,status=os.waitpid(child,0)
                self.assertEqual(waited,child)
                self.assertEqual(os.waitstatus_to_exitcode(status),0,result.decode())
                self.assertEqual(result,b"PASS")
            finally:
                os.close(read_fd)
                shared.chmod(0o700)

    def test_actual_sealed_image_exec_survives_replaced_locator(self):
        with tempfile.TemporaryDirectory(prefix="hia-entry-") as directory:
            path=pathlib.Path(directory)/"entry";original=tiny_elf(37)
            path.write_bytes(original);path.chmod(0o500)
            with scope["_hr_root"](directory) as root:anchor=scope["_hr_open"](root,"entry")
            try:
                row,captured=scope["_hr_capture"](anchor,4096,time.monotonic()+5,True)
                self.assertEqual(captured,original);image=scope["_hr_seal"](captured)
                try:
                    replacement=pathlib.Path(directory)/"replacement"
                    replacement.write_bytes(tiny_elf(41));replacement.chmod(0o500);replacement.replace(path)
                    self.assertEqual(subprocess.run([str(path)],timeout=5).returncode,41)
                    result=subprocess.run([str(path)],executable="/proc/self/fd/"+str(image),
                        pass_fds=(image,anchor),preexec_fn=lambda:close_image_on_exec(image),timeout=5)
                    self.assertEqual(result.returncode,37)
                    self.assertEqual(os.pread(image,len(original)+1,0),original)
                    self.assertEqual(os.pread(anchor,len(original)+1,0),original)
                    self.assertEqual(fcntl.fcntl(image,fcntl.F_GET_SEALS),15)
                    self.assertEqual(stat.S_IMODE(os.fstat(image).st_mode),0o500)
                    for change in (lambda:os.pwrite(image,b"X",0),
                        lambda:os.ftruncate(image,len(original)-1),lambda:os.ftruncate(image,len(original)+1)):
                        with self.assertRaises(OSError) as caught:change()
                        self.assertEqual(caught.exception.errno,errno.EPERM)
                    self.assertEqual(row["bytes"],len(original))
                finally:os.close(image)
            finally:os.close(anchor)
    def test_actual_image_descriptor_is_closed_after_exec(self):
        # Only the transport descriptor mechanism; not native Worker admission.
        raw=pathlib.Path("/proc/self/exe").resolve(strict=True).read_bytes()
        image=scope["_hr_seal"](raw)
        try:
            code=("import os,errno; n="+str(image)+"\ntry: os.fstat(n)\n"
                "except OSError as e: assert e.errno == errno.EBADF\n"
                "else: raise AssertionError('image descriptor escaped exec')\n")
            result=subprocess.run(["python3","-B","-c",code],
                executable="/proc/self/fd/"+str(image),pass_fds=(image,),
                preexec_fn=lambda:close_image_on_exec(image),
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
        finally:os.close(image)
    def test_child_diagnostic_descriptors_are_closed_by_original_exec(self):
        # A transport-only Python ELF verifies the descriptor boundary. It is
        # neither an admitted selected Worker nor a production qualification.
        image=scope["_hr_seal"](pathlib.Path("/proc/self/exe").resolve(strict=True).read_bytes())
        selected=scope["HiaCapturedWorkerEntry"](image,os.dup(image),None,
            "a"*64,"b"*64,"c"*64,time.monotonic()+10)
        try:
            selected.prepare_launch_diagnostic()
            closed=(image,selected._launch_read,selected._launch_write)
            self.assertTrue(all(type(fd) is int for fd in closed))
            code=("import os,errno\nfor n in "+repr(closed)+":\n"
                " try: os.fstat(n)\n except OSError as e: assert e.errno == errno.EBADF\n"
                " else: raise AssertionError('private diagnostic descriptor escaped exec')\n"
                "os.fstat("+str(selected.anchor)+")\n")
            def before_exec():
                close_image_on_exec(image)
                selected.capture_child_launch_diagnostic()
            result=subprocess.run(["python3","-B","-c",code],
                executable=selected.executable,pass_fds=selected.inherited,
                preexec_fn=before_exec,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
        finally:selected.close()
    def test_complete_inventory_rejects_symlinks_and_special_objects(self):
        with tempfile.TemporaryDirectory(prefix="hia-entry-") as directory:
            path=pathlib.Path(directory);child=path/"nested";child.mkdir(mode=0o700)
            (child/"file").write_bytes(b"original");(child/"file").chmod(0o400)
            with scope["_hr_root"](directory) as root:
                original=scope["_hr_inventory"](root,time.monotonic()+5)
                self.assertEqual([r["path"] for r in original["files"]],["nested/file"])
                self.assertEqual([r["path"] for r in original["directories"]],["","nested"])
                extra=path/"extra";extra.write_bytes(b"extra");extra.chmod(0o400)
                self.assertNotEqual(scope["_hr_inventory"](root,time.monotonic()+5),original)
                extra.unlink();extra.symlink_to(child/"file")
                with self.assertRaisesRegex(ValueError,"symlink or special"):
                    scope["_hr_inventory"](root,time.monotonic()+5)
                extra.unlink();os.mkfifo(extra,0o600)
                with self.assertRaisesRegex(ValueError,"symlink or special"):
                    scope["_hr_inventory"](root,time.monotonic()+5)
    def test_capture_uses_original_deadline_and_detects_changed_file(self):
        with tempfile.TemporaryDirectory(prefix="hia-entry-") as directory:
            path=pathlib.Path(directory)/"entry";path.write_bytes(b"A"*128);path.chmod(0o500)
            with scope["_hr_root"](directory) as root:fd=scope["_hr_open"](root,"entry")
            try:
                with self.assertRaises(TimeoutError):scope["_hr_capture"](fd,4096,time.monotonic()-1,True)
                with self.assertRaisesRegex(ValueError,"exceeds"):scope["_hr_capture"](fd,127,time.monotonic()+5,True)
                old=os.pread;changed=False
                def change_after_read(selected,count,offset):
                    nonlocal changed
                    raw=old(selected,count,offset)
                    if selected==fd and raw and not changed:
                        changed=True;path.chmod(0o700);path.write_bytes(b"B"*128)
                    return raw
                os.pread=change_after_read
                try:
                    with self.assertRaisesRegex(ValueError,"changed"):scope["_hr_capture"](fd,4096,time.monotonic()+5,True)
                finally:os.pread=old
            finally:os.close(fd)
    def test_actual_supervisor_refuses_spawn_when_receipt_fsync_consumes_original_deadline(self):
        # Execute the actual production AST with controlled persistence time.
        # Existing tests above independently execute real sealed ELF images.
        with tempfile.TemporaryDirectory(prefix="hia-entry-deadline-") as directory:
            path=pathlib.Path(directory);entry=path/"entry";entry.write_bytes(tiny_elf(37));entry.chmod(0o500)
            anchor=os.open(entry,os.O_RDONLY|os.O_CLOEXEC)
            image=scope["_hr_seal"](entry.read_bytes())
            input_image=scope["_hr_seal"](b"original stdin\n","test-selected-stdin",0o400)
            cwd_owner=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try:
                for delayed_receipt,delay,expected_spawns in (
                        (name,elapsed,spawns) for name in ("worker-release-cgroup.json","worker-release-entry.json")
                        for elapsed,spawns in ((0.0,1),(4.9,1),(5.0,0),(6.0,0))):
                    with self.subTest(receipt=delayed_receipt,receipt_elapsed=delay):
                        clock=types.SimpleNamespace(value=5.0);calls=[];receipts=[]
                        selected=types.SimpleNamespace(deadline=10.0,subject_sha256="1"*64,
                            entry_sha256="2"*64,image=image,stdin=input_image,
                            stdin_sha256=scope["_hr_sha"](b"original stdin\n"),
                            executable="/proc/self/fd/"+str(image),inherited=(image,anchor),
                            prepare_launch_diagnostic=lambda:None,capture_child_launch_diagnostic=lambda:None)
                        def atomic(name,value):
                            output=path/name
                            with output.open("wb") as stream:
                                stream.write(json.dumps(value,sort_keys=True).encode())
                                stream.flush();os.fsync(stream.fileno())
                            receipts.append(name)
                            if name==delayed_receipt:clock.value+=delay
                        def popen(*args,**kwargs):
                            calls.append((args,kwargs));return types.SimpleNamespace(pid=12345)
                        namespace={"os":os,"fcntl":fcntl,"stat":stat,"time":types.SimpleNamespace(monotonic=lambda:clock.value),
                            "subprocess":types.SimpleNamespace(Popen=popen,PIPE=subprocess.PIPE),
                            "pin_workload_cwd":lambda:cwd_owner,"prepare_engine_scratch":lambda:None,
                            # This isolates the existing entry/stdin boundary. The separate
                            # cgroup component has real kernel/InvocationID controls.
                            "owner_binding":{"entry_control_fixture":True},"launch_backend":"systemd",
                            "capture_hia_worker_cgroup":lambda request,owner,backend,deadline:
                                {"entry_control_fixture":True},
                            "prepare_hia_worker_entry":lambda request,environment,original_stdin:selected,
                            "atomic":atomic,"process_identity":lambda pid:{"pid":pid},
                            "env":{},"req":{"hia_worker_release":{},"hia_worker_cgroup_protocol":1,
                                "job_id":"fixed-original","request_digest":"3"*64},
                            "cancel_requested":False,"selected_worker":None,"selected_worker_deadline":None,
                            "stdin_handle":None,"child":None}
                        if expected_spawns:
                            exec(production_launch,namespace)
                            self.assertEqual(receipts,["worker-release-cgroup.json","worker-release-entry.json","child.json"])
                        else:
                            with self.assertRaisesRegex(TimeoutError,"original selected Worker deadline expired before exec"):
                                exec(production_launch,namespace)
                            self.assertIsNone(namespace["child"])
                            self.assertEqual(receipts,["worker-release-cgroup.json","worker-release-entry.json"])
                        self.assertEqual(len(calls),expected_spawns)
                        self.assertEqual(namespace["selected_worker_deadline"],10.0)
            finally:
                os.close(cwd_owner);os.close(image);os.close(anchor);os.close(input_image)
    def test_actual_supervisor_keeps_sole_spawn_closed_on_cgroup_failure(self):
        # Execute the production launch AST with the new capture unavailable.
        with tempfile.TemporaryDirectory(prefix="hia-entry-cgroup-barrier-") as directory:
            cwd_owner=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try:
                for failure in ("protocol","capture","publication"):
                    with self.subTest(failure=failure):
                        original_owner={"entry_control_fixture":True}
                        selected=types.SimpleNamespace(deadline=time.monotonic()+10)
                        calls=[];receipts=[];captures=[]
                        req={"hia_worker_release":{},"hia_worker_cgroup_protocol":1}
                        if failure=="protocol":req["hia_worker_cgroup_protocol"]=None
                        def capture(request,owner,backend,deadline):
                            self.assertIs(request,req);self.assertIs(owner,original_owner)
                            self.assertEqual(backend,"systemd")
                            self.assertEqual(deadline,selected.deadline)
                            captures.append(True)
                            if failure=="capture":raise ValueError("original cgroup capture refused")
                            return {"entry_control_fixture":True}
                        def atomic(name,value):
                            receipts.append(name)
                            self.assertEqual(name,"worker-release-cgroup.json")
                            raise OSError("original cgroup receipt sync failed")
                        namespace={"os":os,"fcntl":fcntl,"stat":stat,"time":time,
                            "subprocess":types.SimpleNamespace(Popen=lambda *a,**k:calls.append(True),PIPE=subprocess.PIPE),
                            "pin_workload_cwd":lambda:cwd_owner,"prepare_engine_scratch":lambda:None,
                            "prepare_hia_worker_entry":lambda *args:selected,
                            "capture_hia_worker_cgroup":capture,"owner_binding":original_owner,
                            "launch_backend":"systemd","atomic":atomic,"env":{},"req":req,
                            "cancel_requested":False,"selected_worker":None,
                            "selected_worker_deadline":None,"stdin_handle":None,"child":None}
                        expected={"protocol":(RuntimeError,"cgroup protocol"),
                                  "capture":(ValueError,"cgroup capture refused"),
                                  "publication":(OSError,"cgroup receipt sync failed")}[failure]
                        with self.assertRaisesRegex(*expected):exec(production_launch,namespace)
                        self.assertEqual(calls,[])
                        self.assertIsNone(namespace["child"])
                        self.assertEqual(namespace["selected_worker_deadline"],selected.deadline)
                        self.assertEqual(captures,[] if failure=="protocol" else [True])
                        self.assertEqual(receipts,["worker-release-cgroup.json"] if failure=="publication" else [])
            finally:os.close(cwd_owner)
    def test_actual_staging_and_launch_deliver_the_original_bytes_to_a_child(self):
        # Rust supplies these hashes via the real jobs::request_digest, including
        # a canonical Worker request, surrounding whitespace and UTF-8 escapes.
        for row in source_inputs["stdin_bindings"]:
            with self.subTest(digest=row["request_digest"]):
                with tempfile.TemporaryDirectory(prefix="hia-entry-stdin-") as directory:
                    path=pathlib.Path(directory)
                    with staged_input(path,row) as (req,handle,profile,original):
                        self.assertNotIn("stdin",req)
                        self.assertEqual(scope["_hr_original_stdin"](req,profile,handle,time.monotonic()+5),original)
                        self.assertEqual(handle.tell(),0)
                        image=scope["_hr_seal"](tiny_elf(37))
                        input_image=scope["_hr_seal"](original,"test-selected-stdin",0o400)
                        entry=path/"anchor";entry.write_bytes(tiny_elf(37));entry.chmod(0o500)
                        anchor=os.open(entry,os.O_RDONLY|os.O_CLOEXEC)
                        cwd_owner=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
                        calls=[];receipts=[]
                        selected=types.SimpleNamespace(deadline=time.monotonic()+10,
                            subject_sha256="1"*64,entry_sha256="2"*64,image=image,
                            stdin=input_image,stdin_sha256=scope["_hr_sha"](original),
                            executable="/proc/self/fd/"+str(image),inherited=(image,anchor),
                            prepare_launch_diagnostic=lambda:None,capture_child_launch_diagnostic=lambda:None)
                        def capture(request,environment,original_stdin):
                            self.assertIs(original_stdin,handle)
                            self.assertEqual(scope["_hr_original_stdin"](
                                request,profile,original_stdin,selected.deadline),original)
                            return selected
                        def child_consumer(argv,**kwargs):
                            self.assertEqual(kwargs["stdin"],input_image)
                            self.assertEqual(os.lseek(input_image,0,os.SEEK_CUR),0)
                            self.assertEqual(fcntl.fcntl(input_image,fcntl.F_GET_SEALS),15)
                            self.assertEqual(stat.S_IMODE(os.fstat(input_image).st_mode),0o400)
                            # The ordinary original remains the admitted owner
                            # input, but later contents cannot change consumption.
                            (path/"stdin.bin").write_bytes(b"changed after validation")
                            for operation in (lambda:os.pwrite(input_image,b"X",0),
                                    lambda:os.ftruncate(input_image,len(original)+1)):
                                with self.assertRaises(OSError) as denied:operation()
                                self.assertEqual(denied.exception.errno,errno.EPERM)
                            self.assertEqual(argv[1:],req["args"])
                            calls.append(argv)
                            # A real independent byte consumer; these controls
                            # do not claim this fixture is the native Worker.
                            return subprocess.Popen([sys.executable,"-B","-c",
                                "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"],**kwargs)
                        namespace={"os":os,"fcntl":fcntl,"stat":stat,"time":time,
                            "subprocess":types.SimpleNamespace(Popen=child_consumer,PIPE=subprocess.PIPE),
                            "pin_workload_cwd":lambda:cwd_owner,"prepare_engine_scratch":lambda:None,
                            # This isolates the existing entry/stdin boundary. The separate
                            # cgroup component has real kernel/InvocationID controls.
                            "owner_binding":{"entry_control_fixture":True},"launch_backend":"systemd",
                            "capture_hia_worker_cgroup":lambda request,owner,backend,deadline:
                                {"entry_control_fixture":True},
                            "prepare_hia_worker_entry":capture,
                            "atomic":lambda name,value:receipts.append(name),
                            "process_identity":lambda pid:{"pid":pid},"env":os.environ.copy(),"req":req,
                            "cancel_requested":False,"selected_worker":None,"selected_worker_deadline":None,
                            "stdin_handle":handle,"child":None}
                        try:
                            exec(production_launch,namespace)
                            child=namespace["child"];out,err=child.communicate(timeout=10)
                            self.assertEqual(child.returncode,0,err)
                            self.assertEqual(out,original)
                            self.assertNotEqual((path/"stdin.bin").read_bytes(),original)
                            self.assertEqual(handle.tell(),0)
                            self.assertEqual(len(calls),1)
                            self.assertEqual(receipts,["worker-release-cgroup.json","worker-release-entry.json","child.json"])
                        finally:
                            child=namespace["child"]
                            if child is not None and child.poll() is None:
                                child.kill();child.wait(timeout=5)
                            os.close(cwd_owner);os.close(image);os.close(anchor);os.close(input_image)
    def test_actual_prepare_consumes_staged_worker_input_before_inventory_capture(self):
        # Stop only at the separate installation-inventory boundary. All actual
        # process, Worker body, profile and fixed argv checks execute first.
        row=source_inputs["stdin_bindings"][0]
        installed=json.loads(row["selection"]["subject_json"])["worker"]["installation_root"]
        class InventoryBoundary(Exception):pass
        original_root=scope["_hr_root"]
        @contextlib.contextmanager
        def bound_root(path):
            if path==installed:raise InventoryBoundary("input admitted before inventory")
            with original_root(path) as fd:yield fd
        with tempfile.TemporaryDirectory(prefix="hia-entry-stdin-") as directory:
            with staged_input(pathlib.Path(directory),row) as (req,handle,profile,raw):
                scope["_hr_root"]=bound_root
                try:
                    with self.assertRaisesRegex(InventoryBoundary,"input admitted"):
                        scope["prepare_hia_worker_entry"](req,{},handle)
                    self.assertEqual(handle.tell(),0)
                    self.assertEqual(handle.read(),raw)
                finally:scope["_hr_root"]=original_root
    def test_process_digest_refuses_semantically_equal_input_and_rebound_parameters(self):
        row=source_inputs["stdin_bindings"][0]
        for change in ("whitespace","host","args","cwd","env","nice","timeout"):
            with self.subTest(change=change):
                with tempfile.TemporaryDirectory(prefix="hia-entry-stdin-") as directory:
                    path=pathlib.Path(directory)
                    with staged_input(path,row) as (req,handle,profile,raw):
                        profile=dict(profile)
                        if change=="whitespace":
                            (path/"stdin.bin").write_bytes(raw+b" ")
                            self.assertEqual(json.loads(raw),json.loads((path/"stdin.bin").read_bytes()))
                        elif change=="host":profile["host"]+="-changed"
                        elif change=="args":req["args"]=[*req["args"],"--changed"]
                        elif change=="cwd":req["cwd"]+="/changed"
                        elif change=="env":req["env"]={**req["env"],"EXTRA":"changed"}
                        elif change=="nice":req["nice"]+=1
                        elif change=="timeout":req["timeout_seconds"]+=1
                        with self.assertRaisesRegex(ValueError,"original process request digest differs"):
                            scope["_hr_original_stdin"](req,profile,handle,time.monotonic()+5)
                        self.assertEqual(handle.tell(),0)
    def test_staged_input_rejects_missing_replaced_or_nonoriginal_descriptors(self):
        row=source_inputs["stdin_bindings"][0]
        for change in ("missing","inline","writable","mode","hardlink","offset","other-inode","locator","oversized"):
            with self.subTest(change=change):
                with tempfile.TemporaryDirectory(prefix="hia-entry-stdin-") as directory:
                    path=pathlib.Path(directory)
                    with staged_input(path,row) as (req,handle,profile,raw):
                        supplied=handle;extra=None
                        if change=="missing":supplied=None
                        elif change=="inline":req["stdin"]=raw.decode()
                        elif change=="writable":extra=(path/"stdin.bin").open("r+b",buffering=0);supplied=extra
                        elif change=="mode":(path/"stdin.bin").chmod(0o640)
                        elif change=="hardlink":os.link(path/"stdin.bin",path/"alias")
                        elif change=="offset":handle.seek(1)
                        elif change=="other-inode":
                            other=path/"other";other.write_bytes(raw);other.chmod(0o600)
                            extra=other.open("rb",buffering=0);supplied=extra
                        elif change=="locator":req["stdin_path"]=str(path/"other")
                        elif change=="oversized":(path/"stdin.bin").write_bytes(b" "*(512*1024+1))
                        try:
                            with self.assertRaises(ValueError):
                                scope["_hr_original_stdin"](req,profile,supplied,time.monotonic()+5)
                        finally:
                            if extra is not None:extra.close()
    def test_staged_input_capture_keeps_original_deadline_and_detects_midread_change(self):
        row=source_inputs["stdin_bindings"][0]
        with tempfile.TemporaryDirectory(prefix="hia-entry-stdin-") as directory:
            path=pathlib.Path(directory)
            with staged_input(path,row) as (req,handle,profile,raw):
                with self.assertRaises(TimeoutError):
                    scope["_hr_original_stdin"](req,profile,handle,time.monotonic()-1)
                self.assertEqual(handle.tell(),0)
                original_pread=os.pread;changed=False
                def change_after_read(fd,count,offset):
                    nonlocal changed
                    data=original_pread(fd,count,offset)
                    if fd==handle.fileno() and data and not changed:
                        changed=True
                        with (path/"stdin.bin").open("ab") as stream:stream.write(b" ")
                    return data
                os.pread=change_after_read
                try:
                    with self.assertRaisesRegex(ValueError,"changed during capture"):
                        scope["_hr_original_stdin"](req,profile,handle,time.monotonic()+5)
                    self.assertEqual(handle.tell(),0)
                finally:os.pread=original_pread
    def test_none_has_no_capture_and_unsupported_lane_refuses(self):
        environment={"EXISTING":"untouched"}
        self.assertIsNone(scope["prepare_hia_worker_entry"]({},environment))
        self.assertEqual(environment,{"EXISTING":"untouched"})
        for platform,lane in (("windows","operator"),("linux","isolated")):
            with self.assertRaisesRegex(ValueError,"lane does not provide"):
                scope["prepare_hia_worker_entry"]({"hia_worker_release":{},"timeout_seconds":10,
                    "platform":platform,"execution_mode":lane},environment)
        with self.assertRaisesRegex(ValueError,"original finite"):
            scope["prepare_hia_worker_entry"]({"hia_worker_release":{},"timeout_seconds":None,
                "platform":"linux","execution_mode":"operator"},environment)
result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PinnedEntryCaptureTests))
sys.exit(not result.wasSuccessful())
