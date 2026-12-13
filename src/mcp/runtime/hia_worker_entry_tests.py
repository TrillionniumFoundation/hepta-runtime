# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Linux transport controls; the exact supervisor source arrives on stdin."""
import ast,errno,fcntl,json,os,pathlib,re,stat,struct,subprocess,sys,tempfile,time,types,unittest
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
def tiny_elf(code):
    body=b"\xb8\x3c\x00\x00\x00\xbf"+struct.pack("<I",code)+b"\x0f\x05"
    size=120+len(body)
    return (b"\x7fELF\x02\x01\x01\x00"+b"\0"*8+
        struct.pack("<HHIQQQIHHHHHH",2,62,1,0x400078,64,0,0,64,56,1,0,0,0)+
        struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,size,size,4096)+body)
def close_image_on_exec(fd):
    fcntl.fcntl(fd,fcntl.F_SETFD,fcntl.fcntl(fd,fcntl.F_GETFD)|fcntl.FD_CLOEXEC)
class PinnedEntryCaptureTests(unittest.TestCase):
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
            cwd_owner=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try:
                for delay,expected_spawns in ((0.0,1),(4.9,1),(5.0,0),(6.0,0)):
                    with self.subTest(receipt_elapsed=delay):
                        clock=types.SimpleNamespace(value=5.0);calls=[];receipts=[]
                        selected=types.SimpleNamespace(deadline=10.0,subject_sha256="1"*64,
                            entry_sha256="2"*64,image=image,executable="/proc/self/fd/"+str(image),
                            inherited=(image,anchor))
                        def atomic(name,value):
                            output=path/name
                            with output.open("wb") as stream:
                                stream.write(json.dumps(value,sort_keys=True).encode())
                                stream.flush();os.fsync(stream.fileno())
                            receipts.append(name)
                            if name=="worker-release-entry.json":clock.value+=delay
                        def popen(*args,**kwargs):
                            calls.append((args,kwargs));return types.SimpleNamespace(pid=12345)
                        namespace={"os":os,"fcntl":fcntl,"stat":stat,"time":types.SimpleNamespace(monotonic=lambda:clock.value),
                            "subprocess":types.SimpleNamespace(Popen=popen,PIPE=subprocess.PIPE),
                            "pin_workload_cwd":lambda:cwd_owner,"prepare_engine_scratch":lambda:None,
                            "prepare_hia_worker_entry":lambda request,environment:selected,
                            "atomic":atomic,"process_identity":lambda pid:{"pid":pid},
                            "env":{},"req":{"hia_worker_release":{},"job_id":"fixed-original","request_digest":"3"*64},
                            "cancel_requested":False,"selected_worker":None,"selected_worker_deadline":None,
                            "stdin_handle":None,"child":None}
                        if expected_spawns:
                            exec(production_launch,namespace)
                            self.assertEqual(receipts,["worker-release-entry.json","child.json"])
                        else:
                            with self.assertRaisesRegex(TimeoutError,"original selected Worker deadline expired before exec"):
                                exec(production_launch,namespace)
                            self.assertIsNone(namespace["child"])
                            self.assertEqual(receipts,["worker-release-entry.json"])
                        self.assertEqual(len(calls),expected_spawns)
                        self.assertEqual(namespace["selected_worker_deadline"],10.0)
            finally:
                os.close(cwd_owner);os.close(image);os.close(anchor)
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
