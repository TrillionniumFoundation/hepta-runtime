# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite custody controls; synthetic inputs grant no business qualification."""
import ast
import copy
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("original_native_fixture", HERE / "hia_native_read_entry_process_tests.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
runtime = fixture.runtime
for name in ("hia_native_read_connected_exec.py", "PROJECTED_process.py"):
    exec(compile((HERE / name).read_bytes(), str(HERE / name), "exec", dont_inherit=True), runtime.__dict__)
SELECTION = json.loads((HERE / "SELECTION.json").read_bytes())
runtime.bind_hia_native_read_connected_exec(SELECTION)
ORIGINALS = ("hia_worker_entry.py", "hia_native_read_pipe.py", "hia_native_read_evidence.py",
             "hia_native_read_entry.py", "hia_native_read_process.py", "hia_native_read_job.py")
TOOL = Path(sys.executable).resolve(strict=True)
PYTHON = TOOL.read_bytes()
ECHO = "import os\nb=b''\nwhile True:\n c=os.read(0,4096)\n if not c:break\n b+=c\nos.write(1,b'OUT:'+b)\nos.write(2,b'ERR')\n"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()



NNP_CONTEXT = {}


def setUpModule():
    # The production START_CODE sets NoNewPrivileges=yes on the original
    # hia_worker_release systemd unit. These finite controls call its lower
    # process API directly, so establish that same irreversible restriction
    # in this supervised test process. Never change the production guard.
    import ctypes
    before = runtime._nrc_context(os.getpid(), time.monotonic()+3, lambda: False)
    if before["status"]["NoNewPrivs"] not in ("0", "1"):
        raise RuntimeError("original NNP observation is unavailable")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                          ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "test caller PR_SET_NO_NEW_PRIVS")
    after = runtime._nrc_context(os.getpid(), time.monotonic()+3, lambda: False)
    expected = copy.deepcopy(before)
    expected["status"]["NoNewPrivs"] = "1"
    if after != expected:
        raise RuntimeError("test caller changed more than original NNP restriction")
    NNP_CONTEXT.update(before=before, after=after)

class ConnectedNativeReadControls(unittest.TestCase):
    def setUp(self):
        self.before = fixture.fd_snapshot()
        self.temp = tempfile.TemporaryDirectory(prefix="nrc.")
        self.base = Path(self.temp.name)
        self.installed = self.base / "installed"; self.installed.mkdir(mode=0o500)
        self.state = self.base / "state"; self.state.mkdir(mode=0o700)
        self.job = self.base / "job"; self.job.mkdir(mode=0o700)
        self.jobfd = os.open(self.job, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.cwd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.selected = None
        self.receipts = []
        self.children = []

    def tearDown(self):
        errors = []
        if self.selected is not None:
            try:
                if self.selected.input_pipe is not None:
                    self.selected.input_pipe.cancel()
                    self.selected.input_pipe.close(cleanup_deadline=time.monotonic()+3)
            except BaseException as error:
                errors.append(error)
            try: self.selected.close()
            except BaseException as error: errors.append(error)
        for fd in (self.cwd, self.jobfd):
            try: os.close(fd)
            except BaseException as error: errors.append(error)
        self.installed.chmod(0o700)
        self.temp.cleanup()
        self.assertEqual(fixture.fd_snapshot(), self.before)
        if errors: raise errors[0]

    def captured(self, program=ECHO, raw=b"original\x00pipe\xff\n", image=None):
        image = PYTHON if image is None else image
        imagefd = runtime._hr_seal(image, "synthetic-native-connected-control")
        stdinfd = runtime._hr_seal(raw, "synthetic-native-connected-input", 0o400)
        statefd = fcntl.fcntl(self.cwd, fcntl.F_DUPFD_CLOEXEC, 3)
        subject = {"installation": {"root": str(self.installed), "launcher": {"sha256": sha(image)}}}
        inventory = {"files": [], "directories": [{"path": "", "mode": 0o500}]}
        self.selected = runtime.HiaCapturedNativeReadEntry(imagefd, stdinfd, subject,
            "1"*64, sha(raw), time.monotonic()+20, [], inventory,
            runtime._hr_stamp(self.installed.stat()), {"synthetic_unqualified": True},
            statefd, str(self.state), runtime._nre_state_identity(os.fstat(statefd)))
        self.selected.arguments = ("-I", "-B", "-c", program)
        self.selected.native_environment = {"PATH": ""}
        return {"hia_native_read_exec_protocol": copy.deepcopy(SELECTION),
            "platform": "linux", "execution_mode": "operator", "timeout_seconds": 20,
            "args": list(self.selected.arguments), "job_id": "synthetic-connected-native-control",
            "request_digest": "2"*64}

    def publish(self, name, receipt):
        self.receipts.append((name, copy.deepcopy(receipt)))

    def spawned(self, child):
        self.children.append(child)

    def execute(self, request, cancelled=lambda: False, publish=None, spawned=None):
        return runtime.execute_native_read_connected_process(self.selected,
            request["args"], self.selected.native_environment, self.cwd,
            self.spawned if spawned is None else spawned, cancelled, request, self.jobfd,
            self.publish if publish is None else publish)

    def connection(self, request):
        pump = self.selected.begin_native_launch()
        return runtime.NativeReadConnectedLaunch(self.selected, request,
            self.selected.native_environment, self.cwd, pump, self.jobfd,
            self.publish, lambda: False)

    def closed_child(self, error):
        self.assertIsNotNone(error.child)
        self.assertTrue(error.observation["child_reaped"])
        self.assertFalse(error.observation["business_success_proved"])
        self.assertFalse(error.observation["lease_release_authorized"])
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, error.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        return error.child

    def test_compiled_source_and_complete_reference_binding(self):
        self.assertEqual(sha((HERE/"hia_native_read_connected_exec.py").read_bytes()), SELECTION["source_sha256"])
        self.assertEqual(sha(b"\n".join((HERE/n).read_bytes() for n in ORIGINALS)), SELECTION["reference_bundle_sha256"])
        self.assertEqual(sha((HERE/"PROJECTED_process.py").read_bytes()), SELECTION["projected_process_sha256"])
        self.assertEqual(sha((HERE/"PROJECTED_job.py").read_bytes()), SELECTION["projected_job_sha256"])
        self.assertNotIn("class HiaConnectedWorkerChild", (HERE/"ENTRY_BUNDLE.py").read_text())
        self.assertEqual(runtime._nrc_selection(self.captured()), SELECTION)

    def test_request_unknown_legacy_and_null_protocol_rejected(self):
        base = self.captured()
        for value in (None, {}, {**SELECTION, "unknown": 1},
                      {**SELECTION, "protocol": True}, {**SELECTION, "protocol": 2},
                      {**SELECTION, "schema": "hepta.hia.worker-connected-exec.selection.v2"},
                      {**SELECTION, "manager_scope": "system"}):
            request = {**base, "hia_native_read_exec_protocol": value}
            with self.subTest(value=value), self.assertRaises(ValueError):
                runtime._nrc_selection(request)
        with self.assertRaises(ValueError):
            runtime._nrc_selection({**base, "hia_worker_exec_protocol": None})

    def test_each_independent_compiled_pin_cannot_be_replaced(self):
        base = self.captured()
        for key in SELECTION:
            if key.endswith("_sha256"):
                request = copy.deepcopy(base); request["hia_native_read_exec_protocol"][key] = "f"*64
                with self.subTest(field=key), self.assertRaises(ValueError):
                    runtime._nrc_selection(request)

    def test_compiled_binding_is_single_assignment(self):
        runtime.bind_hia_native_read_connected_exec(copy.deepcopy(SELECTION))
        with self.assertRaises(ValueError):
            runtime.bind_hia_native_read_connected_exec({**SELECTION, "source_sha256": "f"*64})

    def test_outer_budget_boolean_and_expansion_refused(self):
        base = self.captured()
        for timeout in (True, 19, 21, None):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                runtime._nrc_selection({**base, "timeout_seconds": timeout})

    def test_exact_native_capture_rejects_legacy_and_subclasses(self):
        request = self.captured(); pump = self.selected.begin_native_launch()
        class Similar(runtime.HiaCapturedNativeReadEntry):
            pass
        for wrong in (object(), object.__new__(runtime.HiaCapturedWorkerEntry), object.__new__(Similar)):
            with self.subTest(kind=type(wrong).__name__), mock.patch.object(runtime._nrc_os,"fork",side_effect=AssertionError("must not fork")), self.assertRaises(ValueError):
                runtime.NativeReadConnectedLaunch(wrong, request, self.selected.native_environment,
                    self.cwd, pump, self.jobfd, self.publish, lambda: False)

    def test_sigchld_ignore_and_handler_refuse_before_fork(self):
        request = self.captured(); pump = self.selected.begin_native_launch()
        for disposition in (signal.SIG_IGN, lambda *args: None):
            with mock.patch.object(runtime._nrc_signal, "getsignal", return_value=disposition), mock.patch.object(runtime._nrc_signal, "signal", side_effect=AssertionError("no global signal mutation")), mock.patch.object(runtime._nrc_os, "fork", side_effect=AssertionError("must not fork")), self.assertRaises(ValueError):
                runtime.NativeReadConnectedLaunch(self.selected, request, self.selected.native_environment,
                    self.cwd, pump, self.jobfd, self.publish, lambda: False)

    def test_foreign_thread_is_rejected_before_launch(self):
        request = self.captured(); event = threading.Event()
        thread = threading.Thread(target=event.wait); thread.start()
        try:
            with self.assertRaises(ValueError):
                self.connection(request)
        finally:
            event.set(); thread.join(1)
        self.assertFalse(thread.is_alive())

    def test_regular_stdin_substitution_cannot_replace_original_pipe(self):
        request = self.captured(); pump = self.selected.begin_native_launch()
        with mock.patch.object(runtime.NativeReadInputPipe, "read_fd", new_callable=mock.PropertyMock, return_value=self.selected.stdin), self.assertRaises(ValueError):
            runtime.NativeReadConnectedLaunch(self.selected, request, self.selected.native_environment,
                self.cwd, pump, self.jobfd, self.publish, lambda: False)

    def test_original_three_second_deadline_cannot_be_extended(self):
        request = self.captured(); pump = self.selected.begin_native_launch()
        self.selected.deadline = self.selected.native_started_monotonic + 4
        with self.assertRaises(ValueError):
            runtime.NativeReadConnectedLaunch(self.selected, request, self.selected.native_environment,
                self.cwd, pump, self.jobfd, self.publish, lambda: False)

    def test_connected_copy_is_exact_sealed_reference_and_create_only(self):
        request = self.captured(); selected = self.connection(request)
        first = None
        try:
            first, raw, identity, sealed = runtime._nrc_copy(self.selected.image,
                self.selected.entry_sha256, self.jobfd, self.selected.deadline, lambda: False)
            self.assertEqual(raw, PYTHON)
            self.assertEqual(identity.st_nlink, 1)
            self.assertEqual(stat.S_IMODE(identity.st_mode), 0o500)
            self.assertEqual(fcntl.fcntl(self.selected.image, fcntl.F_GET_SEALS), 15)
            with self.assertRaises(FileExistsError):
                runtime._nrc_copy(self.selected.image, self.selected.entry_sha256,
                    self.jobfd, self.selected.deadline, lambda: False)
        finally:
            if first is not None: os.close(first)
            selected.close()

    def test_connected_copy_rejects_nonprivate_original_directory(self):
        request = self.captured(); connection = self.connection(request)
        self.job.chmod(0o750)
        try:
            with self.assertRaisesRegex(ValueError, "private"):
                connection.spawn(lambda: None)
            self.assertIsNone(connection.child)
        finally:
            connection.close()

    def test_copy_name_symlink_is_never_followed(self):
        request = self.captured(); selected = self.connection(request)
        (self.job/"native-read-connected-image.v1").symlink_to(self.base/"other")
        try:
            with self.assertRaises(FileExistsError):
                runtime._nrc_copy(self.selected.image, self.selected.entry_sha256,
                    self.jobfd, self.selected.deadline, lambda: False)
            self.assertFalse((self.base/"other").exists())
        finally:
            selected.close()

    def test_actual_three_pipes_exact_bytes_exec_stop_and_original_reap(self):
        request = self.captured()
        result = self.execute(request)
        self.assertEqual(result["stdout"], b"OUT:original\x00pipe\xff\n")
        self.assertEqual(result["stderr"], b"ERR")
        observed = result["observation"]
        self.assertTrue(observed["completed"])
        self.assertEqual(result["child"].returncode, 0)
        self.assertEqual(len(self.children), 1)
        with self.assertRaises(ChildProcessError):
            os.waitpid(result["child"].pid, os.WNOHANG)
        self.assertEqual([name for name, _ in self.receipts],
            ["native-read-connected-exec.json", "native-read-connected-exec-release.json"])
        stopped, released = [row for _, row in self.receipts]
        self.assertFalse(stopped["first_business_instruction_released"])
        self.assertTrue(released["first_business_instruction_released"])
        self.assertEqual(stopped["kernel_write_open_errno"], errno.ETXTBSY)
        self.assertEqual(stopped["mapped_image"]["sha256"], sha(PYTHON))
        self.assertEqual(stopped["stdin_transport"], "original-bytes-pipe-v1")
        self.assertEqual(stopped["child"], stopped["child_birth"])
        self.assertFalse(observed["business_success_proved"])
        self.assertFalse(observed["lease_release_authorized"])

    def test_no_child_instruction_before_the_verified_exec_stop(self):
        marker = self.base/"instruction-marker"
        request = self.captured("import os\nos.close(os.open("+repr(str(marker))+",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))\n")
        def publish(name, row):
            if name == "native-read-connected-exec.json":
                self.assertFalse(marker.exists())
                self.assertFalse(row["first_business_instruction_released"])
            self.publish(name, row)
        result = self.execute(request, publish=publish)
        self.assertTrue(marker.is_file())
        self.assertTrue(result["observation"]["completed"])

    def test_stop_publication_failure_keeps_primary_and_never_releases(self):
        request = self.captured()
        def publish(name, row):
            raise OSError(errno.EIO, "synthetic stop publication")
        with self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request, publish=publish)
        error = caught.exception
        self.assertIn("synthetic stop publication", str(error))
        self.closed_child(error)
        self.assertFalse(error.observation["connected_exec"]["first_business_instruction_released"])

    def test_on_spawn_failure_keeps_original_child_and_exec_stopped(self):
        request = self.captured()
        def spawned(child):
            self.children.append(child)
            raise RuntimeError("synthetic original child receipt")
        with self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request, spawned=spawned)
        self.assertIn("synthetic original child receipt", str(caught.exception))
        self.closed_child(caught.exception)
        self.assertFalse(caught.exception.observation["connected_exec"]["first_business_instruction_released"])

    def test_cancellation_after_stop_kills_only_original_child(self):
        request = self.captured(); flag = [False]
        def publish(name, row):
            self.publish(name, row)
            if name == "native-read-connected-exec.json": flag[0] = True
        with self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request, cancelled=lambda:flag[0], publish=publish)
        self.closed_child(caught.exception)
        self.assertIn("original cancellation", str(caught.exception))
        self.assertTrue(caught.exception.observation["cancelled"])
        self.assertFalse(caught.exception.observation["connected_exec"]["first_business_instruction_released"])

    def test_preparation_cancellation_is_recorded_before_any_fork(self):
        request = self.captured(); flag = [False]
        original = runtime._nrc_copy
        def copied(*args):
            result = original(*args)
            flag[0] = True
            return result
        with mock.patch.object(runtime, "_nrc_copy", side_effect=copied), mock.patch.object(runtime._nrc_os, "fork", side_effect=AssertionError("cancelled preparation must not fork")), self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request, cancelled=lambda: flag[0])
        observed = caught.exception.observation
        self.assertTrue(observed["cancelled"])
        self.assertFalse(observed["child_spawned"])
        self.assertIsNone(caught.exception.child)
        self.assertFalse(observed["business_success_proved"])
        self.assertFalse(observed["lease_release_authorized"])

    def test_ptrace_denial_is_not_a_path_fallback(self):
        request = self.captured()
        with mock.patch.object(runtime, "_nrc_ptrace", side_effect=OSError(errno.EPERM, "synthetic policy denial")), self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request)
        self.closed_child(caught.exception)
        self.assertIn("synthetic policy denial", str(caught.exception))
        self.assertFalse(caught.exception.observation["connected_exec"]["gate_opened"])

    def test_kernel_exec_failure_remains_unreaped_until_original_observer(self):
        request = self.captured(image=b"unexecutable synthetic image"*16)
        with self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request)
        self.closed_child(caught.exception)
        self.assertIn("EXEC stop was not obtained", str(caught.exception))
        self.assertFalse(caught.exception.observation["connected_exec"]["first_business_instruction_released"])
        diagnostic = json.loads(caught.exception.observation["connected_exec"]["trusted_child_error"])
        self.assertEqual(diagnostic["errno"], errno.ENOEXEC)

    def test_same_inode_tampering_is_refused_at_exec_stop(self):
        request = self.captured(); original = runtime._nrc_copy
        def tampered(*args):
            fd, raw, info, sealed = original(*args)
            path=self.job/"native-read-connected-image.v1"
            path.chmod(0o700)
            with path.open("r+b") as target:
                target.seek(len(raw)-1); target.write(bytes([raw[-1]^1]))
            path.chmod(0o500)
            return fd,raw,info,sealed
        with mock.patch.object(runtime,"_nrc_copy",side_effect=tampered), self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request)
        self.closed_child(caught.exception)
        self.assertFalse(caught.exception.observation["connected_exec"]["first_business_instruction_released"])
        self.assertIn("bytes or physical identity changed",str(caught.exception))

    def test_security_context_change_is_refused_before_release(self):
        request = self.captured(); original=runtime._nrc_context
        calls={}
        def changed(pid,*args):
            result=original(pid,*args);calls[pid]=calls.get(pid,0)+1
            if pid!=os.getpid() and calls[pid]>=2:
                result["profile"] += "-not-original"
            return result
        with mock.patch.object(runtime,"_nrc_context",side_effect=changed), self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request)
        self.closed_child(caught.exception)
        self.assertIn("security context",str(caught.exception))
        self.assertFalse(caught.exception.observation["connected_exec"]["first_business_instruction_released"])

    def test_release_publication_failure_does_not_authorize_effect_or_lease(self):
        request = self.captured()
        def publish(name,row):
            self.publish(name,row)
            if name.endswith("-release.json"):
                raise RuntimeError("synthetic release persistence")
        with self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request,publish=publish)
        self.closed_child(caught.exception)
        self.assertIn("synthetic release persistence",str(caught.exception))
        self.assertTrue(caught.exception.observation["connected_exec"]["first_business_instruction_released"])
        self.assertFalse(caught.exception.observation["completed"])

    def test_original_three_second_timeout_keeps_one_cleanup_deadline(self):
        request=self.captured("import os,time\nos.write(1,b'before')\ntime.sleep(30)\n")
        started=time.monotonic()
        with self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request)
        ended=time.monotonic();error=caught.exception
        self.closed_child(error)
        self.assertTrue(error.observation["timed_out"])
        self.assertEqual(error.stdout,b"before")
        self.assertLessEqual(error.observation["deadline_monotonic"]-error.observation["started_monotonic"],3)
        self.assertLessEqual(error.observation["cleanup_finished_monotonic"],error.observation["cleanup_deadline_monotonic"])
        self.assertLess(ended-started,6)

    def test_auxiliary_close_cannot_extend_original_completion_deadline(self):
        request = self.captured()
        original_close = runtime.NativeReadConnectedLaunch.close
        original_clock = time.monotonic
        shift = [0.0]
        def close(connection):
            original_close(connection)
            shift[0] = 4.0
        with mock.patch.object(runtime.NativeReadConnectedLaunch, "close", close), mock.patch.object(runtime._hr_time, "monotonic", side_effect=lambda: original_clock()+shift[0]), self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request)
        self.closed_child(caught.exception)
        observed = caught.exception.observation
        self.assertFalse(observed["completed"])
        self.assertNotIn("cleanup_deadline_monotonic", observed)
        self.assertGreater(observed["observer_finished_monotonic"], observed["deadline_monotonic"])
        self.assertTrue(any("absolute deadline" in e for e in observed["cleanup_errors"]))

    def test_foreign_pid_never_receives_a_signal(self):
        request=self.captured();connection=self.connection(request)
        connection.child=runtime.HiaNativeReadConnectedChild(None,None)
        connection.child.pid=os.getpid()
        try:
            with mock.patch.object(runtime._nrc_os,"kill",side_effect=AssertionError("foreign PID signalled")), mock.patch.object(runtime._nrc_os,"killpg",side_effect=AssertionError("foreign group signalled")), self.assertRaises(ChildProcessError):
                connection.signal_original()
        finally:
            connection.child=None
            connection.close()


    def test_absent_nnp_observation_refuses_before_any_fork(self):
        self.assertEqual(NNP_CONTEXT["after"]["status"]["NoNewPrivs"], "1")
        request = self.captured()
        connection = self.connection(request)
        original = runtime._nrc_context
        def absent(pid, *arguments):
            value = original(pid, *arguments)
            value["status"]["NoNewPrivs"] = "0"
            return value
        try:
            # R1 separately retained the real NNP=0 kernel rejection. This
            # deterministic negative checks the same observation boundary.
            with mock.patch.object(runtime, "_nrc_context", side_effect=absent), mock.patch.object(runtime._nrc_os, "fork", side_effect=AssertionError("missing NNP must not fork")), self.assertRaisesRegex(ValueError, "NNP or LSM"):
                connection.spawn(lambda: None)
            self.assertIsNone(connection.child)
        finally:
            connection.close()

    def test_final_close_exact_deadline_is_not_completed(self):
        request = self.captured()
        original_close = runtime.NativeReadConnectedLaunch.close
        original_clock = time.monotonic
        finished = [None]
        def close(connection):
            original_close(connection)
            finished[0] = self.selected.deadline
        def clock():
            return original_clock() if finished[0] is None else finished[0]
        with mock.patch.object(runtime.NativeReadConnectedLaunch, "close", close), mock.patch.object(runtime._hr_time, "monotonic", side_effect=clock), self.assertRaises(runtime.NativeReadProcessError) as caught:
            self.execute(request)
        self.closed_child(caught.exception)
        observed = caught.exception.observation
        self.assertFalse(observed["completed"])
        self.assertNotIn("cleanup_deadline_monotonic", observed)
        self.assertEqual(observed["observer_finished_monotonic"], observed["deadline_monotonic"])
        self.assertTrue(any("absolute deadline" in error for error in observed["cleanup_errors"]))



    def test_reader_lifecycle_getter_stays_in_parent_across_real_fork(self):
        owner = os.getpid()
        accessed = []
        original = runtime.NativeReadInputPipe.read_fd.fget
        def parent_reader(pump):
            if os.getpid() != owner:
                raise AssertionError("fork child invoked parent-owned pipe getter")
            accessed.append(os.getpid())
            return original(pump)
        request = self.captured()
        with mock.patch.object(runtime.NativeReadInputPipe, "read_fd", property(parent_reader)):
            result = self.execute(request)
        self.assertTrue(result["observation"]["completed"])
        self.assertTrue(result["observation"]["child_reaped"])
        self.assertEqual(result["stdout"], b"OUT:original\x00pipe\xff\n")
        self.assertGreaterEqual(len(accessed), 1)
        self.assertEqual(set(accessed), {owner})
        self.assertFalse(result["observation"]["business_success_proved"])

    def test_child_setup_exception_cannot_return_to_original_owner(self):
        owner = os.getpid()
        marker = self.base / "unexpected-child-owner-return"
        def failing_setup(*arguments):
            raise RuntimeError("synthetic pre-setup failure")
        def escaped():
            if os.getpid() != owner:
                fd = os.open(marker, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
                os.write(fd, b"child escaped into owner")
                os.close(fd)
                os._exit(99)
        request = self.captured()
        error = None
        with mock.patch.object(runtime, "_nrc_child_setup", side_effect=failing_setup):
            try:
                self.execute(request)
            except runtime.NativeReadProcessError as caught:
                escaped()
                error = caught
            finally:
                escaped()
        self.assertIsNotNone(error)
        self.closed_child(error)
        self.assertEqual(error.observation["native_returncode"], 127)
        self.assertFalse(marker.exists())
        self.assertFalse(error.observation["connected_exec"]["first_business_instruction_released"])
        self.assertFalse(error.observation["lease_release_authorized"])


if __name__=="__main__":
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ConnectedNativeReadControls)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"tests_run":result.testsRun,"failures":len(result.failures),
        "errors":len(result.errors),"skips":len(result.skipped),
        "inert_process_controls":True,"native_business_executed":False,
        "original_caller_nnp":NNP_CONTEXT,
        "producer_qualification_inherited":False,"manager_qualification":False},sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
