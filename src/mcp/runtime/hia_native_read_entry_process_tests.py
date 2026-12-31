# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite FD/process tests. Synthetic material is never a qualified image."""
import base64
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
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import zlib

HERE = Path(__file__).parent
runtime = types.ModuleType("native_read_entry_process_under_test")
for name in ("hia_worker_entry.py", "hia_native_read_pipe.py", "hia_native_read_evidence.py",
             "hia_native_read_entry.py", "hia_native_read_process.py"):
    exec(compile((HERE / name).read_bytes(), str(HERE / name), "exec"), runtime.__dict__)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def wire(value, lf=False):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                     allow_nan=False).encode()
    return raw + b"\n" if lf else raw

def platform_bytes():
    raw = zlib.decompress(base64.b85decode(PLATFORM))
    assert pin(raw) == {"bytes": 6192, "sha256": "3f0463c32d607c007e3367662f0f813df604bf95ae5dd3aadf1dfa90edf3f8b2"}
    return raw

def launcher_header(total):
    out = bytearray(176); out[:7] = b"\x7fELF\x02\x01\x01"
    for at, value in ((16, 2), (18, 62), (52, 64), (54, 56), (56, 2)):
        struct.pack_into("<H", out, at, value)
    for at, value in ((20, 1), (64, 1), (68, 5), (120, 0x6474e551), (124, 6)):
        struct.pack_into("<I", out, at, value)
    for at, value in ((24, 0x4000b0), (32, 64), (80, 0x400000), (88, 0x400000),
                      (96, total), (104, total), (112, 4096), (168, 16)):
        struct.pack_into("<Q", out, at, value)
    return bytes(out)

def material_fixture(base):
    catalog = b"synthetic catalog; not a public tool contract"
    authority = b"unexecuted authority fixture" * 3
    members = {name: (b"unexecuted-" + name.encode()) * 4 for name in runtime._NRE_NAMES}
    members["hia-agent-read-launcher"] = launcher_header(6368 + len(authority)) + platform_bytes() + authority
    subject = {"schema": "hepta.hia.worker-release-subject.v2", "profile": runtime._NRE_PROFILE,
        "selection_kind": "operator-pinned-native-read-v2", "implementation": "native-hia-read",
        "target": "linux-x86_64-lp64", "limits": dict(runtime._NRE_LIMITS),
        "source": {"core": {"commit": "1" * 40, "tree": "2" * 40},
            "core_snapshot": pin(b"synthetic snapshot"), "retained_b3": pin(b"synthetic B3"),
            "catalog": pin(catalog), "source_profiles": {name: {"commit": "3" * 40, "tree": "4" * 40}
                for name in ("artifact", "business", "carrier", "launcher", "request", "store")}},
        "installation": {"root": str(base / "depot" / ("a" * 64))},
        "capsule": {"path": str(base / "capsule.bin"), "mode": 0o400},
        "native_identity": {"path": str(base / "identity.json"), "mode": 0o400},
        "capsule_authority": pin(authority), "launcher_platform": pin(platform_bytes()),
        "evidence": {name: {"schema": "unadmitted-source-test", "producer": {"commit": "5" * 40, "tree": "6" * 40},
            "report": {"path": str(base / (name + ".json")), "mode": 0o400, **pin(b"{}")}}
            for name in ("installation", "capsule", "ordinary_read")}}
    return freeze_materials(subject, members, catalog)

def freeze_materials(subject, members, catalog):
    rows = [{"path": name, "mode": 0o400 if name.startswith("module-") else 0o500,
             "kind": "Store-module" if name.startswith("module-") else "ELF",
             "component": "launcher" if name == "hia-agent-read-launcher" else "store", **pin(raw)}
            for name, raw in sorted(members.items())]
    inventory = {"files": rows, "directories": [{"path": "", "mode": 0o500}]}
    table = {row["path"]: row for row in rows}
    subject["installation"].update(inventory=inventory, inventory_sha256=pin(wire(inventory, True))["sha256"], launcher=table["hia-agent-read-launcher"])
    roles = [{"ordinal": i, "name": name, **pin(members[name])} for i, name in enumerate(runtime._NRE_ROLES, 1)]
    subject["roles"] = roles
    volume = bytearray(b"HIAREL01" + struct.pack("<QQ", 27, 0)); index = bytearray()
    for row in rows:
        name, body = row["path"].encode(), members[row["path"]]
        index += struct.pack("<5Q", len(name), row["mode"], len(body), 0, len(volume) + 24 + len(name))
        index += bytes.fromhex(row["sha256"]) + name
        volume += struct.pack("<3Q", len(name), row["mode"], len(body)) + name + body
    size = 128 + len(index)
    prefix = b"HIASET01" + struct.pack("<7Q", 1, 1, 27, size, size + len(volume), sum(map(len, members.values())), 0)
    prefix += struct.pack("<4Q", size, len(volume), 0, 27) + bytes.fromhex(pin(volume)["sha256"]) + index
    collection = {"format": "HIASET01", **pin(prefix + volume), "volumes": 1, "members": 27,
                  "manifest_bytes": len(prefix), "manifest_sha256": pin(prefix)["sha256"]}
    subject["collection"] = collection
    subject["installation"]["root"] = str(Path(subject["installation"]["root"]).parent / collection["sha256"])
    source = subject["source"]
    backend = {"schema": "hepta.hia.native-read.backend.v1", "core": source["core"], "core_snapshot": source["core_snapshot"],
        "retained_B3": source["retained_b3"], "source_profiles": source["source_profiles"], "target": "linux-x86_64-lp64",
        "integer_decimal_limit": 4300, "fresh_cold_qualification_inherited": False}
    physical = {r["path"]: {**{k: r[k] for k in ("bytes", "sha256", "component", "kind")}, "mode": format(r["mode"], "04o")} for r in rows}
    helpers = {"schema": "hepta.hia.native-read.helpers.v1", "physical_files": physical, "logical_roles": list(runtime._NRE_ROLES),
        "outer_argv": ["launcher", "absolute_state_root", "absolute_release_root", "absolute_capsule_path", "lowercase_capsule_sha256"],
        "capsule_authority": subject["capsule_authority"], "launcher_platform": subject["launcher_platform"]}
    bindings = {"backend_sha256": pin(wire(backend))["sha256"], "native_helpers_sha256": pin(wire(helpers))["sha256"], "catalog_sha256": pin(catalog)["sha256"]}
    worker = {"schema": "hepta.hia.native-read.worker.v1", "release_set": pin(prefix + volume), **bindings, "capsule_outside_collection": True}
    bindings["worker_sha256"] = pin(wire(worker))["sha256"]
    identity = {"schema": "hepta.hia.native-read.installation.v1", "implementation": "native-hia-read",
        "backend": backend, "helpers": helpers, "worker": worker, "bindings": bindings,
        "python_installation_identity_used": False, **{name: False for name in runtime._NRE_FALSE_SCOPES}}
    raw = wire(identity)
    dossier = b"HIARWD01" + struct.pack("<6Q", 4300, 1, len(catalog), len(raw), len(raw), 0)
    dossier += b"".join(bindings[k].encode() for k in ("catalog_sha256", "backend_sha256", "worker_sha256", "native_helpers_sha256")) + catalog + raw + raw
    capsule = b"HIARCP01" + struct.pack("<4Q", 1, 19, len(dossier), 0)
    capsule += b"".join(struct.pack("<2Q", r["ordinal"], r["bytes"]) + bytes.fromhex(r["sha256"]) for r in roles) + dossier
    subject["capsule"].update(pin(capsule)); subject["native_identity"].update(pin(raw)); subject["identity"] = bindings
    return subject, members, raw, capsule, catalog

def fd_snapshot():
    out = {}
    for name in os.listdir("/proc/self/fd"):
        try:
            value = os.fstat(int(name)); out[int(name)] = (value.st_dev, value.st_ino, stat.S_IFMT(value.st_mode))
        except OSError as error:
            if error.errno != errno.EBADF: raise
    return out

class Proxy:
    def __init__(self, source, **replacements): self.source, self.replacements = source, replacements
    def __getattr__(self, name): return self.replacements[name] if name in self.replacements else getattr(self.source, name)

class NativeReadEntryCaptureTests(unittest.TestCase):
    def setUp(self):
        self.before = fd_snapshot(); self.temp = tempfile.TemporaryDirectory(prefix="native-entry-test-")
        self.base = Path(self.temp.name); self.captures = []
        self.subject, self.members, self.identity, self.capsule, self.catalog = material_fixture(self.base)

    def tearDown(self):
        for captured in self.captures:
            if captured.input_pipe is not None:
                captured.input_pipe.cancel()
                try: captured.input_pipe.close(cleanup_deadline=time.monotonic() + 3)
                except Exception: pass
            captured.close()
        for path in self.base.rglob("*"):
            if path.is_dir() and not path.is_symlink(): path.chmod(0o700)
        self.temp.cleanup(); self.assertEqual(fd_snapshot(), self.before)

    def materials(self):
        return runtime._nre_materials(self.subject, self.members, self.identity, self.capsule)

    def capture_fixture(self, original_input=b"unexecuted input"):
        root = Path(self.subject["installation"]["root"]); root.mkdir(parents=True)
        for row in self.subject["installation"]["inventory"]["files"]:
            path = root / row["path"]; path.write_bytes(self.members[row["path"]]); path.chmod(row["mode"])
        root.chmod(0o500)
        for key, raw in (("capsule", self.capsule), ("native_identity", self.identity)):
            path = Path(self.subject[key]["path"]); path.write_bytes(raw); path.chmod(0o400)
        for row in self.subject["evidence"].values():
            path = Path(row["report"]["path"]); path.write_bytes(b"{}"); path.chmod(0o400)
        state = self.base / "state"; state.mkdir(mode=0o700)
        # Only isolate source-data evidence here. Synthetic capture never grants
        # component/native qualification; original-report controls are separate.
        with mock.patch.object(runtime, "check_native_read_component_evidence", return_value={"fixture_only": True}):
            result = runtime._nre_capture_entry(self.subject, "1" * 64, {"state_root": str(state)},
                original_input, time.monotonic() + 20, {}, {"PATH": ""})
        self.captures.append(result); return result, state

    def test_complete_material_layout_positive_without_execution(self):
        self.assertEqual(len(self.materials()["files"]), 27)

    def test_full_elf_padding_repin_still_refused(self):
        raw = bytearray(self.members["hia-agent-read-launcher"]); raw[8] = 1
        self.members["hia-agent-read-launcher"] = bytes(raw)
        self.subject, self.members, self.identity, self.capsule, self.catalog = freeze_materials(self.subject, self.members, self.catalog)
        with self.assertRaisesRegex(ValueError, "launcher"): self.materials()

    def test_state_replaced_after_capture_refused_before_launch(self):
        captured, state = self.capture_fixture(); state.rename(self.base / "old-state"); state.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "state"): captured.begin_native_launch()

    def test_state_mode_changed_after_capture_refused_before_launch(self):
        captured, state = self.capture_fixture(); state.chmod(0o750)
        with self.assertRaisesRegex(ValueError, "state"): captured.begin_native_launch()

    def test_all_fixed_elf_header_fields_repin_still_refused(self):
        original = copy.deepcopy((self.subject, self.members, self.identity, self.capsule, self.catalog))
        for at in (0, 6, 7, 8, 15, 16, 18, 20, 24, 32, 40, 48, 52, 54, 56, 58, 60, 62,
                   64, 68, 72, 80, 88, 96, 104, 112, 120, 124, 128, 136, 144, 152, 160, 168):
            with self.subTest(offset=at):
                self.subject, self.members, self.identity, self.capsule, self.catalog = copy.deepcopy(original)
                raw = bytearray(self.members["hia-agent-read-launcher"]); raw[at] ^= 1
                self.members["hia-agent-read-launcher"] = bytes(raw)
                self.subject, self.members, self.identity, self.capsule, self.catalog = freeze_materials(self.subject, self.members, self.catalog)
                with self.assertRaisesRegex(ValueError, "launcher"): self.materials()

    def test_collection_extent_roles_identity_and_capsule_refusals(self):
        original = copy.deepcopy((self.subject, self.members, self.identity, self.capsule, self.catalog))
        def changed_member():
            name = runtime._NRE_NAMES[0]; self.members[name] = self.members[name] + b"x"
        for label, change in (
            ("member", changed_member),
            ("missing", lambda: self.members.pop(runtime._NRE_NAMES[0])),
            ("role", lambda: self.subject["roles"][0].update(ordinal=2)),
            ("extent", lambda: self.subject["collection"].update(manifest_bytes=self.subject["collection"]["manifest_bytes"] + 1)),
            ("boolean", lambda: self.subject["collection"].update(volumes=True)),
            ("identity", lambda: setattr(self, "identity", self.identity + b"\n")),
            ("capsule", lambda: setattr(self, "capsule", self.capsule + b"x")),
        ):
            with self.subTest(case=label):
                self.subject, self.members, self.identity, self.capsule, self.catalog = copy.deepcopy(original)
                change()
                with self.assertRaises((ValueError, KeyError)): self.materials()

    def test_state_content_mutation_preserves_directory_identity(self):
        captured, state = self.capture_fixture(); (state / "legitimate-mutable-state").write_bytes(b"data")
        pump = captured.begin_native_launch()
        self.assertIs(pump, captured.input_pipe)
        self.assertLessEqual(captured.deadline - captured.native_started_monotonic, 3)

    def test_state_symlink_replacement_and_repeat_launch_refused(self):
        captured, state = self.capture_fixture(); state.rename(self.base / "old-state")
        state.symlink_to(self.base / "old-state", target_is_directory=True)
        with self.assertRaises((ValueError, OSError)): captured.begin_native_launch()
        with self.assertRaisesRegex(ValueError, "already entered"): captured.begin_native_launch()

    def test_state_preexec_recheck_refuses_after_initial_boundary(self):
        captured, state = self.capture_fixture(); captured.begin_native_launch()
        state.rename(self.base / "old-state"); state.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "state"):
            captured.capture_child_launch_diagnostic()

    def test_complete_source_recheck_refuses_member_name_replacement(self):
        captured, _ = self.capture_fixture(); captured.begin_native_launch()
        root = Path(self.subject["installation"]["root"]); root.chmod(0o700)
        name = runtime._NRE_NAMES[0]; old = root / name; mode = stat.S_IMODE(old.stat().st_mode)
        old.rename(root / "old-member"); old.write_bytes(self.members[name]); old.chmod(mode); root.chmod(0o500)
        with self.assertRaisesRegex(ValueError, "installation"):
            captured.capture_child_launch_diagnostic()

    def test_close_attempts_all_real_fds_and_preserves_first_fault(self):
        captured, _ = self.capture_fixture(); captured.prepare_launch_diagnostic()
        fds = [captured._launch_read, captured._launch_write, captured.image, captured.stdin,
               captured.state_fd, *(row["fd"] for row in captured.retained)]
        primary = OSError(errno.EIO, "injected diagnostic close result")
        actual_close = os.close; called = []
        def close(fd):
            called.append(fd); actual_close(fd)
            if fd == fds[0]: raise primary
        with mock.patch.object(runtime, "_hr_os", Proxy(os, close=close)):
            with self.assertRaises(OSError) as error: captured.close()
        self.assertIs(error.exception, primary)
        self.assertTrue(set(fds).issubset(called))
        for fd in fds:
            with self.assertRaises(OSError): os.fstat(fd)

    def test_original_staged_input_exact_bytes_and_name_binding(self):
        job = self.base / "job"; job.mkdir(mode=0o700)
        raw = b' { "original" : "whitespace" } \n'
        source = job / "stdin.bin"; source.write_bytes(raw); source.chmod(0o600)
        request = {"args": ["one"], "cpu_quota_percent": 100, "cwd": str(self.base), "env": {},
            "executable": "/usr/bin/python3", "memory_max_bytes": 0, "nice": 0, "timeout_seconds": 20,
            "job_dir": str(job), "stdin_path": str(source)}
        binding = {key: request[key] for key in ("args", "cpu_quota_percent", "cwd", "env", "executable", "memory_max_bytes", "nice", "timeout_seconds")}
        binding.update(host="desktop", stdin=raw.decode())
        request["request_digest"] = pin(wire(binding))["sha256"]
        with source.open("rb") as handle:
            self.assertEqual(runtime._hr_original_stdin(request, {"host": "desktop"}, handle, time.monotonic() + 3), raw)
            self.assertEqual(handle.tell(), 0)
            source.rename(job / "original"); source.write_bytes(raw); source.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "original staged"):
                runtime._hr_original_stdin(request, {"host": "desktop"}, handle, time.monotonic() + 3)


class ProcessProbeCapture(runtime.HiaCapturedNativeReadEntry):
    """Only the executable is a stdlib probe; all capture/pipe/limit code is real.

    This tests process custody, never claims that synthetic images are executable
    or that a native Worker subject was admitted. Native images are tested by a
    separate source-bound run using the original installed components.
    """
    @property
    def executable(self):
        return "/usr/bin/python3"


class NativeReadProcessTests(NativeReadEntryCaptureTests):
    # Reuse capture fixtures, not the material-test methods a second time.
    def process(self, code, raw=b"input", on_spawn=None, cancelled=lambda: False):
        captured, _ = self.capture_fixture(raw); captured.__class__ = ProcessProbeCapture
        captured.arguments = ("-I", "-B", "-c", code)
        self.probe = captured; self.spawned = []
        def publish(child):
            self.spawned.append(child)
            if on_spawn is not None: on_spawn(child)
        cwd = os.open(self.base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            return runtime.execute_native_read_process(captured, list(captured.arguments),
                captured.native_environment, cwd, publish, cancelled)
        finally:
            os.close(cwd)

    def assert_original_reaped(self, child, observation):
        self.assertIs(child, self.spawned[0]); self.assertIsNotNone(child.returncode)
        self.assertTrue(observation["child_reaped"])
        with self.assertRaises(ChildProcessError): os.waitpid(child.pid, os.WNOHANG)

    def test_actual_pipe_bytes_child_identity_reap_and_eof(self):
        raw = bytes(range(256)) * 2048
        result = self.process("import os,sys;d=sys.stdin.buffer.read();os.write(2,b'original-stderr');sys.stdout.buffer.write(d)", raw)
        self.assertEqual(result["stdout"], raw); self.assertEqual(result["stderr"], b"original-stderr")
        obs = result["observation"]; self.assert_original_reaped(result["child"], obs)
        self.assertTrue(obs["completed"] and obs["output_complete"])
        self.assertEqual(obs["output_eof"], {"stdout": True, "stderr": True})
        self.assertEqual(obs["input_pipe"]["expected_sha256"], pin(raw)["sha256"])
        self.assertEqual(obs["input_pipe"]["written_sha256"], pin(raw)["sha256"])
        self.assertFalse(obs["business_success_proved"] or obs["lease_release_authorized"])
        self.assertLess(obs["completed_monotonic"], obs["deadline_monotonic"])

    def test_original_nonzero_status_is_observation_not_business_success(self):
        result = self.process("import sys;sys.stdin.buffer.read();raise SystemExit(7)")
        self.assert_original_reaped(result["child"], result["observation"])
        self.assertEqual(result["observation"]["native_returncode"], 7)
        self.assertFalse(result["observation"]["business_success_proved"])

    def test_original_three_second_timeout_preserves_both_partial_streams(self):
        started = time.monotonic()
        with self.assertRaises(runtime.NativeReadProcessError) as error:
            self.process("import os,sys,time;sys.stdin.buffer.read();os.write(1,b'partial-out');os.write(2,b'partial-err');time.sleep(20)")
        e = error.exception; self.assertIsInstance(e.__cause__, TimeoutError)
        self.assertEqual((e.stdout, e.stderr), (b"partial-out", b"partial-err"))
        self.assert_original_reaped(e.child, e.observation)
        self.assertTrue(e.observation["timed_out"]); self.assertFalse(e.observation["completed"])
        self.assertLessEqual(e.observation["deadline_monotonic"] - e.observation["started_monotonic"], 3)
        self.assertLess(time.monotonic() - started, 6.5)

    def test_stdout_bound_refuses_and_retains_original_child(self):
        with self.assertRaises(runtime.NativeReadProcessError) as error:
            self.process("import sys;sys.stdin.buffer.read();sys.stdout.buffer.write(b'x'*((8<<20)+1));sys.stdout.buffer.flush()")
        e = error.exception; self.assertIn("stdout exceeded", str(e.__cause__))
        self.assertEqual(len(e.stdout), 8 << 20); self.assertTrue(e.observation["output_truncated"]["stdout"])
        self.assert_original_reaped(e.child, e.observation)

    def test_stderr_bound_refuses_and_retains_original_child(self):
        with self.assertRaises(runtime.NativeReadProcessError) as error:
            self.process("import sys;sys.stdin.buffer.read();sys.stderr.buffer.write(b'e'*((1<<16)+1));sys.stderr.buffer.flush()")
        e = error.exception; self.assertIn("stderr exceeded", str(e.__cause__))
        self.assertEqual(len(e.stderr), 1 << 16); self.assertTrue(e.observation["output_truncated"]["stderr"])
        self.assert_original_reaped(e.child, e.observation)

    def test_on_spawn_primary_preserved_and_original_child_reaped(self):
        primary = OSError(errno.ENOSPC, "original owner publication")
        def fail(child): raise primary
        with self.assertRaises(runtime.NativeReadProcessError) as error:
            self.process("import time;time.sleep(20)", on_spawn=fail)
        self.assertIs(error.exception.__cause__, primary)
        self.assert_original_reaped(error.exception.child, error.exception.observation)

    def test_spawn_failure_has_no_created_child_and_closes_input(self):
        primary = OSError(errno.EAGAIN, "original spawn unavailable")
        def fail(*args, **kwargs): raise primary
        with mock.patch.object(runtime, "_hr_subprocess", Proxy(subprocess, Popen=fail)):
            with self.assertRaises(runtime.NativeReadProcessError) as error: self.process("pass")
        self.assertIs(error.exception.__cause__, primary); self.assertIsNone(error.exception.child)
        self.assertFalse(error.exception.observation["child_spawned"])
        self.assertFalse(self.probe.input_pipe.observation()["writer_alive"])

    def test_selector_fault_does_not_skip_original_reap(self):
        primary = OSError(errno.EIO, "original selector fault")
        original = runtime._nrx_selectors.DefaultSelector
        class BrokenSelector:
            def __init__(self): self.inner = original()
            def __getattr__(self, name): return getattr(self.inner, name)
            def select(self, timeout=None): raise primary
        with mock.patch.object(runtime._nrx_selectors, "DefaultSelector", BrokenSelector):
            with self.assertRaises(runtime.NativeReadProcessError) as error: self.process("import time;time.sleep(20)")
        self.assertIs(error.exception.__cause__, primary)
        self.assert_original_reaped(error.exception.child, error.exception.observation)
        self.assertTrue(any("output drain" in row for row in error.exception.observation["cleanup_errors"]))

    def test_input_observation_double_fault_keeps_primary_and_reaps(self):
        primary = OSError(errno.EIO, "original input observation")
        def after_spawn(child):
            def fail(): raise primary
            self.probe.input_pipe.observation = fail
        with self.assertRaises(runtime.NativeReadProcessError) as error:
            self.process("import time;time.sleep(20)", on_spawn=after_spawn)
        e = error.exception; self.assertIs(e.__cause__, primary); self.assert_original_reaped(e.child, e.observation)
        self.assertTrue(e.observation["input_pipe"]["observation_unavailable"])
        self.assertTrue(any("input observation" in row for row in e.observation["cleanup_errors"]))

    def test_stream_close_fault_rejects_after_actual_completed_child(self):
        primary = OSError(errno.EIO, "original stdout close")
        real_popen = subprocess.Popen
        class BrokenClose:
            def __init__(self, stream): self.stream = stream
            def fileno(self): return self.stream.fileno()
            def close(self): self.stream.close(); raise primary
        def spawn(*args, **kwargs):
            child = real_popen(*args, **kwargs); child.stdout = BrokenClose(child.stdout); return child
        with mock.patch.object(runtime, "_hr_subprocess", Proxy(subprocess, Popen=spawn)):
            with self.assertRaises(runtime.NativeReadProcessError) as error:
                self.process("import sys;sys.stdin.buffer.read()")
        self.assert_original_reaped(error.exception.child, error.exception.observation)
        self.assertFalse(error.exception.observation["completed"])
        self.assertTrue(any("stdout close" in row for row in error.exception.observation["cleanup_errors"]))

    def test_callback_consumed_child_never_signals_reused_pid(self):
        primary = RuntimeError("owner consumed original child")
        def consume(child): child.wait(timeout=1); raise primary
        kill = mock.Mock(wraps=os.killpg)
        with mock.patch.object(runtime, "_hr_os", Proxy(os, killpg=kill)):
            with self.assertRaises(runtime.NativeReadProcessError) as error:
                self.process("import sys;sys.stdin.buffer.read()", on_spawn=consume)
        e = error.exception; self.assertIs(e.__cause__, primary); self.assertIs(e.child, self.spawned[0])
        kill.assert_not_called(); self.assertFalse(e.observation["completed"])

    def test_cancellation_is_observed_and_original_child_reaped(self):
        count = 0
        def cancelled():
            nonlocal count; count += 1; return count > 2
        with self.assertRaises(runtime.NativeReadProcessError) as error:
            self.process("import time;time.sleep(20)", cancelled=cancelled)
        self.assert_original_reaped(error.exception.child, error.exception.observation)
        self.assertTrue(error.exception.observation["cancelled"])

    def test_foreign_thread_refuses_before_child_or_pump(self):
        ready = threading.Event(); done = threading.Event()
        thread = threading.Thread(target=lambda: (ready.set(), done.wait(2))); thread.start(); ready.wait(1)
        try:
            with self.assertRaisesRegex(ValueError, "one owner thread"): self.process("pass")
            self.assertEqual(self.spawned, []); self.assertIsNone(self.probe.input_pipe)
        finally:
            done.set(); thread.join(2)


# Preserve the four original baseline methods once. The process fixture shares
# setup/helpers without duplicating material controls in the discovered suite.
for _name in tuple(vars(NativeReadEntryCaptureTests)):
    if _name.startswith("test_"):
        setattr(NativeReadProcessTests, _name, None)

PLATFORM = (
    'c-oy<e^3<n72m@n90$5YQE8@0HqF|q87!Bo1EL9QAo<?((y;;cf(o3+BDWrQ*SlTO$q%r{HEe*628pI)r)j5?N%NzVWE^`j#zPP#'
    '=Eqplq$ZBBX^mMtQR5H5Uu@so+dEIVWYY2n-|xPC-}gT6=lAWAw#6*z5Lpumo;<IpW{Q#zg%?v4MW@qQmSJIWnPtFUX6Y7;WtR7<'
    'iF|=hCrhaFs=DE}k)xdaNDZA;PUJDmK=a}ml$cJ`p6F%45I>ZLhsK`}4DfCs{(9d(r<G73xMw_@)!CFCQa9cMAST85f!m$}fz|n7'
    'NPW6ocp$Dd6Bw&31LOHD!@vnV!jcrSOfjBlItg`e%HV=cHAe9xfM5jC72ivAlktC%{h{)QF;(q&<jCU85_<QcMq^MZ=nbB8lr*d9'
    '_^`4!@)<Zr<62IfYRm)W=rFU9qCgX|#}zcrCGw5nC@n4wbxZdNH1Jj;Sc2S{z-><nMa+n(pdy+N9yX=+@Gb1-NLDT&nhc1#R;}r^'
    '%7+1$aJzmiwY5`Y)_ztVVe#zWZ>Xwxk<954O~i1}YUqhZdP(q1PC`48PlZoH_6Y{dK=rr5n2Vx*1EPq_$Wn)YS4<|AVget?>E$Xo'
    '`TBAqe^M@A1i?(HT+5p3<kf6;U9gs&LMgvh;n;Je=(Im0vIyivYl*D9tqJLPl0`R=IY$y`M!q3(DVr0f4HQM>3O0{)RIoXMp=ts&'
    'BN&^h87obW%4)xqQ5RaxPLa%!pCj6%*FkOY0JCZhx4M^G!7b<H8(f7|zNBIOC0EpxElpRx0oRhw@RhVKitPWFnHYMbX_jMFXCDb2'
    'BeId@=&pmX6{iSBB7a_0DxXubz@9|C5h!MWZIe$C`E=@l+{v{)QWG3Cihm1^W=ZK~EyL1Vk+leM0YDTlkvV;0y47$Xy4{Xgxiwr>'
    '3~$Bqa<cghl>?3lX0z1y*+VF-@-UG<=Hw3%_Rrp>N+`-EgHunH%3qVBD4`#Y0#vKvESVEkUcr#cr?t1|luyAK(SEY|03J$UN$LfW'
    'dVn2%5JHn&k;wruM>e8mtFEbP@Be3l(hmORx|Edw&7xvO4Oq8<dhqsp!XzSJO=LpjtWfvH2bw=HVW%9ZBF-bot(AsFoq%pS#6rpm'
    'M@<ofWe8%Og)W~Sc^Wfv8Te|`GCfXGp>VrR{&$r{RT#w3om47^z*BqBJ0QN3Y`&&x=ovZ2$<;N{2*g+HjXZ}AsJsfHWy2KJOp!SX'
    'DLNX+h`fZVzJfFYUlYS|WgSS5c1HFBnFMbbHXOzn{2DxWO9XnsIa{DU6CDX4pexcL0Vf!FHyU|ITPd42i#ktHOF%s(nF$aIh!&ks'
    '5!}01G#w}vf@GC1V-0^0tKn-TG$73=mA{0vu*qlT6EPHn0)P#vAmKDhcmgCSP6(8(Nb#SMPbe#KkA^CN-smxI1x8K&2+(rN0jyR2'
    'By51J;VSk}CNl-y^&DJb=fJYCLG$IUR+yjzU@~PyM$lyq#Ca6zR<|B+&ba+VJ~83&B6Pt5u$Y-OHQ|C;B={toXOQk}t6*7M(FM^6'
    'R_35z3Q2I(@N~Mhs4rlS(9^O1kAiI(SQx-u*!CoAv<!1yrShP11nT2vGIZ=>cTn2BkPbL*UJdsH06J8U=I){3e>`{2k&bQbY#@Yh'
    'Ghj`gN<hzwK_8rtJr57xhYW42S(B}Jr>2As<!K~ng|^~t?28&HT_f4pLR)b=+pm!>P)GvXZN)9@8ye{Z<_=hqM~e5dFKeU^G?K{H'
    'km6nJd5!e8MzXQ>1Z0hBq?a^O1?wZA5e=b3of@f>-AF*ZNh39*MnH*%NgEJc0q)$0$&S0V2&Dvfc0^E!yI-K<X55vczE<2VLN!}('
    'SAf!Y;O@ucCy^7$SLIYa;^xSG5VygHAUaq<C8Jt)V`e3K*hTuTtB^ZIN5rgWvu|t7&LC=c^gP)PjTX{WuK}z4kL6eZo6o!mH@MPr'
    '9n<@~R3H%2MV!}e;?U=T38{A*!I2;%@&v$%&KJ_G@+en{xteKF0sL9PP?_8}OnTo)$L?c}bYk-TXc)lbwFtvRjx~7Q@HiA9_jU;='
    'y!a~lK{p9@r{VkAHn?V&;Z;e9>}Kr(Q>o0v8tf=#YXtk_pbfnRcc)2tXEH^p{o=GoLnkBEpd|b-{3CSPXmpE^HO{+dQ<$aC0I#8w'
    'SE-tF(LpJkn_1F2UvupRa4nLp@_8bE3O78I+;n=kaVAIa&dw?97bnf>@5RaWl%-o^<W|U6v@k%e#V(DKNsw3_d$n8_>ML!ss&s<#'
    'U_1L7P~d8B*Iuc?E9rFTPq4GLm6@6ge@chCVh=gmLu>3I4<4i@0`h9oAa>n?>G6xN;tYnSbCtqmyKp;<#D}q}kprCY9NBzT_rvF$'
    'ys{=*f~~Qb9BR=xAiea`7ECb#ldF?XryTzJFfs15wyj~xEGOyR#U(AOm|6O4z<@)6Iig?&FqfeHthfw!AiaBx1bfrE6ar8CzcOa_'
    'Ep2tP1y=O{BnBfzB3FUGxtNmPhkJ5;av;axngk48Wb+LTM&`(IPWILa>KbdClqc*Y^57l{Zrp0+F}SC==S$@gr3)_wXs!j80eB=^'
    'l`kRxfgLABVP{OV*2JsfXja0+#)XiBCTLo%?bsZ4pbJb|*Nfd%MjVf@N7`{zn&6m9?AFWMT380o=nWgLK4~eCSZs$yinLJKG=il)'
    'VmZcbQ-(%y|K+|g<Oc%n*g^oPGXDyazgCul`vB20=n7dgAYosFt{@bU_3sx{B6o2A?0ArD9Z*5a%a^dx&p%$02Q?uN615k4rD+dd'
    '+{yxUNn1NxpN4I3n|2CM`_k~64YXt{d*Ql<hM3LC#+@X1ZJN}HEz9a0`_Atty{#n;kSUnrI0Z9jM}`qwM?1S6ua!1qyI|ldU*JYY'
    'gFOXHTeszI*KU-7M>`%ffIm-lELE-YRnpO7#5P*`Y#vejt!htMYo%%}+Ap0Y>i&bqnJ{%6$|Aulxzg)c7}zkOFlIwxU@2jq<LP-b'
    '&@nCS%Z6B0A^k-RuugwNJ4WPPTE~UrC&7atbu?FslHi|NJ6J#|-(WsJue=EhWQ6jU%Q)MWwz*k1xB(L=eo2lAKY`q}r%ql-^P&`K'
    'KB1u+wSHQT;eQ=+gAVl@@cRaiR>!|6!@sBEL+tZp^O$}Of5FL(HG}tR*YGeMx&x1Sk~NMb$0<|)xQ5>D93n-1bZ8LgfnnjE6!DLD'
    '6Z)BbSSO(YI`ob<)nWJt5L|Z^_L6%Ng9QCdrsmLoI<!^ejD0NOC;UX#FOVZRnkKol%&Lz6eh}UTGWJ2=R4Z>Xzo{YUmX-*_a%_!|'
    'Ru!Fst!*A8Kjd((IM?c2yfa|{bZ=Qn?uQ@8`k}JyT&!a-H)o<lFnT~=F@~`<<I`+>5)6qC%f>=fe8B3wVS~FV4?mZWPQ&@Pmd&HM'
    'Fn$Gum!jD)EA2?04Y%qIL$*2pV;N3p48Nsi{@1DF0-2?KKQee_=E;2k=!XU!8M6^Kpf*=iJ{$6*Dm1k5uA7qSWcArGnOyKgHJZW6'
    'eTi>R@o+RvVki7u0gxuvv&iP+uN4Wu+LO6ZL+~S2GZHi$1PxPS8s5jn98D`aN{9B~xCLWH(cO}f3({(l-6$D@#Ha#x7TXGO-uTYe'
    '!xeo2-=LwPCUeA&1=0>Zu5P51&23VpA#8n0`$Y(A7YPkX$DubVPvN7UrG#`Qk3gwDd8gtGBxRG1hi;H1V`>w%AvdxC72OMpLPNBS'
    'UkcHnV1N<jbIUMl*mO~wDe%I#bSI_?Gv##n0+O3&d@c{uAO%EbEzh{UjlAFK2=Gif;qvcau#gJy4macHfm5XXe51=#%OHubWor3='
    ')9><$UO(mY^Nw1o!RzsgUXRPkINe_7dg>+v<K{tTGC}e<HaJ{v$67Z}HTqp5Pu05|`6wpe>vuST+Q2u|)lw_H{`I^c0Q^eg0iw_4'
    '<Hyr9-Q#HdMv?c3<EgFy)8GmOT%L7c$~wvI@H2HT@PN)8@JfCs&jj2qCr^2OyoZUq2v)~hm)j+7q9&4<23~a3Iz&gRcg}i;XB}Tl'
    'c^sl^1J4jE$N0U#;;IFWC@<+n{CMJBoDlH9rrw({YXZH&;q#$Y@fZ3t#v#CaB{8lAUB$Q^lE+yOZgF}&b*^=iAKrOA6bSN*Oj1%%'
    'ZZC>RBDg#O(c#9}CmgE<mZ^35c_)N*lNLqCIsh4qrPJZ}yLdm9pWmpR(5O@$>?siF0ZGn!mm6})Rm(u~0Hg+=n}=-B0qc51-rwNz'
    'KqC62wGf>cU{s|`b<{Sv#AJd1p#*-=?{+6)inIIINe%EENP5-a^yRxeK1s|EfO8rgNw4C<G>cF~9hAw$_eqoh_<|q*tev0WA-=8-'
    'TsNMoXY6>g5BAAsYFVf8_(fNp;}$tFos!1|l9JCrE&IHl06)(5IQiSncX|W2_&6REs%{>AcMFAosdg_wcf!9{^tDG{kL&BGzUIx0'
    't@HHfx%%@WeO;!nb^7|0zHZgmKkDmW^|eo5KhxI{eVvjQTjTit3wxNg&;'
)


class NativeReadDeclaredEntryCaptureTests(NativeReadEntryCaptureTests):
    """FD and entry controls over synthetic material; no HIA image executes."""
    def setUp(self):
        super().setUp()
        self.domain={"schema":runtime._NRE_DECLARED_SCHEMA,"profile":runtime._NRE_DECLARED_PROFILE,
            "source_prefix":runtime._NRE_DECLARED_PREFIX,"source_files":1234,
            "source":copy.deepcopy(self.subject["source"]),
            "evidence":{kind:{"schema":runtime._NRE_DECLARED_REPORTS[kind][0],
                "profile":runtime._NRE_DECLARED_REPORTS[kind][1],
                "producer":copy.deepcopy(row["producer"])}for kind,row in self.subject["evidence"].items()}}
        self.domain_raw=wire(self.domain,True)
        self.domain_sha256=pin(self.domain_raw)["sha256"]
        self.domain_path=self.base/"evidence-domain.json"
        self.subject["profile"]=runtime._NRE_DECLARED_SUBJECT_PROFILE
        self.subject["selection_kind"]=runtime._NRE_DECLARED_SELECTION
        self.subject["evidence_domain"]={**pin(self.domain_raw),"declaration":copy.deepcopy(self.domain)}
        for kind,row in self.subject["evidence"].items():row["schema"]=self.domain["evidence"][kind]["schema"]
        self.profile={"schema":"hepta.hia.native-read-operator-profile.v2",
            "implementation":"native-hia-read","host":"desktop","state_root":str(self.base/"state"),
            "artifact_roots":[],"identity":copy.deepcopy(self.subject["identity"]),"limits":dict(runtime._NRE_LIMITS),
            "selection":{"profile":runtime._NRE_DECLARED_SUBJECT_PROFILE,
                "subject":{"path":str(self.base/"subject.json"),"sha256":pin(wire(self.subject,True))["sha256"]},
                "ledger":{"path":str(self.base/"ledger.json"),"sha256":"a"*64},
                "evidence_domain":{"path":str(self.domain_path),"sha256":self.domain_sha256}}}

    def entry(self):
        return runtime._nre_entry_in_domain(self.subject,pin(wire(self.subject,True))["sha256"],
            self.profile,self.domain_raw,self.domain_sha256)

    def prepared_request(self):
        entry=self.entry()
        selection={"subject_json":wire(self.subject,True).decode(),
            "subject_sha256":pin(wire(self.subject,True))["sha256"],
            "profile_json":wire(self.profile).decode(),"entry_json":wire(entry).decode(),
            "domain_json":self.domain_raw.decode()}
        request={"hia_worker_release":selection,"timeout_seconds":20,"platform":"linux",
            "execution_mode":"operator","executable":entry["argv"][0],"args":entry["argv"][1:],
            "env":{"PATH":"","LANG":"C","LC_ALL":"C","TZ":"UTC"}}
        body={"schema":"hia-agent-worker-request-v1","tool":"hia_read","arguments":{},
            "profile_sha256":pin(wire(self.profile))["sha256"],
            "catalog_sha256":self.subject["identity"]["catalog_sha256"]}
        worker={**body,"request_sha256":pin(wire(body))["sha256"]}
        return request,wire(worker)

    def capture_fixture(self, original_input=b"unexecuted input"):
        root = Path(self.subject["installation"]["root"]); root.mkdir(parents=True)
        for row in self.subject["installation"]["inventory"]["files"]:
            path = root / row["path"]; path.write_bytes(self.members[row["path"]]); path.chmod(row["mode"])
        root.chmod(0o500)
        for key, raw in (("capsule", self.capsule), ("native_identity", self.identity)):
            path = Path(self.subject[key]["path"]); path.write_bytes(raw); path.chmod(0o400)
        for row in self.subject["evidence"].values():
            path = Path(row["report"]["path"]); path.write_bytes(b"{}"); path.chmod(0o400)
        state = self.base / "state"; state.mkdir(mode=0o700)
        # Only isolate source-data evidence here. Synthetic capture never grants
        # component/native qualification; original-report controls are separate.
        self.domain_path.write_bytes(self.domain_raw);self.domain_path.chmod(0o400)
        self.entry()
        with mock.patch.object(runtime, "check_native_read_component_evidence_in_domain", return_value={"fixture_only": True}):
            result = runtime._nre_capture_entry_in_domain(self.subject, "1" * 64, self.profile,
                original_input, time.monotonic() + 20, {}, {"PATH": ""},self.domain_raw,self.domain_sha256)
        self.captures.append(result); return result, state


    def test_independent_declared_entry_positive_and_legacy_refusal(self):
        entry=self.entry()
        self.assertEqual(entry["profile"],runtime._NRE_DECLARED_SUBJECT_PROFILE)
        self.assertEqual(entry["limits"],runtime._NRE_LIMITS)
        with self.assertRaises(ValueError):
            runtime._nre_entry(self.subject,pin(wire(self.subject,True))["sha256"],self.profile)

    def test_domain_pin_comes_from_original_profile(self):
        self.profile["selection"]["evidence_domain"]["sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"independent profile"):
            self.entry()

    def test_domain_locator_cannot_overlap_state_or_immutable_inputs(self):
        for path in (self.profile["state_root"],self.subject["capsule"]["path"],
                     self.subject["installation"]["root"]+"/inside.json"):
            with self.subTest(path=path):
                self.profile["selection"]["evidence_domain"]["path"]=path
                with self.assertRaisesRegex(ValueError,"overlap"):
                    self.entry()

    def test_declared_prepare_freezes_domain_and_independent_pin(self):
        request,worker=self.prepared_request()
        with mock.patch.object(runtime,"_hr_original_stdin",return_value=worker), \
                mock.patch.object(runtime,"_nre_capture_entry_in_domain",return_value="captured")as capture:
            self.assertEqual(runtime.prepare_hia_native_read_entry_in_domain(request,{}),"captured")
        self.assertEqual(capture.call_args.args[-2:],(self.domain_raw,self.domain_sha256))
        with self.assertRaises(ValueError):
            runtime.prepare_hia_native_read_entry(request,{})

    def test_declared_prepare_missing_domain_refuses_before_capture(self):
        request,worker=self.prepared_request()
        del request["hia_worker_release"]["domain_json"]
        with mock.patch.object(runtime,"_nre_capture_entry_in_domain",side_effect=AssertionError("capture forbidden")):
            with self.assertRaises(ValueError):
                runtime.prepare_hia_native_read_entry_in_domain(request,{})

    def test_domain_fd_is_retained_and_replacement_refused(self):
        captured,_=self.capture_fixture()
        row=next(r for r in captured.retained if r["path"]==str(self.domain_path))
        held=row["fd"];old=self.base/"previous-domain.json"
        self.domain_path.rename(old);self.domain_path.write_bytes(self.domain_raw);self.domain_path.chmod(0o400)
        self.assertNotEqual(os.fstat(held).st_ino,self.domain_path.stat().st_ino)
        captured.begin_native_launch()
        with self.assertRaisesRegex(ValueError,"replaced|changed"):
            captured.capture_child_launch_diagnostic()

    def test_domain_content_change_refused_by_original_guard(self):
        captured,_=self.capture_fixture()
        self.domain_path.chmod(0o600);self.domain_path.write_bytes(self.domain_raw+b" ");self.domain_path.chmod(0o400)
        captured.begin_native_launch()
        with self.assertRaisesRegex(ValueError,"changed"):
            captured.capture_child_launch_diagnostic()

    def test_domain_capture_invalid_pin_or_mode_closes_its_descriptor(self):
        self.domain_path.write_bytes(self.domain_raw);self.domain_path.chmod(0o400)
        for mode,digest in ((0o444,self.domain_sha256),(0o400,"f"*64)):
            with self.subTest(mode=mode,digest=digest):
                self.domain_path.chmod(mode);retained=[];before=fd_snapshot()
                with self.assertRaises(ValueError):
                    runtime._nre_capture_domain({"path":str(self.domain_path),"sha256":digest},
                        self.domain_raw,time.monotonic()+20,retained)
                self.assertEqual(retained,[]);self.assertEqual(before,fd_snapshot())


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    print(json.dumps({"tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors), "skips": len(result.skipped)}))
    raise SystemExit(0 if result.testsRun and result.wasSuccessful() and not result.skipped else 1)
