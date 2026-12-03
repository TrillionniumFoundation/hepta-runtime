"""Remote actor control fixtures; no model or native-release qualification."""
from pathlib import Path
from unittest import mock
import base64
import copy
import hashlib
import importlib.util
import json
import os
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

actor = module("actor_controls", ROOT / "tests/hia_current_native_actor.py")
agent = module("actor_agent_controls", ROOT / "tests/hia_current_native_agent.py")
OWNER_BLOB = "34d8c94d73b56693f27426dfee9ba5bf7e31592b"
RUN_ID = "fresh-agent-" + "3" * 64


def choice(base):
    return {"schema": actor.SELECTION, "actor_host": "desktop", "service_host": "ai395",
            "checker_host": "ai395", "actor_target": "desktop-ts", "service_target": "ai395-lan",
            "actor_python": str(Path(sys.executable).resolve()), "actor_base": str(base),
            "codex": actor.image(sys.executable)}


def events():
    result = [{"type": "thread.started", "thread_id": "synthetic-control-no-model"},
              {"type": "turn.started"}]
    for index, tool in enumerate(sorted(agent.TOOLS)):
        envelope = {"contract_version": "fixture.v1", "status": "completed", "result": {}}
        item = {"id": str(index), "type": "mcp_tool_call", "server": "hia_native", "tool": tool,
                "arguments": {}, "result": {"structured_content": envelope,
                    "content": [{"type": "text", "text": json.dumps(envelope)}]},
                "error": None, "status": "completed"}
        result.append({"type": "item.completed", "item": item})
    result += [{"type": "item.completed", "item": {"id": "final", "type": "agent_message",
                "text": "Synthetic process fixture; no model request."}},
               {"type": "turn.completed", "usage": {"input_tokens": 10, "cached_input_tokens": 0,
                  "output_tokens": 2, "reasoning_output_tokens": 1}}]
    return [actor.encoded(value) for value in result]


class RemoteActorContractControls(unittest.TestCase):
    def test_placement_and_cli_selection_refuse_extra_fields_alias_injection_and_modes(self):
        with tempfile.TemporaryDirectory() as name:
            value = choice(Path(name))
            self.assertEqual(actor.selection(value), value)
            changes = [
                lambda v: v.update(environment={"TOKEN": "synthetic-must-not-leak"}),
                lambda v: v.update(actor_target="desktop-ts; false"),
                lambda v: v.update(checker_host="unrelated"),
                lambda v: v.update(service_host="desktop"),
                lambda v: v["codex"].update(mode=v["codex"]["mode"] | 0o4000),
                lambda v: v["codex"].update(bytes=True),
            ]
            for change in changes:
                changed = copy.deepcopy(value)
                change(changed)
                with self.subTest(change=change), self.assertRaises(ValueError) as caught:
                    actor.selection(changed)
                self.assertNotIn("synthetic-must-not-leak", str(caught.exception))

    def test_proxy_argv_quotes_each_original_argument_without_shell_expansion(self):
        prepared = {"selection": {"service_target": "ai395-lan"}, "proxy": {
            "python": "/usr/bin/python3", "source": "/private/with space/agent.py",
            "source_pin": {"bytes": 1, "sha256": "a" * 64},
            "descriptor": "/private/literal$().json", "descriptor_sha256": "b" * 64,
            "service_identity": {"hostname": "fixture", "uid": 1000, "machine": "x86_64"}}}
        command = actor.proxy_command(prepared)
        self.assertEqual(command[-2], "ai395-lan")
        parts = shlex.split(command[-1])
        self.assertEqual(parts[:4], ["/usr/bin/python3", "-I", "-B", "-c"])
        self.assertEqual(parts[5:9], [prepared["proxy"]["source"], "a" * 64,
                                     prepared["proxy"]["descriptor"], "b" * 64])
        self.assertEqual(json.loads(parts[9]), prepared["proxy"]["service_identity"])
        self.assertIn("-oStrictHostKeyChecking=yes", command)
        self.assertIn("-oForwardAgent=no", command)
        self.assertIn("-oControlMaster=no", command)

    def test_cross_machine_deadline_deducts_setup_latency_and_both_cleanup_windows(self):
        start = 10_000_000_000
        deadline = start + actor.TOTAL_SECONDS * 1_000_000_000
        receipt = start + 45_000_000_000
        remote = 9_000_000_000_000
        selected = actor.conservative_remote_deadline(remote, receipt, deadline)
        self.assertEqual(selected, remote + (1800 - 45 - 8) * 1_000_000_000)
        self.assertEqual((selected - remote) / 1e9 - actor.CLEANUP_SECONDS, 1739)
        for values in ((remote, deadline, deadline), (True, receipt, deadline),
                       (remote, start - 1, deadline)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                actor.conservative_remote_deadline(*values)

    def original_frames(self):
        prepared = {"bytes": 1, "sha256": "a" * 64}
        deadline = 8_000_000_000_000
        observer = agent.AgentEvents()
        reader = actor.ActorFrames(RUN_ID, prepared, observer, deadline)
        messages = []
        def add(kind, **fields):
            messages.append({"schema": actor.FRAME, "run_id": RUN_ID, "sequence": len(messages),
                             "kind": kind, **fields})
        add("started", prepared=prepared, deadline_monotonic_ns=deadline)
        add("heartbeat", monotonic_ns=deadline - 1000)
        raw = b""
        for line in events():
            add("event", line_base64=base64.b64encode(line).decode())
            raw += line + b"\n"
        for value in messages:
            reader.line(actor.encoded(value))
        result = {"schema": actor.RESULT, "status": "PASS", "run_id": RUN_ID, "prepared": prepared,
                  "model_replay_allowed": False, "remote_cleanup_confirmed": True,
                  "sources_unchanged": True, "event_source": actor.pin(raw),
                  "agent_events": observer.complete()}
        add("terminal", report=result, report_pin=actor.pin(actor.encoded(result) + b"\n"))
        return reader, messages, result, deadline

    def test_original_cli_stream_survives_actor_framing_byte_for_byte(self):
        reader, messages, result, _ = self.original_frames()
        reader.line(actor.encoded(messages[-1]))
        self.assertEqual(reader.complete(), result)
        with self.assertRaises(ValueError):
            reader.line(actor.encoded(messages[-1]))

    def test_wrong_sequence_run_deadline_receipt_and_event_stream_are_refused(self):
        _, messages, result, deadline = self.original_frames()
        for mutate in (
            lambda v: v.update(sequence=True),
            lambda v: v.update(run_id="fresh-agent-" + "4" * 64),
            lambda v: v.update(deadline_monotonic_ns=deadline + 1),
            lambda v: v.update(extra="unregistered"),
        ):
            reader = actor.ActorFrames(RUN_ID, result["prepared"], agent.AgentEvents(), deadline)
            changed = copy.deepcopy(messages[0]); mutate(changed)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                reader.line(actor.encoded(changed))
        for key, value in (("remote_cleanup_confirmed", False), ("sources_unchanged", False),
                           ("status", "HOLD"), ("event_source", {"bytes": 0, "sha256": "f" * 64})):
            reader, _, result, _ = self.original_frames()
            changed = copy.deepcopy(result); changed[key] = value
            terminal = {"schema": actor.FRAME, "run_id": RUN_ID, "sequence": reader.sequence,
                        "kind": "terminal", "report": changed,
                        "report_pin": actor.pin(actor.encoded(changed) + b"\n")}
            reader.line(actor.encoded(terminal))
            with self.subTest(key=key), self.assertRaises(ValueError):
                reader.complete()


DRIVER = r'''
from pathlib import Path
import importlib.util,json,os,sys
os.umask(0o077)
spec=importlib.util.spec_from_file_location("actual_actor_fixture",sys.argv[1])
actor=importlib.util.module_from_spec(spec);spec.loader.exec_module(actor)
request=json.loads(Path(sys.argv[2]).read_bytes())
value=actor.run_actor(request,actor.pin(actor.encoded(request)+b"\n"))
raise SystemExit(0 if value["status"]=="PASS" else 1)
'''


class RemoteActorOwnedProcessControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(os.environ.get("HIA_TEST_ACTOR_OWNER_SOURCE",
                    str(ROOT / "actor-owner-source/tools/hia_agent_codex_transport.py"))).resolve(strict=True)
        cls.owner_raw = path.read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(cls.owner_raw)).encode() + b"\0" + cls.owner_raw).hexdigest()
        if actual != OWNER_BLOB:
            raise ValueError("real actor controls require the exact frozen D process owner")
        cls.owner_path = path

    def fixture(self, *, slow=False, seconds=30):
        temporary = tempfile.TemporaryDirectory(prefix="hia-remote-actor-control-")
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        value = choice(base)
        root = base / RUN_ID
        root.mkdir(mode=0o700)
        (root / "workspace").mkdir(mode=0o700)
        child = root / "fixture-child.py"
        child.write_text(
            "from pathlib import Path\nimport json,subprocess,sys,time,os\n"
            "root=Path(__file__).parent\n"
            "with (root/'fixture-invocations').open('a') as stream:stream.write('one\\n')\n"
            "sub=subprocess.Popen([sys.executable,'-I','-B','-c','import time;time.sleep(60)'])\n"
            "(root/'fixture-pids.json').write_text(json.dumps({'leader':os.getpid(),'child':sub.pid}))\n"
            "lines=" + repr([line.decode() for line in events()]) + "\n"
            "for index,line in enumerate(lines):\n"
            " print(line,flush=True)\n"
            " if " + repr(slow) + " and index==1:\n"
            "  while True:time.sleep(.02)\n")
        agent_raw = (ROOT / "tests/hia_current_native_agent.py").read_bytes()
        agent_raw += ("\n# Synthetic process control only; no model or provider is invoked.\n"
                      "def cli_command(*args, **kwargs):\n"
                      "    return [sys.executable, '-I', '-B', " + repr(str(child)) + "]\n").encode()
        sources = {"helper": (ROOT / "tests/hia_current_native_actor.py").read_bytes(),
                   "agent": agent_raw, "owner": self.owner_raw}
        for name, raw in sources.items():
            path = root / (name + ".py");path.write_bytes(raw);path.chmod(0o600)
        prepared = {"schema": actor.PREPARED, "selection": value, "run_id": RUN_ID, "root": str(root),
                    "sources": {name: actor.pin(raw) for name, raw in sources.items()},
                    "source_tuple": {"fixture_only": True}, "cli": value["codex"],
                    "version": "synthetic-control-not-Codex", "model": "synthetic-no-model",
                    "proxy": {"python": str(Path(sys.executable).resolve()), "source": str(root / "agent.py"),
                        "source_pin": actor.pin(agent_raw), "descriptor": str(root / "unused-descriptor.json"),
                        "descriptor_sha256": "b" * 64,
                        "service_identity": {"hostname": "unused", "uid": os.geteuid(), "machine": "x86_64"}},
                    "python": actor.image(sys.executable), "ssh": actor.image("/usr/bin/ssh"),
                    "host": {"logical": "fixture"}, "model_invoked": False,
                    "credential_values_read_by_observer": False,
                    "clock_monotonic_ns": time.monotonic_ns() - 1_000_000_000}
        prepared_pin = actor.write_once(root / "prepared.json", prepared)
        (root / "prepared.json").chmod(0o600)
        prompt = b"Synthetic owned process control; never a model request.\n"
        request = actor.packet(value, sources["helper"], "run", run_id=RUN_ID, prepared=prepared_pin,
                               deadline_monotonic_ns=time.monotonic_ns() + int(seconds * 1e9),
                               prompt=actor.pin(prompt), prompt_base64=base64.b64encode(prompt).decode())
        path = root / "request.json";path.write_bytes(actor.encoded(request) + b"\n")
        driver = root / "driver.py";driver.write_text(DRIVER)
        return root, request, path, driver

    def launch(self, path, driver):
        return subprocess.Popen([sys.executable, "-I", "-B", str(driver),
            str(ROOT / "tests/hia_current_native_actor.py"), str(path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)

    def assert_no_live_fixture_children(self, root):
        pids = json.loads((root / "fixture-pids.json").read_bytes())
        for pid in pids.values():
            path = Path("/proc") / str(pid) / "stat"
            if path.exists():
                self.assertEqual(path.read_text().split(") ", 1)[1].split()[0], "Z")

    def test_real_owned_process_stream_and_same_id_model_replay_refusal(self):
        root, request, path, driver = self.fixture()
        process = self.launch(path, driver)
        raw, error = process.communicate(timeout=20)
        self.assertEqual(process.returncode, 0, error.decode())
        report = json.loads((root / "result.json").read_bytes())
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["remote_cleanup_confirmed"])
        self.assertLessEqual(report["finished_monotonic_ns"], request["deadline_monotonic_ns"])
        self.assert_no_live_fixture_children(root)
        reader = actor.ActorFrames(RUN_ID, request["prepared"], agent.AgentEvents(),
                                   request["deadline_monotonic_ns"])
        for line in raw.splitlines():
            reader.line(line)
        self.assertEqual(reader.complete(), report)
        before = (root / "result.json").read_bytes()
        with self.assertRaises(FileExistsError):
            actor.run_actor(request, actor.pin(actor.encoded(request) + b"\n"), emit=lambda _: None)
        self.assertEqual((root / "fixture-invocations").read_text(), "one\n")
        self.assertEqual((root / "result.json").read_bytes(), before)
        observed = actor.inspect_actor(request)
        self.assertEqual(observed["remote_terminal_state"], "recorded")
        self.assertFalse(observed["model_replay_allowed"])
        self.assertEqual(observed["report"], report)

    def test_actual_output_disconnect_stops_and_reaps_the_original_group(self):
        root, request, path, driver = self.fixture(slow=True)
        process = self.launch(path, driver)
        deadline = time.monotonic() + 10
        buffered = b""
        while b'"kind":"event"' not in buffered:
            self.assertLess(time.monotonic(), deadline)
            ready, _, _ = select.select([process.stdout], [], [], .05)
            if ready:
                chunk = os.read(process.stdout.fileno(), 65536)
                self.assertTrue(chunk, "fixture stopped before actual output disconnect")
                buffered += chunk
        process.stdout.close()
        process.stdout = None
        _, error = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 1, error.decode())
        report = json.loads((root / "result.json").read_bytes())
        self.assertEqual(report["status"], "HOLD")
        self.assertTrue(report["disconnected"])
        self.assertTrue(report["remote_cleanup_confirmed"])
        self.assertTrue(report["model_process"]["leader_reaped"])
        self.assertFalse(report["model_replay_allowed"])
        self.assertLessEqual(report["finished_monotonic_ns"], request["deadline_monotonic_ns"])
        self.assert_no_live_fixture_children(root)
        self.assertEqual((root / "fixture-invocations").read_text(), "one\n")
        process.stderr.close()

    def test_actual_deadline_stops_before_reserved_cleanup_and_never_resets(self):
        root, request, path, driver = self.fixture(slow=True, seconds=10)
        process = self.launch(path, driver)
        _, error = process.communicate(timeout=15)
        self.assertEqual(process.returncode, 1, error.decode())
        report = json.loads((root / "result.json").read_bytes())
        self.assertEqual(report["status"], "HOLD")
        self.assertTrue(report["remote_cleanup_confirmed"])
        self.assertLessEqual(report["model_window_seconds"], 2)
        self.assertLessEqual(report["finished_monotonic_ns"], request["deadline_monotonic_ns"])
        self.assert_no_live_fixture_children(root)
        self.assertEqual((root / "fixture-invocations").read_text(), "one\n")

    def test_absent_terminal_stays_unknown_and_expired_intent_cannot_relaunch(self):
        root, request, path, driver = self.fixture(seconds=30)
        observed = actor.inspect_actor(request)
        self.assertEqual(observed["remote_terminal_state"], "unknown")
        self.assertFalse(observed["model_replay_allowed"])
        request["deadline_monotonic_ns"] = time.monotonic_ns() + 1_000_000
        report = actor.run_actor(request, actor.pin(actor.encoded(request) + b"\n"), emit=lambda _: None)
        self.assertEqual(report["status"], "HOLD")
        self.assertIsNone(report["model_process"])
        self.assertFalse((root / "fixture-invocations").exists())
        with self.assertRaises(FileExistsError):
            actor.run_actor(request, actor.pin(actor.encoded(request) + b"\n"), emit=lambda _: None)


if __name__ == "__main__":
    unittest.main()
