#!/usr/bin/env python3
"""Opt-in real Rust MCP/SSH/native-owner route qualification in private u8 stores."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from qualify_native_route import build_manifest, database_state, pin, qualification_entry
from weight_runtime.errors import canonical, digest
from weight_runtime.native_factory import PROVIDER
from weight_runtime.transport import package_identity


class Mcp:
    def __init__(self, binary, config, directory, epoch):
        self.sequence = 0
        self.replies = queue.Queue()
        self.stderr = (directory / (epoch + ".stderr")).open("wb")
        self.transcript = (directory / (epoch + ".jsonl")).open("wb")
        self.child = subprocess.Popen([str(binary), "mcp", "--runtime-config", str(config)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr,
            cwd=str(directory), env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        self.thread = threading.Thread(target=self._reader, daemon=True)
        self.thread.start()
        try:
            self.request("initialize", {"protocolVersion":"2026-07-28", "capabilities":{},
                "clientInfo":{"name":"native-owned-route-qualification", "version":"1"}})
            self.send({"jsonrpc":"2.0", "method":"notifications/initialized", "params":{}})
        except BaseException:
            self.stop()
            raise

    def _reader(self):
        try:
            for line in self.child.stdout:
                self.replies.put(line)
        finally:
            self.replies.put(None)

    def send(self, request):
        raw = canonical(request) + b"\n"
        self.transcript.write(canonical({"direction":"request", "value":request}) + b"\n")
        self.transcript.flush()
        self.child.stdin.write(raw)
        self.child.stdin.flush()

    def request(self, method, params):
        self.sequence += 1
        identifier = self.sequence
        self.send({"jsonrpc":"2.0", "id":identifier, "method":method, "params":params})
        deadline = time.monotonic() + 90
        for _ in range(128):
            line = self.replies.get(timeout=max(.001, deadline - time.monotonic()))
            if line is None:
                raise RuntimeError("MCP exited before response: " + str(self.child.poll()))
            response = json.loads(line)
            self.transcript.write(canonical({"direction":"response", "value":response}) + b"\n")
            self.transcript.flush()
            if response.get("id") != identifier:
                continue
            if "error" in response:
                return {"isError":True, "protocol_error":response["error"]}
            return response["result"]
        raise AssertionError("MCP unrelated-response budget exceeded")

    def raw(self, tool, arguments):
        return self.request("tools/call", {"name":tool, "arguments":arguments})

    def call(self, tool, arguments):
        result = self.raw(tool, arguments)
        assert not result.get("isError"), (tool, result)
        texts = [part["text"] for part in result.get("content", []) if part.get("type") == "text"]
        assert len(texts) == 1, result
        return json.loads(texts[0])

    def worker_reply(self, session, request=None):
        deadline = time.monotonic() + 75
        while True:
            args = {"session_id":session, "stdout_offset":0, "stderr_offset":0, "limit":65536}
            if request is not None:
                args["request_id"] = request
            result = self.call("weight_read", args)
            stream = result["stdout"]
            raw = bytes.fromhex(stream["bytes_hex"])
            if b"\n" in raw:
                return json.loads(raw.split(b"\n", 1)[0])
            assert time.monotonic() < deadline, result
            time.sleep(.1)

    def cleanup_receipt(self, session, identifier, operation, attempt=None):
        args = {"session_id":session, "request_id":identifier, "op":operation}
        if attempt is not None:
            args["attempt"] = attempt
        for _ in range(8):
            value = self.call("weight_cleanup", args)
            if value.get("observation") is not None:
                return value
            assert value["state"] == "cleanup_client_pending_failed_or_unknown", value
        raise AssertionError("cleanup client never provided an original observation")

    def stop(self):
        if self.child.poll() is None:
            self.child.stdin.close()
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.terminate()
                self.child.wait(timeout=10)
        self.thread.join(timeout=2)
        self.transcript.close()
        self.stderr.close()


def configuration(case, sessions, binary, source, entry, authority):
    identity = package_identity(entry)
    # This is the existing operator SSH principal on ROG. No sudo, new key,
    # installed configuration, detached fallback or wider host grant is used.
    return {"state_dir":str(case/"controller"), "controller_workspace_roots":[str(case)],
        "hosts":{"qualified_loopback":{"execution_mode":"operator", "ssh_target":"127.0.0.1",
            "remote_state_dir":str(case/"jobs"), "allow_execute":True, "allow_write":True,
            "allow_job_network":True, "allow_detached_fallback":False,
            "allowed_read_path_prefixes":[str(case),str(sessions),str(ROOT),str(source),str(binary)],
            "allowed_write_path_prefixes":[str(case),str(sessions)]}},
        "weight_workers":{"native_fixture":{"host":"qualified_loopback", "python_executable":sys.executable,
            "worker_path":str(entry), "worker_sha256":identity["worker_sha256"],
            "worker_package_sha256":identity["package_sha256"],
            "native_client":{"executable":str(binary), "sha256":pin(binary)["sha256"]},
            "native_provider":{"manifest_path":authority["native_manifest"],
                "manifest_sha256":authority["native_manifest_sha256"], "hepta_source_root":str(source),
                "hepta_source_sha256":authority["hepta_source_sha256"],
                "service_state_roots":authority["native_service_roots"]},
            "session_root":str(sessions), "input_roots":[str(case)], "allowed_providers":[PROVIDER],
            "max_memory_bytes":2*1024**3, "max_cpu_threads":1, "max_lifetime_seconds":360,
            "max_request_ms":30000, "max_requests_per_session":24}}}


def case_run(case, sessions, binary, source, *, fault=False, lost_ack=False):
    case.mkdir(mode=0o700)
    sessions.mkdir(mode=0o700)
    entry = qualification_entry(lost_ack) if fault else ROOT/"worker.py"
    authority, evaluation = build_manifest(case/"services", source, entry)
    config = configuration(case, sessions, binary, source, entry, authority)
    config_path = case/"runtime.json"
    config_path.write_bytes(canonical(config)+b"\n")
    config_pin = pin(config_path)
    roots = {str(i):Path(path) for i,path in enumerate(authority["native_service_roots"])}
    server = None
    session = None
    result = {"passed":False, "fault":fault, "lost_transport_completion":lost_ack,
        "configuration_sha256":config_pin["sha256"], "execution_mode":"operator",
        "existing_loopback_ssh":True, "native_client":"Rust", "evaluation":evaluation,
        "operator_process_is_not_a_path_or_network_sandbox":True}
    try:
        server = Mcp(binary, config_path, case, "controller1")
        names = {tool["name"] for tool in server.request("tools/list", {})["tools"]}
        assert {"weight_open","weight_call","weight_close","weight_cleanup","weight_read","weight_status"} <= names
        profiles = server.call("weight_profiles", {})
        assert profiles["profiles"][0]["providers"] == [PROVIDER]
        assert profiles["profiles"][0]["client_transport"] == "native_rust"
        opened_args = {"profile":"native_fixture", "idempotency_key":"fixed-native-fixture",
            "params":{"provider":PROVIDER,"timeout_ms":30000,"idle_timeout_s":300,"cpu_threads":1}}
        for key in ("owner", "model", "hepta_source"):
            denied = dict(opened_args, params={**opened_args["params"],key:"caller-selection"})
            assert server.raw("weight_open", denied).get("isError"), key
        admitted = server.call("weight_open", opened_args)
        session = admitted["session_id"]
        opened = server.worker_reply(session)
        assert opened["ok"] and opened["result"]["fresh_official_leases"] == 3, opened
        assert opened["result"]["torch_initialized"] is False
        result["session_id"] = session
        result["worker_job_id"] = admitted["job_id"]
        result["open_response"] = opened
        assert sum(row["active"] for row in database_state(roots).values()) == 3
        server.stop()
        server = Mcp(binary, config_path, case, "controller2")
        reopened = server.call("weight_open", opened_args)
        assert reopened["job_id"] == admitted["job_id"]
        result["controller_restart_reused_original_job"] = True
        for role, number, expected in (("affine",10,17),("patch",255,6),("quality",0,7)):
            request = {"session_id":session,"request_id":"probe-"+role,"op":"probe",
                "params":{"role":role,"function":"transform","arguments":[number],"timeout_ms":30000}}
            first = server.call("weight_call", request)
            response = server.worker_reply(session, request["request_id"])
            assert response["ok"] and response["result"]["values"] == [expected], response
            assert response["result"]["termination_confirmed"]
            duplicate = server.call("weight_call", request)
            assert duplicate["job_id"] == first["job_id"]
            assert server.worker_reply(session, request["request_id"]) == response
            changed = dict(request, params={**request["params"],"arguments":[1]})
            assert server.raw("weight_call", changed).get("isError")
        assert sum(row["owned_calls"] for row in database_state(roots).values()) == 3
        assert server.raw("weight_cleanup", {"session_id":session,"request_id":"too-early",
            "op":"cleanup_status"}).get("isError")
        close_observation = None
        for _ in range(8):
            raw_close = server.raw("weight_close", {"session_id":session})
            if raw_close.get("isError"):
                assert fault, raw_close
                close_observation = raw_close
                break
            close_observation = json.loads(raw_close["content"][0]["text"])
            if close_observation.get("closed"):
                assert not fault, close_observation
                break
            if lost_ack and close_observation.get("state") == "close_failed_cleanup_unconfirmed":
                assert not close_observation["cleanup_confirmed"]
                assert not close_observation["worker_termination_confirmed"]
                break
        else:
            raise AssertionError("original close did not reach expected outcome")
        result["original_close_result"] = close_observation
        native_ack = sessions/session/"artifacts/native/close.ack.json"
        ack_bytes = native_ack.read_bytes()
        result["first_native_ack_sha256"] = hashlib.sha256(ack_bytes).hexdigest()
        ack_envelope = json.loads(ack_bytes)
        assert set(ack_envelope) == {"sha256", "payload"}
        assert ack_envelope["sha256"] == digest(ack_envelope["payload"])
        assert ack_envelope["payload"]["closed"] is (not fault)
        close_output = server.worker_reply(session, "close")
        if lost_ack:
            assert not close_output["ok"] and close_output["error"]["code"] == "INVALID_REQUEST"
        else:
            assert close_output["ok"] and close_output["result"]["closed"] is (not fault)
        transport_ack = sessions/session/"artifacts/requests"/(digest("close")+".done.json")
        transport_ack_bytes = transport_ack.read_bytes() if transport_ack.exists() else None
        assert (transport_ack_bytes is None) == lost_ack
        result["original_close_client_output"] = close_output
        assert server.raw("weight_call", {"session_id":session,"request_id":"after-close",
            "op":"probe","params":{"role":"affine","function":"transform","arguments":[1],"timeout_ms":30000}}).get("isError")
        for invalid in ({"op":"probe"}, {"op":"cleanup_status","params":{}},
                        {"op":"resume_original_close","attempt":3}):
            assert server.raw("weight_cleanup", {"session_id":session,"request_id":"invalid-route",**invalid}).get("isError")
        if fault:
            assert sum(row["active"] for row in database_state(roots).values()) == 1
            before_status = database_state(roots)
            server.stop()
            server = Mcp(binary, config_path, case, "controller3")
            status = server.cleanup_receipt(session,"observe-original-close","cleanup_status")
            assert not status["cleanup_confirmed"] and not status["closed"]
            assert not status["worker_termination_confirmed"]
            assert status["original_close_ACK_rewritten"] is False
            assert database_state(roots) == before_status
            repeated = server.cleanup_receipt(session,"observe-original-close","cleanup_status")
            assert repeated["request_job_id"] == status["request_job_id"]
            assert repeated["observation"] == status["observation"]
            result["status_observation"] = status
            resumed = server.cleanup_receipt(session,"resume-original-close","resume_original_close",1)
            assert resumed["cleanup_confirmed"] and not resumed["original_close_ACK_rewritten"]
            for _ in range(6):
                if resumed["worker_termination_confirmed"]:
                    break
                resumed = server.cleanup_receipt(session,"resume-original-close","resume_original_close",1)
            assert resumed["closed"] and resumed["worker_termination_confirmed"], resumed
            result["resume_receipt"] = resumed
        terminal = server.call("weight_status", {"session_id":session,"wait_seconds":30})
        assert terminal["state"] in {"succeeded","cancelled"}, terminal
        assert terminal.get("terminal_publication_confirmed") is True, terminal
        assert native_ack.read_bytes() == ack_bytes
        assert server.worker_reply(session, "close") == close_output
        assert (transport_ack.read_bytes() if transport_ack.exists() else None) == transport_ack_bytes
        final = database_state(roots)
        assert sum(row["active"] for row in final.values()) == 0
        assert sum(row["owned_calls"] for row in final.values()) == 3
        assert server.raw("weight_open", opened_args).get("isError")
        assert pin(config_path) == config_pin
        result.update(passed=True, actual_native_probes=3, duplicate_extra_invocations=0,
            cleanup_status_observed=fault, cleanup_status_database_unchanged=True if fault else None,
            first_native_ack_unchanged=True, original_transport_ack_unchanged=True,
            original_request_binding_preserved=True, final_store_state=final,
            worker_terminal=terminal, configuration_unchanged=True)
        return result
    finally:
        if not result["passed"] and server is not None and session is not None:
            actions = []
            for tool,args in (("weight_close",{"session_id":session}),
                ("weight_cleanup",{"session_id":session,"request_id":"qualification-final-cleanup",
                                   "op":"resume_original_close","attempt":1})):
                try:
                    actions.append({"tool":tool,"response":server.raw(tool,args)})
                except BaseException as error:
                    actions.append({"tool":tool,"error":type(error).__name__+": "+str(error)})
            result["failure_cleanup_attempts"] = actions
        (case/"CASE.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        if server is not None:
            server.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-binary", required=True)
    parser.add_argument("--hepta-source", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--sessions-parent", required=True)
    parser.add_argument("--authorized-existing-loopback", action="store_true", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    source = Path(args.hepta_source).resolve(strict=True)
    binary = Path(args.runtime_binary).resolve(strict=True)
    sessions_parent = Path(args.sessions_parent).resolve(strict=True)
    out = Path(args.output).resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    sys.path.insert(0, str(source))
    files = [Path(__file__), ROOT/"qualify_native_route.py", ROOT/"worker.py",
        ROOT/"weight_runtime/native_factory.py", ROOT/"weight_runtime/native_lifecycle.py",
        ROOT/"weight_runtime/transport.py", source/"hepta/hia_owned_leases.py", binary,
        ROOT.parents[1]/"Cargo.lock"]
    before = {str(path):pin(path) for path in files}
    result = {"schema":"hepta.native-route-mcp-qualification.v1", "passed":False, "completed":False,
        "source_pins":before, "cases":[], "full159_quality":False, "production_adoption":False,
        "installed_runtime_or_ssh_configuration_changed":False,
        "authority":"existing ROG operator SSH identity; fresh explicit private task profiles",
        "operator_process_is_not_a_path_or_network_sandbox":True,
        "detached_fallback":False, "new_keys_or_sudo_permission":False}
    started = time.monotonic()
    try:
        for label,fault,lost in (("normal",False,False),("false_ack",True,False),("lost_ack",True,True)):
            sessions = sessions_parent/(out.name+"-"+label)
            assert len(os.fsencode(sessions)) + 40 <= 103
            result["cases"].append(case_run(out/label,sessions,binary,source,fault=fault,lost_ack=lost))
        result["sources_unchanged"] = before == {str(path):pin(path) for path in files}
        result["torch_imported_in_qualifier"] = "torch" in sys.modules
        result["completed"] = True
        result["passed"] = len(result["cases"]) == 3 and result["sources_unchanged"] and "torch" not in sys.modules
    except BaseException as error:
        result["error"] = {"type":type(error).__name__, "message":str(error), "traceback":traceback.format_exc()}
    finally:
        result["wall_seconds"] = time.monotonic() - started
        (out/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"passed":result["passed"],"cases":len(result["cases"]),"error":result.get("error"),
        "wall_seconds":result["wall_seconds"],"result":pin(out/"RESULT.json")}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
