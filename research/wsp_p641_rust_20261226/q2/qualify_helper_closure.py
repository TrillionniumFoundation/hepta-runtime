"""All extracted globals plus explicit fake helper calls; zero native/Actor/SSH.

Only newly created temporary SQLite/files and in-memory fake MCP children are
used. Original reference modules are parsed; their top levels are never run.
"""
import argparse
import ast
import builtins
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import subprocess
import symtable
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch


SPECS = {
    "qualify_native_route_mcp.py": ("Mcp", "configuration"),
    "original_quality_driver.py": ("official_snapshot", "trusted_terminal",
        "observe_original_client", "cgroup", "public_cgroup", "cpu_quota"),
}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def referenced_globals(table, path=""):
    here = path + "/" + table.get_name()
    rows = [{"scope": here, "name": s.get_name()}
            for s in table.get_symbols() if s.is_referenced() and s.is_global()]
    for child in table.get_children():
        rows.extend(referenced_globals(child, here))
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert __debug__ and sys.flags.isolated and sys.flags.no_site
    sys.dont_write_bytecode = True
    args.output.mkdir(mode=0o700, exist_ok=False)
    sys.path.insert(0, str(args.payload / "worker"))
    route_file = args.payload / "rust_route.py"
    spec = importlib.util.spec_from_file_location("qualified_p641_route", route_file)
    route = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(route)
    started = time.monotonic()
    cases = []

    def case(name, function):
        function()
        cases.append({"name": name, "passed": True})

    def refuses(function, expected=AssertionError):
        try:
            function()
        except expected:
            return
        raise AssertionError("expected refusal")

    sources, definitions = {}, {}
    for filename, names in SPECS.items():
        raw = (args.payload / "source_refs" / filename).read_bytes()
        sources[filename] = pin(raw)
        nodes = [n for n in ast.parse(raw).body
                 if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in names]
        assert {n.name for n in nodes} == set(names)
        for node in nodes:
            source = ast.unparse(node)
            table = symtable.symtable(source, filename + ":" + node.name, "exec")
            refs = referenced_globals(table)
            missing = sorted({r["name"] for r in refs
                              if r["name"] not in vars(route) and not hasattr(builtins, r["name"])})
            definitions[node.name] = {"source": filename, "AST": pin(source.encode()),
                "global_references": refs, "missing": missing}
            assert not missing, (node.name, missing)
    assert len(definitions) == 8
    all_names = {r["name"] for d in definitions.values() for r in d["global_references"]}
    q1_missing = sorted(all_names - (set(vars(route)) - {"OWNERS", "LEASES", "CALLS"}) - set(dir(builtins)))
    assert q1_missing == ["CALLS", "LEASES", "OWNERS"]
    cases.append({"name": "all_eight_extracted_definitions_global_closure", "passed": True})
    cases.append({"name": "original_q1_negative_missing_three_globals", "passed": True})

    def snapshots():
        import sqlite3
        root = args.output / "sqlite"; root.mkdir()
        db = sqlite3.connect(root / "state.sqlite3")
        db.execute("CREATE TABLE leases(active INTEGER)")
        db.execute("INSERT INTO leases VALUES(0)")
        db.commit(); db.close()
        before = pin((root / "state.sqlite3").read_bytes())
        value = route.official_snapshot(root)
        assert value["active_leases"] == 0 and value["owners"] == value["owned_calls"] == value["owned_leases"] == []
        assert pin((root / "state.sqlite3").read_bytes()) == before
        db = sqlite3.connect(root / "state.sqlite3")
        db.executescript("CREATE TABLE hia_owned_lease_owners_v1(owner TEXT,state TEXT);"
            "CREATE TABLE hia_owned_leases_v1(owner TEXT,request_id TEXT,state TEXT);"
            "CREATE TABLE hia_owned_lease_calls_v1(owner TEXT,request_id TEXT,state TEXT);")
        db.execute("INSERT INTO hia_owned_lease_owners_v1 VALUES('fake','closed')")
        db.execute("INSERT INTO hia_owned_leases_v1 VALUES('fake','acquire/fake','released')")
        db.execute("INSERT INTO hia_owned_lease_calls_v1 VALUES('fake','native/fake','complete')")
        db.commit(); db.close()
        value = route.official_snapshot(root)
        assert len(value["owners"]) == len(value["owned_leases"]) == len(value["owned_calls"]) == 1
        db = sqlite3.connect(root / "state.sqlite3")
        db.execute("DROP TABLE hia_owned_leases_v1"); db.commit(); db.close()
        refuses(lambda: route.official_snapshot(root))
    case("official_snapshot_absent_complete_and_partial_tables", snapshots)

    terminal = {"terminal_publication_confirmed": True, "state": "succeeded", "output_complete": True,
                "output_durable": True, "job_id": "fake-original", "exit_code": 0}
    calls = []
    current_terminal = dict(terminal)
    class StatusOnly:
        def call(self, tool, request):
            assert tool == "weight_status"
            assert request == {"session_id": "fake-session", "request_id": "fake-request", "wait_seconds": 30}
            calls.append((tool, request))
            return dict(current_terminal)
    def terminal_cases():
        assert route.trusted_terminal(terminal)
        for field in ("terminal_publication_confirmed", "output_complete", "output_durable"):
            assert not route.trusted_terminal({**terminal, field: False})
        assert not route.trusted_terminal({**terminal, "state": "running"})
        server = StatusOnly()
        assert route.observe_original_client(server, "fake-session", "fake-request", "fake-original") == terminal
        refuses(lambda: route.observe_original_client(server, "fake-session", "fake-request", "another"))
        for modification in ({"output_durable": False}, {"timed_out": True}, {"cancelled": True}, {"exit_code": 1}):
            current_terminal.clear(); current_terminal.update(terminal | modification)
            refuses(lambda: route.observe_original_client(server, "fake-session", "fake-request"))
        current_terminal.clear(); current_terminal.update(terminal | {"state": "failed", "exit_code": 1})
        assert route.observe_original_client(server, "fake-session", "fake-request", allow_failed=True)["state"] == "failed"
        refuses(lambda: route.observe_original_client(server, "fake-session", "fake-request"))
    case("trusted_terminal_and_original_status_only_observation", terminal_cases)

    def resources():
        fake = args.output / "resource_fs"
        proc = fake / "proc/431"; proc.mkdir(parents=True)
        cg = fake / "cgroup/task"; cg.mkdir(parents=True)
        (proc / "cgroup").write_text("0::/task\n")
        (proc / "cmdline").write_bytes(b"/usr/bin/python3\0-I\0-S\0fake.py\0")
        (cg / "memory.max").write_text("1073741824\n")
        (cg / "cpu.max").write_text("100000 100000\n")
        def mapped(value):
            return fake / {"/proc": "proc", "/sys/fs/cgroup": "cgroup"}[str(value)]
        with patch.object(route, "Path", mapped), patch.object(route, "os", SimpleNamespace(
                PRIO_PROCESS=0, getpriority=lambda kind, pid: 10 if (kind, pid) == (0, 431) else None)):
            value = route.cgroup(431)
        public = route.public_cgroup(value)
        assert public["memory_max"] == "1073741824" and public["nice"] == 10
        assert public["cmdline"] == ["/usr/bin/python3", "-I", "-S", "fake.py"]
        route.cpu_quota(public, 100)
        refuses(lambda: route.cpu_quota({**public, "cpu_max": "max 100000"}, 100))
        refuses(lambda: route.cpu_quota({**public, "cpu_max": "50000 100000"}, 100))
    case("cgroup_public_projection_and_exact_cpu_quota", resources)

    def config_case():
        binary = args.output / "fake_never_executed_binary"; binary.write_bytes(b"not executable\n")
        authority = {"native_manifest": "/fake/manifest.json", "native_manifest_sha256": "1" * 64,
                     "hepta_source_sha256": "2" * 64, "native_service_roots": ["/fake/service"]}
        value = route.configuration(args.output, args.output / "sessions", binary,
            Path("/fake/source"), args.payload / "worker/worker_p641.py", authority)
        worker = value["weight_workers"]["native_fixture"]
        assert worker["native_client"]["sha256"] == pin(binary.read_bytes())["sha256"]
        assert worker["native_provider"]["service_state_roots"] == ["/fake/service"]
        assert worker["worker_package_sha256"] == route.package_identity(args.payload / "worker/worker_p641.py")["package_sha256"]
        assert value["hosts"]["qualified_loopback"]["allow_detached_fallback"] is False
    case("configuration_binds_real_package_and_fake_binary", config_case)

    fake_processes = []
    class FakeStdout:
        def __init__(self): self.lines = queue.Queue()
        def __iter__(self): return self
        def __next__(self):
            value = self.lines.get(timeout=2)
            if value is None: raise StopIteration
            return value
    class FakeStdin:
        def __init__(self, child): self.child = child
        def write(self, raw):
            request = json.loads(raw); self.child.requests.append(request)
            if "id" not in request: return len(raw)
            if request["method"] == "initialize": result = {"protocolVersion": "2026-07-28"}
            elif request["method"] == "tools/list": result = {"tools": [{"name": "weight_read"}]}
            else:
                assert request["method"] == "tools/call"
                name = request["params"]["name"]
                if name == "protocol-error":
                    self.child.stdout.lines.put(encoded({"id": request["id"], "error": {"code": -1}}))
                    return len(raw)
                if name == "weight_read":
                    reply = route.canonical({"ok": True, "result": {"fake_only": True}}) + b"\n"
                    value = {"stdout": {"bytes_hex": reply.hex()}}
                elif name == "weight_cleanup":
                    value = {"observation": {"fake_only": True}}
                else: value = {"echo": request["params"]["arguments"]}
                result = {"content": [{"type": "text", "text": json.dumps(value)}]}
            self.child.stdout.lines.put(encoded({"id": request["id"], "result": result}))
            return len(raw)
        def flush(self): pass
        def close(self): self.child.code = 0; self.child.stdout.lines.put(None)
    class FakeChild:
        def __init__(self, argv, **kw):
            self.argv = argv; self.requests = []; self.code = None
            self.stdout = FakeStdout(); self.stdin = FakeStdin(self)
            fake_processes.append(self)
        def poll(self): return self.code
        def wait(self, timeout): self.code = 0; return 0
        def terminate(self): self.code = 0; self.stdout.lines.put(None)
    def mcp_case():
        fake_module = SimpleNamespace(Popen=FakeChild, PIPE=object(), TimeoutExpired=subprocess.TimeoutExpired)
        with patch.object(route, "subprocess", fake_module):
            server = route.Mcp(Path("/FAKE/never-executed"), Path("/FAKE/config"), args.output, "fake-mcp")
            assert server.request("tools/list", {})["tools"] == [{"name": "weight_read"}]
            assert server.raw("protocol-error", {})["isError"] is True
            assert server.call("echo", {"original": True}) == {"echo": {"original": True}}
            assert server.worker_reply("fake-session", "fake-request")["result"] == {"fake_only": True}
            assert server.cleanup_receipt("fake-session", "fake-close", "close", 1)["observation"] == {"fake_only": True}
            server.stop()
            assert not server.thread.is_alive() and server.child.poll() == 0
    case("Mcp_all_nine_methods_with_in_memory_fake_child", mcp_case)
    assert len(fake_processes) == 1
    result = {"passed": True, "scope": "all extracted globals plus fake functional helpers",
        "qualification_source": pin(Path(__file__).read_bytes()), "route_source": pin(route_file.read_bytes()),
        "reference_sources": sources, "definitions": definitions, "original_q1_missing_globals": q1_missing,
        "cases": cases, "case_count": len(cases), "fake_subprocess_objects": len(fake_processes),
        "fake_MCP_requests": len(fake_processes[0].requests), "fake_status_only_calls": len(calls),
        "real_subprocesses": 0, "SSH_calls": 0, "Core_calls": 0, "native_calls": 0,
        "new_Actor_calls": 0, "new_quality_evaluations": 0, "old_files_modified": False,
        "wall_seconds": time.monotonic() - started}
    (args.output / "RESULT.json").write_bytes(encoded(result))
    print(json.dumps({k: v for k, v in result.items() if k != "definitions"}, sort_keys=True))


if __name__ == "__main__":
    main()
