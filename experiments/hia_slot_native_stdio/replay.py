# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the isolated Rust stdio server and test it as an external MCP client."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
TOOL = "hia_slot_status"
CLIENT_ENV = {"PATH": ""}
PINS = {
    "Cargo.lock": "d3cda2ac15280c6c5dc864dee1a2eb8481ccbca790d71c54d7ed698c12e79050",
    "src/mcp/hia_contract.rs": "2a34ecb4bff4395baf149424ea691934b40bb753a35036c14c8680e85c1b85d6",
    "src/utils/line_hash.rs": "904bc9a70e1ade3802213cd067ab7b75bce4dd075e4ab4965f32e9964293ba57",
    "src/utils/truncation.rs": "3967bee0b0a897d470737c64dd735ee8f206c00d87f3778dee212f326334283e",
    "experiments/hia_slot_native_query/author.py":
        "4132ef40712482007e7b2d1d72d60559c668a0ea71ea436760dec79a2ebf20ef",
    "experiments/hia_slot_native_query/replay.py":
        "832beae4f134a92c6b4c58445751f11b9a91231db37d0184e5a57f192a68b50c",
    "experiments/hia_slot_native_query/observed.json":
        "1688710f068798a66ee00fbeef60bdf4cd22e08f06cfad6892f2a7beee09f843",
}
CLIENT_PIN = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def identity(path):
    return digest(path.read_bytes())


def dependencies(runtime, deps):
    # Reuse Cargo's locked default build. A proc-macro host build can also
    # supply a different serde_json without Runtime's float/raw features.
    packages = tomllib.loads((runtime / "Cargo.lock").read_text())["package"]
    for name in ("anyhow", "regex", "rmcp", "serde_json", "sha2", "tokio"):
        version, = [entry["version"] for entry in packages if entry["name"] == name]
        found = []
        for path in deps.glob(f"lib{name}-*.rlib"):
            unit = path.stem[3:]
            if f"/{name}-{version}/src/lib.rs" not in (deps / (unit + ".d")).read_text():
                continue
            record = deps.parent / ".fingerprint" / unit / f"lib-{name}.json"
            features = json.loads(json.loads(record.read_text())["features"])
            if name == "serde_json" and not {"raw_value", "float_roundtrip"} <= set(features):
                continue
            found.append(path)
        require(len(found) == 1, f"need one locked {name} rlib in a clean Runtime target")
        yield "--extern"
        yield f"{name}={found[0]}"


def build(hepta, runtime, commands, deps, work):
    for name, expected in PINS.items():
        require(identity(runtime / name) == expected, "source changed: " + name)
    require(identity(hepta / "tools/hia_agent_native_transport.py") == CLIENT_PIN, "client differs")
    query = runtime / "experiments/hia_slot_native_query"
    expected = json.loads((query / "observed.json").read_bytes())
    require(identity(query / "query.c") == expected["driver_sha256"], "query driver differs")
    require(identity(query / "frame.hepta") == expected["products"]["frame"]["source_sha256"],
            "frame differs")
    native = work / "native"
    actual = json.loads(subprocess.check_output([
        sys.executable, "-IB", query / "replay.py", "--hepta-root", hepta,
        "--runtime-root", runtime, "--commands", commands, "--work", native,
    ], timeout=180))
    # Only the final C link digest is toolchain-specific.
    expected["executable_sha256"] = identity(native / "slot-query")
    require(actual == expected, "native query evidence differs")
    run = work / "session"
    run.mkdir()
    for name, source, mode in [("slot-query", native / "slot-query", 0o500),
                               ("state.sqlite3", native / "fixture/state.sqlite3", 0o400)]:
        shutil.copyfile(source, run / name)
        (run / name).chmod(mode)
        require(identity(source) == identity(run / name), "copy mismatch")
    (work / "runtime").symlink_to(runtime, target_is_directory=True)
    shutil.copyfile(HERE / "server.rs", work / "server.rs")
    rustc = subprocess.check_output(["rustc", "-V"], text=True).strip()
    require(rustc.startswith("rustc 1.95.0 "), "use the Runtime compiler")
    subprocess.run([
        "rustc", "--edition=2021", "-Dwarnings", "-Cstrip=symbols", "-L", f"dependency={deps}",
        *dependencies(runtime, deps), "-o", run / "server", "server.rs",
    ], cwd=work, env={"PATH": os.environ["PATH"], "QUERY_SHA256": actual["executable_sha256"],
                      "DATABASE_SHA256": identity(run / "state.sqlite3")}, timeout=180, check=True)
    (run / "server").chmod(0o500)
    (work / "runtime").unlink()
    return actual, run, rustc


def inventory(run):
    return {p.name: (identity(p), p.stat().st_mode, p.stat().st_mtime_ns) for p in run.iterdir()}


def arguments(slot, catalog):
    return {"catalog_sha256": catalog, "target_slot": slot, "request_key": "local-" + slot}


def session(run, proof, tools):
    from tools.hia_agent_native_transport import MCPStdio, QualificationFailure, json_bytes

    validator = Draft202012Validator(tools[-1]["outputSchema"])
    catalog = proof["catalog_sha256"]
    checks, failures = {}, {}
    with MCPStdio(["./server"], cwd=run, env=CLIENT_ENV, timeout=10) as client:
        info = client.initialized
        require(info["protocolVersion"] == "2025-03-26" and info["capabilities"] == {"tools": {}}
                and catalog in info["instructions"], "bad initialization")
        require(client.list_tools() == [tools[-1]], "tool advertisement differs")

        def call(args, error=None):
            value = client.call(TOOL, args)
            validator.validate(value)
            record = client.protocol_records[-1]
            reply = record["response"]
            require(reply["jsonrpc"] == "2.0" and reply["id"] == record["request"]["id"],
                    "wrong JSON-RPC correlation")
            result = reply["result"]
            require(result["structuredContent"] == value and result["isError"] is bool(error)
                    and result["content"] == [{"type": "text", "text": json_bytes(value).decode()}],
                    "typed and text results differ")
            if error:
                require(value["status"] == "rejected" and value["error"]["code"] == error
                        and "result" not in value, "wrong rejection")
            else:
                require(value["status"] == "completed"
                        and value["result"]["request_key"] == args["request_key"]
                        and value["result"]["target_slot"] == args["target_slot"], "slot mismatch")
            return json_bytes(value)

        def invalid(label, params, code):
            try:
                client.rpc("tools/call", params)
            except QualificationFailure:
                record = client.protocol_records[-1]
                reply = record["response"]
                require(reply["id"] == record["request"]["id"] and reply["error"]["code"] == code
                        and "result" not in reply, "bad protocol rejection: " + label)
                failures[label] = code
            else:
                raise ValueError("unexpected admission: " + label)

        for slot, row in proof["native_matches_reference"].items():
            value = call(arguments(slot, catalog))
            require(digest(value) == row["envelope_sha256"], "reference differs for " + slot)
            checks[slot] = digest(value)
        good = arguments("leased", catalog)
        require(call(good) == (run.parent / "native/reference.json").read_bytes(), "replay differs")
        call({**good, "target_slot": "absent"}, "E_HIA_REQUEST_CONFLICT")
        for name in [t["name"] for t in tools[:-1]] + ["shell", "effective_config", "unknown"]:
            invalid(name, {"name": name, "arguments": good}, -32601)
        for label, args in {
            "extra_field": {**good, "execute": True},
            "missing_key": {k: v for k, v in good.items() if k != "request_key"},
            "wrong_type": {**good, "target_slot": 3},
            "over_limit": {**good, "request_key": "a" * 193},
            "wrong_catalog": {**good, "catalog_sha256": "f" * 64},
            "obsolete_catalog": {**good, "catalog_sha256":
                "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"},
        }.items():
            invalid(label, {"name": TOOL, "arguments": args}, -32602)
        for slot in ("generation", "epoch", "missing", "artifact"):
            call(arguments(slot, catalog), "E_OFFLINE_SLOT_REFUSED")
        for i in range(8):
            call({**good, "request_key": f"fresh-{i}"})
        call({**good, "request_key": "over-limit"}, "E_OFFLINE_LIMIT")
        require(digest(call(good)) == checks["leased"], "slot lost after capacity refusal")
        require(not client.stderr(), "unexpected diagnostics")
    require(client.process.returncode == 0, "unclean EOF")
    return {"protocol": info["protocolVersion"], "catalog_entry_equal": True,
            "reference_envelopes_sha256": checks, "rpc_refusals": failures,
            "native_refusals": ["generation", "epoch", "missing", "artifact"],
            "replay_and_conflict": True, "capacity_checked": 16, "clean_eof": True}


def lifecycle(run):
    """Use raw pipes to test messages outside the qualification client API."""
    request = json.loads((run.parent / "native/request.json").read_bytes())
    reference = json.loads((run.parent / "native/reference.json").read_bytes())
    init = {"protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "slot-stdio-test", "version": "1"}}
    child = subprocess.Popen(["./server"], cwd=run, env=CLIENT_ENV, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)

    def rpc(key, method, params, error=None):
        msg = {"jsonrpc": "2.0", "id": key, "method": method, "params": params}
        child.stdin.write(json.dumps(msg).encode() + b"\n")
        line, deadline = b"", time.monotonic() + 10
        while b"\n" not in line:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([child.stdout], [], [], remaining)[0], "stdio timeout")
            chunk = os.read(child.stdout.fileno(), 65536)
            require(chunk and len(line) + len(chunk) <= 65536, "missing or oversized response")
            line += chunk
        reply = json.loads(line)
        require(reply["jsonrpc"] == "2.0" and reply["id"] == key, "ID mismatch")
        if error is not None:
            require(reply["error"]["code"] == error and "result" not in reply, "wrong lifecycle error")
        else:
            return reply["result"]

    try:
        rpc(1, "tools/call", request["params"], -32602)
        require(rpc(2, "initialize", init)["protocolVersion"] == init["protocolVersion"], "protocol")
        rpc(3, "tools/call", request["params"], -32600)
        child.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}\n')
        rpc(4, "initialize", init, -32600)
        rpc(5, "tools/list", {"cursor": "unsupported"}, -32602)
        # rmcp discards syntax errors and oversized lines. A good call must still work.
        child.stdin.write(b'{"jsonrpc":\n' + b' ' * 4097 + json.dumps(request).encode() + b'\n')
        result = rpc("slot-string-id", "tools/call", request["params"])
        require(result["structuredContent"] == reference and not result["isError"], "lost correlation")
        child.stdin.close()
        require(child.wait(timeout=10) == 0 and not child.stdout.read() and not child.stderr.read(),
                "unexpected traffic or unclean exit")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    return {"protocol": init["protocolVersion"], "string_id_and_recovery": True,
            "before_initialize": -32602, "before_notification": -32600,
            "duplicate_initialize": -32600, "unknown_cursor": -32602}


def isolation(run, catalog):
    """Withhold the query in a separate disposable copy between client calls."""
    from tools.hia_agent_native_transport import MCPStdio, QualificationFailure

    with tempfile.TemporaryDirectory(dir=run.parent) as tmp:
        copy = Path(tmp)
        for path in run.iterdir():
            shutil.copy2(path, copy / path.name)
        with MCPStdio(["./server"], cwd=copy, env=CLIENT_ENV, timeout=10) as client:
            init = json.dumps(client.protocol_records[0]["request"]).encode() + b"\n"
            args = arguments("leased", catalog)
            initial = client.call(TOOL, args)
            require(initial["status"] == "completed", "initial observation missing")
            binary = copy / "slot-query"
            held = binary.rename(copy / "held")
            require(client.call(TOOL, args) == initial, "session replay reran the query")
            fresh = arguments("zero", catalog)
            try:
                client.rpc("tools/call", {"name": TOOL, "arguments": fresh})
            except QualificationFailure:
                reply = client.protocol_records[-1]["response"]
                require(reply["error"]["code"] == -32603 and "result" not in reply, "unexpected failure")
            else:
                raise ValueError("query completed without the native executable")
            held.rename(binary)
            require(client.call(TOOL, fresh)["status"] == "completed", "query did not recover")
        require(client.process.returncode == 0, "unclean isolated session EOF")

        def refuses_start(*args):
            result = subprocess.run(["./server", *args], env=CLIENT_ENV, input=init, cwd=copy,
                                    capture_output=True, timeout=10)
            require(result.returncode == 1 and not result.stdout, "unexpected startup behavior")

        refuses_start("extra-argument")
        sidecar = copy / "state.sqlite3-wal"
        sidecar.touch()
        refuses_start()
        sidecar.unlink()
        database = copy / "state.sqlite3"
        database.unlink()
        database.touch(mode=0o400)
        refuses_start()
    return {"replayed_without_query": True, "fresh_without_query": -32603,
            "restored_query": True, "startup_refused": ["argument", "wal", "wrong_database"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta-root", "runtime-root", "commands", "deps", "work"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    roots = [p.resolve(strict=True) for p in (args.hepta_root, args.runtime_root, args.commands, args.deps)]
    hepta, runtime, _, _ = roots
    work = args.work.resolve()
    require(not any(p in work.parents for p in [*roots, HERE]), "use a private scratch directory")
    os.umask(0o077)
    work.mkdir(mode=0o700)
    native, run, rustc = build(*roots, work)
    sys.path.insert(0, str(hepta))
    catalog = (runtime / "src/mcp/hia_tool_catalog.json").read_bytes()
    require(digest(catalog) == native["catalog_sha256"], "catalog mismatch")
    before = inventory(run)
    run.chmod(0o500)
    try:
        observation = session(run, native, json.loads(catalog)["tools"])
        raw = lifecycle(run)
        isolated = isolation(run, native["catalog_sha256"])
        require(inventory(run) == before, "session files changed")
    finally:
        run.chmod(0o700)
    print(json.dumps({"schema": "hepta.slot.native-stdio.v1", "scope": "offline_fixture_only",
        "rustc": rustc, "rmcp": "3.9.0", "catalog_sha256": native["catalog_sha256"],
        "server_source_sha256": identity(HERE / "server.rs"),
        "contract_sha256": PINS["src/mcp/hia_contract.rs"],
        "query_sha256": native["executable_sha256"], "session_files_unchanged": True,
        "hia_client": observation, "raw_pipes": raw, "isolated_copy": isolated,
        "registered_in_production": False,
        "durable_journal": False}, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
