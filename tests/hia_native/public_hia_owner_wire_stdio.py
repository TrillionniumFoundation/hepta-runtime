#!/usr/bin/env python3
"""Compare the real public HIA wire domain with the fixed whole Rust runtime.

All complete input streams and both complete outputs are retained. The original
16 MiB public framing domain and original 8 MiB HIA admission domain are tested
separately from the existing 128 MiB canonical Value component and 512 KiB Worker
wire domains. The Worker here is deliberately unavailable; no business-success
claim is made by schema or framing rejection.
"""
from __future__ import annotations
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

sys.dont_write_bytecode = True
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
COMPACT = lambda value: json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()
REFERENCE = {"bytes": 24685136, "sha256": "beb253af13ab729bd8c25c96f2d4b80a2c931c905ad33559ef8997f4cabf43c7"}
ORIGINAL_CONTROLLER = "97386dfff81944d0d9787c770833efb4fdc0ad5f78f29112b1f2fd269057375e"
TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
         "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback")


def require(value, message):
    if not value:
        raise AssertionError(message)


def request(arguments, name="hia_describe", modern=False, caps=None, notification=False):
    ident = b"" if notification else b',"id":"case"'
    meta = b""
    if modern:
        meta = b',"_meta":' + COMPACT({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": caps or {}})
    return (b'{"jsonrpc":"2.0"' + ident + b',"method":"tools/call","params":{"name":' +
            COMPACT(name) + b',"arguments":' + arguments + meta + b"}}")


def arguments_of_size(size, forbidden=False):
    prefix = b'{"section":"manifest","x":"' if forbidden else b'{"x":"'
    suffix = b'"}'
    require(size >= len(prefix) + len(suffix), "Requested argument fixture is too short.")
    raw = prefix + b"a" * (size - len(prefix) - len(suffix)) + suffix
    require(len(raw) == size, "Complete canonical argument size differs.")
    return raw


def cases():
    tiny = request(b"{}")
    yield {"name": "small-missing-section", "line": tiny, "argument_bytes": 2}
    for size in ((8 << 20) - 1, 8 << 20, (8 << 20) + 1,
                 (16 << 20) - 1, 16 << 20, (16 << 20) + 1):
        yield {"name": "raw-padding-" + str(size), "line": b" " * (size - len(tiny)) + tiny,
               "argument_bytes": 2}
    for size in (1048576, (8 << 20) - 512, (8 << 20) + 1, (16 << 20) - 512,
                 (16 << 20) + 1, (32 << 20) + 1, 134217696):
        raw = arguments_of_size(size)
        yield {"name": "canonical-arguments-" + str(size), "line": request(raw), "argument_bytes": size}
    for size in ((8 << 20) - 512, (8 << 20) + 1):
        raw = arguments_of_size(size, True)
        yield {"name": "canonical-forbidden-field-" + str(size), "line": request(raw), "argument_bytes": size}
    for size in ((8 << 20) - 257, (8 << 20) - 1, 8 << 20, (8 << 20) + 1):
        overhead = len(request(b"{}")) - 2
        raw = arguments_of_size(size - overhead)
        line = request(raw)
        require(len(line) == size, "Exact original whole-line boundary differs.")
        yield {"name": "raw-canonical-exact-" + str(size), "line": line, "argument_bytes": len(raw)}
    for name in TOOLS:
        line = request(b"{}", name)
        line = b" " * ((8 << 20) + 1 - len(line)) + line
        yield {"name": "all-hia-over-wire-" + name, "line": line, "argument_bytes": 2}
    for modern in (False, True):
        for present in (False, True):
            caps = {"experimental": {"wire_identity": {"marker": "retained"}}} if present else {}
            for size in (8 << 20, (8 << 20) + 1):
                overhead = len(request(b"{}", modern=modern, caps=caps)) - 2
                raw = arguments_of_size(size - overhead)
                line = request(raw, modern=modern, caps=caps)
                require(len(line) == size, "Capability/modern original line boundary differs.")
                yield {"name": "policy-" + str(int(modern)) + "-caps-" + str(int(present)) + "-" + str(size),
                       "line": line, "argument_bytes": len(raw), "caps": caps, "modern": modern}
    for name in TOOLS:
        raw = b'{"unexpected_fixture_field":[]}'
        yield {"name": "all-hia-modern-empty-capabilities-" + name,
               "line": request(raw, name, modern=True, caps={}), "argument_bytes": len(raw),
               "caps": {}, "modern": True}
    for size in (8 << 20, (8 << 20) + 1, (16 << 20) + 1):
        line = request(b"{}", notification=True)
        yield {"name": "notification-padding-" + str(size),
               "line": b" " * (size - len(line)) + line, "argument_bytes": 2, "notification": True}
    line = request(b"{}", "unregistered_tool")
    yield {"name": "retained-unknown-tool-mode-domain",
           "line": b" " * ((8 << 20) + 1 - len(line)) + line,
           "argument_bytes": 2, "different_unknown_modes": True}


def write(path, value):
    with path.open("xb") as stream:
        stream.write(ENCODE(value))


def run_one(argv, raw, folder, env, trace):
    actual = argv
    if trace:
        actual = ["/usr/bin/strace", "-ff", "-qq", "-yy", "-s", "1024",
                  "-e", "trace=execve,execveat,wait4,clone,fork,vfork,exit,exit_group,flock",
                  "-o", str(folder / "native.trace"), *argv]
    write(folder / "command.json", {"argv": actual, "env": {"PATH": env["PATH"], "RUST_LOG": "warn"}})
    started = time.monotonic()
    process = subprocess.Popen(actual, cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=env, start_new_session=True)
    try:
        stdout, stderr = process.communicate(raw, timeout=90)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate(timeout=10)
        (folder / "stdout").write_bytes(stdout);(folder / "stderr").write_bytes(stderr)
        write(folder / "timeout.json", {"seconds": time.monotonic() - started, "timeout_seconds": 90})
        raise
    (folder / "stdout").write_bytes(stdout);(folder / "stderr").write_bytes(stderr)
    values = [json.loads(line) for line in stdout.splitlines() if line]
    require(process.returncode == 0, ("Actual public process failed", process.returncode, stderr))
    require(all(type(value) is dict and value.get("jsonrpc") == "2.0" for value in values),
            "Actual public complete JSON-RPC envelope differs.")
    ids = [value.get("id") for value in values]
    require(len(ids) == len(set(ids)) and set(ids) <= {"init", "case", "ping"} and "init" in ids and "ping" in ids,
            ("A complete response was missing, duplicated or foreign", values))
    by_id = {value["id"]: value for value in values}
    initialized = by_id["init"]
    require(set(initialized) == {"jsonrpc", "id", "result"} and
            initialized["result"].get("protocolVersion") == "2025-11-25" and
            type(initialized["result"].get("capabilities")) is dict,
            ("Original complete initialize was not successful", initialized))
    require(by_id["ping"] == {"jsonrpc": "2.0", "id": "ping", "result": {}},
            "A request after the tested whole line did not recover.")
    executions, traces = [], {}
    if trace:
        require(stderr == b"", "Native public stdio wrote diagnostics.")
        for path in sorted(folder.glob("native.trace.*")):
            content = path.read_bytes();traces[path.name] = PIN(content)
            for line in content.decode().splitlines():
                if ("execve(" in line or "execveat(" in line) and re.search(r"= 0$", line):
                    require(not re.search(r'"[^"]*(?:python[0-9.]*|/bash|/sh|/env)"', line),
                            "Python or shell fallback executed.")
                    executions.append(line)
        require(any('execve("' + argv[0] + '"' in line for line in executions),
                "The exact public executable was not actually observed.")
    return {"returncode": process.returncode, "seconds": time.monotonic() - started,
            "messages": values, "stdout": PIN(stdout), "stderr": PIN(stderr),
            "case": by_id.get("case"), "native_executions": executions, "traces": traces}


def locks_released(state):
    for name in ("controller.owner.lock", "controller.lock"):
        path = state / name
        require(path.exists(), "The actual installed configuration lock was absent.")
        fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "public-manifest", "reference", "reference-controller",
                 "reference-configuration", "controller", "configuration", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(root / "scripts"))
    import public_hia_owner_build as builder
    manifest_raw = args.public_manifest.read_bytes();manifest = json.loads(manifest_raw)
    require(manifest["schema"] == "hepta.runtime.public-hia-owner-build.v1" and manifest["status"] == "PASS",
            "Complete public build is not qualified.")
    binding = builder.source_check(root)
    require(manifest["source_binding"] == binding, "The complete public source closure differs.")
    binary = args.public_manifest.parent / manifest["elf"]
    require(PIN(binary.read_bytes()) == {"bytes": manifest["elf_bytes"], "sha256": manifest["elf_sha256"]},
            "The complete public executable differs.")
    service, service_binding = builder.checked_service(root, Path(manifest["service"]["manifest"]),
                                                       manifest["service"]["sha256"])
    require(service_binding == manifest["service"], "The complete native service source construction differs.")
    require(PIN(args.reference.read_bytes()) == REFERENCE, "The fixed whole Rust runtime differs.")
    require(PIN(args.reference_controller.read_bytes())["sha256"] == ORIGINAL_CONTROLLER,
            "The exact natural original-catalog controller differs.")
    old_config = json.loads(args.reference_configuration.read_bytes())
    new_config = json.loads(args.configuration.read_bytes())
    bound = {str(path): PIN(path.read_bytes()) for path in
             (Path(__file__), args.reference, args.reference_controller, args.reference_configuration,
              args.controller, args.configuration, args.public_manifest, binary)}
    report = {"schema": "hepta.runtime.public-hia-original-wide-stdio.v1", "status": "STARTED",
              "bound_complete_inputs": bound, "cases": [], "source_binding": binding}
    try:
        for index, case in enumerate(cases()):
            folder = args.output / str(index).zfill(3);folder.mkdir()
            caps = case.get("caps", {})
            initialize = COMPACT({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": caps,
                "clientInfo": {"name": "native-public-original-wire", "version": "1"}}}) + b"\n"
            ready = b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
            ping = b'{"jsonrpc":"2.0","id":"ping","method":"ping"}\n'
            raw = initialize + ready + case["line"] + b"\n" + ping
            (folder / "input.bin").write_bytes(raw)
            row = {key: value for key, value in case.items() if key != "line"}
            row.update(index=index, input=PIN(raw), raw_request_bytes=len(case["line"]), timeout_seconds=90)
            for side, executable, template, controller in (
                    ("reference", args.reference, old_config, args.reference_controller),
                    ("native", binary, new_config, args.controller)):
                target = folder / side;target.mkdir()
                config = json.loads(json.dumps(template))
                config["state_dir"] = str(target / "state")
                config["controller_workspace_roots"] = [str(args.output.resolve())]
                config_path = target / "runtime-config.json"
                config_path.write_bytes(COMPACT(config));config_path.chmod(0o600)
                digest = PIN(controller.read_bytes())["sha256"]
                argv = ([str(executable), "mcp", "--path", str(args.output.resolve()), "--runtime-config",
                         str(config_path), "--hia-controller-manifest", str(controller), "--hia-controller-sha256", digest]
                        if side == "reference" else
                        [str(executable), "--config", str(config_path), "--hia-controller", str(controller),
                         "--hia-controller-sha256", digest])
                env = {key: value for key, value in os.environ.items()
                       if not key.startswith(("HEPTA_HIA_", "HIA_LOCAL_MCP_", "HIA_TRANSPORT_", "HEPTA_EFFECT_OWNER_"))}
                env.update(PATH="/usr/bin" if side == "reference" else "", RUST_LOG="warn")
                row[side] = run_one(argv, raw, target, env, side == "native")
                locks_released(Path(config["state_dir"]))
            if case.get("different_unknown_modes"):
                require(row["reference"]["case"] == {"jsonrpc": "2.0", "id": "case",
                        "error": {"code": -32602, "message": "tool not found in this runtime mode"}} and
                        row["native"]["case"] == {"jsonrpc": "2.0", "id": "case",
                        "error": {"code": -32602, "message": "Unknown tool"}},
                        "The retained two explicitly different unknown-tool mode domains changed.")
                row["comparison_scope"] = "both complete original mode-specific unknown-tool errors"
            else:
                require(row["reference"]["case"] == row["native"]["case"],
                        ("Whole public response differs from the original runtime", case["name"],
                         row["reference"]["case"], row["native"]["case"]))
                row["comparison_scope"] = "complete correlated original HIA response or original framed-line discard"
            row["passed"] = True;report["cases"].append(row)
            write(folder / "result.json", row)
            print(json.dumps({"index": index, "name": case["name"], "passed": True,
                              "raw_request_bytes": row["raw_request_bytes"],
                              "native_seconds": row["native"]["seconds"]}), flush=True)
        require(len(report["cases"]) == 54, "The full original boundary and 11-tool domain was not executed.")
        for path, expected in bound.items():
            require(PIN(Path(path).read_bytes()) == expected, "A complete admitted test input changed.")
        require(builder.source_check(root) == binding, "The public source domain changed during execution.")
        report.update(status="ACTUAL_PUBLIC_ORIGINAL_HIA_WIRE_PASS", all_hia_names=list(TOOLS),
                      original_stream_timeout_seconds=90, canonical_value_component_upper_bound=134217696,
                      public_line_limit=16777216, hia_raw_request_limit=8388608,
                      worker_serialized_bound_not_substituted=True, same_session_recovery=True,
                      complete_initialize_observed=True, all_original_configuration_locks_released=True,
                      actual_worker_qualified=False)
        write(args.output / "report.json", report)
        print(json.dumps({"status": report["status"], "cases": len(report["cases"])}), flush=True)
    except BaseException as error:
        report.update(status="FAILED", error=repr(error))
        if "row" in locals():
            report["failed_case"] = row
        write(args.output / "failure.json", report)
        raise


if __name__ == "__main__":
    main()
