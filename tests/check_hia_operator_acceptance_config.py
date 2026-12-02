#!/usr/bin/env python3
"""Exercise the actual Runtime validator on both native acceptance host policies.

Only the unbound pre-install Worker placeholder is omitted in this narrow
configuration control. Native installation and the real Worker remain the
separate mandatory consumers; this gate makes no Worker qualification claim.
"""
from __future__ import annotations

import argparse
import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time
import traceback
import types


def admission_module(root):
    path = root / ".github/scripts/hia_current_native_ci.py"
    spec = importlib.util.spec_from_file_location("hia_current_native_ci_operator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HOST = "public_native"
CONSTRUCTORS = {"tests/hia_installed_public_jobs_integration.py": "base_config",
                "tests/hia_current_native_acceptance.py": "base"}


def extract_configuration(raw, variable, private, source, output):
    tree = ast.parse(raw)
    matches = [node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == variable for target in node.targets)
               and isinstance(node.value, ast.Dict)
               and {"hosts", "hia_worker"} <= {item.value for item in node.value.keys if isinstance(item, ast.Constant)}]
    if len(matches) != 1:
        raise ValueError("native acceptance constructor is missing or ambiguous")
    allowed = (ast.Dict, ast.List, ast.Constant, ast.Name, ast.Load, ast.BinOp, ast.Div,
               ast.Mult, ast.Call, ast.Attribute)
    for node in ast.walk(matches[0]):
        if not isinstance(node, allowed):
            raise ValueError("unexpected executable expression in acceptance configuration")
        if isinstance(node, ast.Call) and (not isinstance(node.func, ast.Name) or node.func.id != "str"
                                         or len(node.args) != 1 or node.keywords):
            raise ValueError("configuration contains an unexpected function call")
        if isinstance(node, ast.Attribute) and (not isinstance(node.value, ast.Name)
                                                or node.value.id != "args" or node.attr != "hepta"):
            raise ValueError("configuration contains an unexpected attribute access")
    context = {"__builtins__": {}, "str": str, "private": private, "source": source,
               "args": types.SimpleNamespace(hepta=source), "output": output, "HOST": HOST,
               "target": "qualification@127.0.0.1", "installation": private / "native-installation",
               "inputs": private / "inputs"}
    value = eval(compile(ast.Expression(matches[0]), "<actual-native-config-constructor>", "eval"), context)
    # That placeholder is bound by the actual native installer later; it is not
    # a valid standalone Worker configuration and is never claimed as one here.
    placeholder = value.pop("hia_worker")
    if placeholder["timeout_seconds"] != 120 or value["hosts"][HOST]["allowed_cwd_prefixes"] != []:
        raise ValueError("original Worker timeout or corrected operator policy differs")
    return value, placeholder


class Exchange:
    def __init__(self, process, started_ns, seconds=15):
        self.process = process
        self.deadline = started_ns + seconds * 1_000_000_000
        self.stdout, self.stderr, self.buffered = bytearray(), bytearray(), bytearray()
        self.eof = set()
        self.selector = selectors.DefaultSelector()
        for name in ("stdin", "stdout", "stderr"):
            os.set_blocking(getattr(process, name).fileno(), False)
        for name in ("stdout", "stderr"):
            self.selector.register(getattr(process, name), selectors.EVENT_READ, name)

    def remaining(self):
        remaining = (self.deadline - time.monotonic_ns()) / 1_000_000_000
        if remaining <= 0:
            raise TimeoutError("actual Runtime configuration control exceeded 15 seconds")
        return remaining

    def pump(self):
        events = self.selector.select(self.remaining())
        self.remaining()
        writable = False
        for key, _ in events:
            if key.data == "stdin":
                writable = True
                continue
            data = os.read(key.fileobj.fileno(), 65536)
            if not data:
                self.eof.add(key.data)
                self.selector.unregister(key.fileobj)
                continue
            stream = getattr(self, key.data)
            stream.extend(data)
            if len(stream) > 1 << 20:
                raise ValueError("actual Runtime stream exceeded complete capture bound")
            if key.data == "stdout":
                self.buffered.extend(data)
        return writable

    def send(self, value):
        raw = (json.dumps(value, separators=(",", ":")) + "\n").encode()
        self.selector.register(self.process.stdin, selectors.EVENT_WRITE, "stdin")
        try:
            offset = 0
            while offset < len(raw):
                if self.pump():
                    try:
                        offset += os.write(self.process.stdin.fileno(), raw[offset:])
                    except BlockingIOError:
                        pass
            self.remaining()
        finally:
            self.selector.unregister(self.process.stdin)

    def receive(self, identifier, decoder):
        while True:
            self.remaining()
            if b"\n" in self.buffered:
                line, _, remaining = self.buffered.partition(b"\n")
                self.buffered[:] = remaining
                value = decoder(line)
                if type(value) is not dict or value.get("jsonrpc") != "2.0" or type(value.get("id")) is not int or value["id"] != identifier:
                    raise ValueError("Runtime returned an extra or mismatched configuration response")
                self.remaining()
                return value
            if "stdout" in self.eof:
                raise ValueError("Runtime closed stdout before its complete response")
            self.pump()

    def finish(self):
        self.process.stdin.close()
        while self.eof != {"stdout", "stderr"}:
            self.pump()
        code = self.process.wait(timeout=self.remaining())
        self.remaining()
        return code


def observation(binary, config, directory, positive, ci):
    directory.mkdir(mode=0o700)
    config_path = directory / "runtime-config.json"
    config_pin = ci.save(config_path, config)
    row = {"case": "corrected_operator" if positive else "original_nonempty_cwd_refused",
           "status": "HOLD", "config": config_pin, "deadline_seconds": 15, "cleanup_signals": []}
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("HEPTA_", "HIA_")) and key not in {"PYTHONPATH", "PYTHONHOME"}}
    environment["RUST_LOG"] = "off"
    process = exchange = handle = None
    started = time.monotonic_ns()
    try:
        process = subprocess.Popen([str(binary), "mcp", "--path", str(directory), "--runtime-config", str(config_path)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   cwd=directory, env=environment, start_new_session=True)
        handle = os.pidfd_open(process.pid)
        row["pid"] = process.pid
        exchange = Exchange(process, started)
        if positive:
            exchange.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "actual-native-operator-config-control", "version": "1"}}})
            initialized = exchange.receive(1, ci.strict_json)
            ci.require(type(initialized.get("result")) is dict and "error" not in initialized,
                       "actual Runtime did not accept corrected operator configuration")
            exchange.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            exchange.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "effective_config", "arguments": {}}})
            response = exchange.receive(2, ci.strict_json)
            result = response.get("result")
            ci.require(type(result) is dict and result.get("isError") is not True and "error" not in response,
                       "actual effective_config did not accept the selected operator policy")
            bodies = [ci.strict_json(item["text"]) for item in result.get("content", [])
                      if item.get("type") == "text"]
            ci.require(len(bodies) == 1 and bodies[0].get("schema") == "hepta-effective-config-v1",
                       "actual effective_config omitted its complete capability body")
            hosts = bodies[0].get("hosts")
            ci.require(type(hosts) is list and len(hosts) == 1 and hosts[0]["alias"] == HOST
                       and hosts[0]["execution_mode"] == "operator" and hosts[0]["platform"] == "linux",
                       "actual Runtime selected another host policy")
            host = config["hosts"][HOST]
            ci.require(hosts[0]["file_api"]["read_root_count"] == len(host["allowed_read_path_prefixes"])
                       and hosts[0]["file_api"]["write_root_count"] == len(host["allowed_write_path_prefixes"])
                       and hosts[0]["permissions"]["allow_execute"] is True
                       and hosts[0]["permissions"]["allow_write"] is True
                       and hosts[0]["permissions"]["allow_detached_fallback"] is False,
                       "corrected operator configuration lost the original authority")
            row["effective_config"] = bodies[0]
        code = exchange.finish()
        row["returncode"] = code
        if positive:
            ci.require(code == 0 and not exchange.buffered and len(exchange.stdout.splitlines()) == 2,
                       "corrected Runtime emitted extra frames or did not close cleanly")
        else:
            ci.require(code != 0 and not exchange.stdout
                       and ("operator host `" + HOST + "` cannot claim command/path sandboxing").encode() in exchange.stderr,
                       "actual Runtime did not retain the original invalid-operator refusal")
        row["status"] = "PASS"
    except BaseException as error:
        row["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        if process is not None and process.poll() is None and handle is not None:
            try:
                signal.pidfd_send_signal(handle, signal.SIGTERM)
                row["cleanup_signals"].append("SIGTERM_held_child_pidfd")
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    signal.pidfd_send_signal(handle, signal.SIGKILL)
                    row["cleanup_signals"].append("SIGKILL_held_child_pidfd")
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    row["cleanup_unknown"] = True
                except ProcessLookupError:
                    process.wait(timeout=3)
            except ProcessLookupError:
                process.wait(timeout=3)
            except BaseException as error:
                row["cleanup_error"] = repr(error)
                row["status"] = "HOLD"
        if handle is not None:
            os.close(handle)
        if exchange is not None:
            # Success requires EOF above. A failed case retains the complete
            # bytes observed so far and explicitly marks an incomplete stream.
            row["streams_complete"] = exchange.eof == {"stdout", "stderr"}
            exchange.selector.close()
            for name in ("stdout", "stderr"):
                path = directory / name
                with path.open("xb") as stream:
                    stream.write(bytes(getattr(exchange, name)))
                    stream.flush()
                    os.fsync(stream.fileno())
                row[name] = ci.read_file(path, 1 << 20)[0]
        if process is not None:
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
        if ci.read_file(config_path, 65536)[0] != config_pin:
            row.update(status="HOLD", error={"message": "actual Runtime configuration changed"})
        row["elapsed_ns"] = time.monotonic_ns() - started
        if row["status"] == "PASS" and row["elapsed_ns"] >= 15_000_000_000:
            row.update(status="HOLD", error={"message": "final stream capture or identity readback exceeded the same 15 seconds"})
    return row


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "runtime", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--runtime-sha256", required=True)
    args = parser.parse_args(argv)
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("actual configuration controls require Python -I -B without optimized assertions")
    os.umask(0o077)
    root, binary, output = (path.absolute() for path in (args.runtime_source, args.runtime, args.output))
    ci = admission_module(root)
    ci.require(not output.exists() and output.parent.resolve(strict=True) == output.parent
               and not output.is_relative_to(root), "actual config control output must be a new private directory")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.native-operator-config-control.v1", "status": "HOLD", "cases": [],
              "scope": "actual Runtime validation of the two pre-install host policies",
              "unbound_worker_placeholder_omitted": True, "native_worker_qualified": False,
              "production_modified": False}
    try:
        report["source"] = ci.source_identity(root, args.expected_runtime_source)
        binary_pin, image = ci.read_file(binary, 512 << 20)
        ci.require(ci.hex_value(args.runtime_sha256, 64) and binary_pin["sha256"] == args.runtime_sha256
                   and binary_pin["mode"] == 0o500 and image[:7] == b"\x7fELF\x02\x01\x01",
                   "configuration control requires the complete privately captured actual Runtime ELF")
        report["runtime_image"] = binary_pin
        report["constructors"] = {}
        for number, (name, variable) in enumerate(CONSTRUCTORS.items()):
            pin, raw = ci.read_file(root / name, 1 << 20)
            ci.require(pin["git_blob"] == ci.git(root, "rev-parse", "HEAD:" + name).decode().strip(),
                       "configuration constructor differs from the exact selected source")
            report["constructors"][name] = pin
            for positive in (True, False):
                directory = output / (str(number) + ("-corrected" if positive else "-original-refusal"))
                private = output / (directory.name + "-policy")
                private.mkdir(mode=0o700)
                value, placeholder = extract_configuration(raw, variable, private, root, output)
                if not positive:
                    value["hosts"][HOST]["allowed_cwd_prefixes"] = [str(private)]
                row = observation(binary, value, directory, positive, ci)
                row.update(constructor=name, original_unbound_worker_placeholder=placeholder)
                report["cases"].append(row)
                ci.save(output / "report.json", report)
        ci.require(len(report["cases"]) == 4 and all(row["status"] == "PASS" for row in report["cases"]),
                   "actual positive/negative operator configuration matrix did not pass")
        ci.require(ci.read_file(binary, 512 << 20, keep=False)[0] == binary_pin
                   and ci.source_identity(root, args.expected_runtime_source) == report["source"],
                   "actual Runtime image or selected source changed during configuration controls")
        for name, pin in report["constructors"].items():
            ci.require(ci.read_file(root / name, 1 << 20)[0] == pin, "configuration constructor changed")
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    pin = ci.save(output / "report.json", report)
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"), **pin}, sort_keys=True), flush=True)
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
