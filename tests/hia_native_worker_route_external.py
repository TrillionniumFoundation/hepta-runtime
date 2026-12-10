#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify an installed HIA native worker through the real Runtime MCP owner.

This is a separate, explicitly authorized local integration. It neither invokes
nor relaxes the GitHub-hosted native-helper qualification. Its Python code is an
external MCP client; the selected worker entry and helpers must be native ELF
images from the separately qualified installation. Existing SSH configuration,
authorized keys, known hosts, services and user linger settings are untouched.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import socket
import stat
import subprocess
import sys
import time
import traceback


NATIVE_CATALOG_SHA256 = "b15a2a2a6019c1efc0acf631e73f35d07414237d20d1d75422eeca9c87903846"
PYTHON_CATALOG_SHA256 = "f212956a6578f782767624f1ec123ffa70c394ae77d0f0cdc8d49665773bd88b"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def write_json(path, value):
    with path.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, ensure_ascii=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def pin(path, expected=None):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "qualification input must be a single-link ordinary file: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        digest = sha256()
        size = 0
        while block := stream.read(1024 * 1024):
            digest.update(block)
            size += len(block)
        after = os.fstat(stream.fileno())
    identity = lambda value: (value.st_dev, value.st_ino, value.st_mode,
                              value.st_uid, value.st_gid, value.st_nlink,
                              value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    require(identity(before) == identity(opened) == identity(after) == identity(path.lstat())
            and size == before.st_size, "qualification input changed while reading")
    result = {"path": str(path), "bytes": size, "sha256": digest.hexdigest(),
              "mode": stat.S_IMODE(before.st_mode)}
    require(expected is None or result["sha256"] == expected,
            "qualification input differs from its required SHA256: " + str(path))
    return result


class PrivateLoopbackSSH:
    """Own a temporary listener and private client trust, without global edits."""

    def __init__(self, private, output, environment):
        self.private, self.output, self.env = private, output, dict(environment)
        self.daemon = None
        self.daemon_log = None
        self.port = None
        self.commands = []

    def run(self, argv, timeout=20):
        result = subprocess.run([str(item) for item in argv], env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout)
        self.commands.append({"argv": list(map(str, argv)), "returncode": result.returncode,
                              "stdout": result.stdout.decode("utf-8", "replace"),
                              "stderr": result.stderr.decode("utf-8", "replace")})
        write_json(self.output / "private-ssh-commands.json", self.commands)
        require(result.returncode == 0, "private SSH prerequisite failed: "
                + json.dumps(self.commands[-1]))
        return result

    def start(self):
        user = pwd.getpwuid(os.geteuid())
        require(user.pw_uid != 0, "use an existing non-root operator identity")
        # OpenSSH StrictModes checks every ancestor of an out-of-home absolute
        # AuthorizedKeysFile. Keep that policy; use a private owned parent.
        for directory in (self.private, *self.private.parents):
            info = directory.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, user.pw_uid)
                    and info.st_mode & 0o022 == 0,
                    "private SSH key directory has an unsafe ancestor: " + str(directory))
        # Observe the existing user manager; never create or enable one here.
        bus = Path("/run/user") / str(user.pw_uid) / "bus"
        require(bus.exists() and stat.S_ISSOCK(bus.stat().st_mode),
                "the existing user-systemd bus is unavailable")
        require(Path("/run/sshd").is_dir(), "existing sshd runtime directory is unavailable")
        for name in ("client_key", "host_key"):
            self.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                      "-f", self.private / name])
        authorized = self.private / "authorized_keys"
        authorized.write_bytes((self.private / "client_key.pub").read_bytes())
        authorized.chmod(0o600)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]
        require(self.port > 1023, "disposable SSH must use an unprivileged port")
        self.target = "ssh://" + user.pw_name + "@127.0.0.1:" + str(self.port)
        known = self.private / "known_hosts"
        hostkey = (self.private / "host_key.pub").read_text().split()
        known.write_text("[127.0.0.1]:" + str(self.port) + " " + " ".join(hostkey[:2]) + "\n")
        known.chmod(0o600)
        client = self.private / "ssh_config"
        client.write_text("\n".join([
            "Host *", " HostName 127.0.0.1", " User " + user.pw_name,
            " Port " + str(self.port), " IdentityAgent none", " IdentitiesOnly yes",
            " IdentityFile " + str(self.private / "client_key"),
            " UserKnownHostsFile " + str(known), " GlobalKnownHostsFile /dev/null",
            " StrictHostKeyChecking yes", " BatchMode yes", " ForwardAgent no",
            " ControlMaster no", " PasswordAuthentication no", " NumberOfPasswordPrompts 0",
        ]) + "\n")
        client.chmod(0o600)
        # Runtime's system-SSH owner has no per-host -F option. This transparent
        # argv adapter selects only private client trust and then execs real SSH.
        binaries = self.private / "bin"
        binaries.mkdir(mode=0o700)
        adapter = binaries / "ssh"
        adapter.write_text("#!/bin/sh\nexec /usr/bin/ssh -F "
                           + shlex.quote(str(client)) + ' "$@"\n')
        adapter.chmod(0o700)
        self.env["PATH"] = str(binaries) + ":" + self.env.get("PATH", "/usr/bin:/bin")
        self.env.pop("SSH_AUTH_SOCK", None)
        self.env.pop("SSH_AGENT_PID", None)
        config = self.private / "sshd_config"
        config.write_text("\n".join([
            "Port " + str(self.port), "ListenAddress 127.0.0.1",
            "HostKey " + str(self.private / "host_key"),
            "AuthorizedKeysFile " + str(authorized),
            "PidFile " + str(self.private / "sshd.pid"), "AllowUsers " + user.pw_name,
            "PermitRootLogin no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "PubkeyAuthentication yes", "AuthenticationMethods publickey", "UsePAM yes",
            "StrictModes yes", "AllowTcpForwarding no", "AllowAgentForwarding no",
            "X11Forwarding no", "PermitTunnel no", "LogLevel VERBOSE",
            "PrintMotd no", "PrintLastLog no", "UseDNS no",
        ]) + "\n")
        config.chmod(0o600)
        self.run(["/usr/bin/sudo", "-n", "/usr/sbin/sshd", "-t", "-f", config])
        self.daemon_log = (self.output / "private-sshd.log").open("xb")
        self.daemon = subprocess.Popen(
            ["/usr/bin/sudo", "-n", "/usr/sbin/sshd", "-D", "-e", "-f", str(config)],
            env=self.env, stdout=self.daemon_log, stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + 10
        while True:
            require(self.daemon.poll() is None and time.monotonic() < deadline,
                    "private loopback sshd did not start")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        self.run([adapter, "-T", self.target, "/usr/bin/true"])
        self.identities = {"adapter": pin(adapter), "client_config": pin(client),
                           "known_hosts": pin(known), "daemon_config": pin(config),
                           "listen_address": "127.0.0.1", "port": self.port,
                           "system_ssh_sha256": pin("/usr/bin/ssh")["sha256"]}
        return self

    def close(self):
        errors = []
        if self.daemon is not None and self.daemon.poll() is None:
            try:
                self.run(["/usr/bin/sudo", "-n", "/bin/kill", "-TERM", str(self.daemon.pid)])
                self.daemon.wait(timeout=10)
            except Exception as exc:
                errors.append("private listener termination: " + str(exc))
        if self.port is not None:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    errors.append("private listener remains reachable")
            except OSError:
                pass
        if self.daemon_log is not None:
            self.daemon_log.close()
        return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--runtime-source", type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-runtime-sha256", required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--installation", type=Path, required=True)
    parser.add_argument("--worker-manifest", type=Path, required=True)
    parser.add_argument("--expected-helper-sha256", required=True)
    parser.add_argument("--expected-entry-sha256", required=True)
    parser.add_argument("--expected-worker-sha256", required=True)
    parser.add_argument("--expected-backend-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-local-mcp", action="store_true")
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "run qualification with Python -I -B")
    require(args.allow_local_mcp and args.allow_disposable_sshd,
            "explicit local MCP and disposable SSH authorization is required")
    output = args.output.absolute()
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(output)) is not None
            and not output.exists() and output == output.resolve(),
            "qualification requires a fresh, unaliased output directory")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    runtime, source, hepta = args.runtime.resolve(strict=True), args.runtime_source.resolve(strict=True), args.hepta.resolve(strict=True)
    installation = args.installation.absolute()
    require(installation == installation.resolve(strict=True)
            and not output.is_relative_to(installation), "keep qualification state outside the installation")
    entry = installation / "hia-agent-worker"
    helpers = args.worker_manifest.absolute()
    require(helpers.is_relative_to(installation), "helper manifest must belong to the selected installation")
    report = {"schema": "hepta.runtime.whole-native-worker-route.v1", "status": "HOLD",
              "checks": {}, "sessions": [], "scope": {
                  "qualification": "independent_local_mcp_and_real_loopback_ssh",
                  "github_hosted_helper_gate": False, "production_deployed": False,
                  "whole_stack_rewritten_in_hia": False, "fresh_model_learning_test": False,
                  "net_optimization_benefit_proved": False}}
    started = time.monotonic()
    journal = (output / "calls.jsonl").open("xb")
    transport = ssh = client = None
    active_config = None
    controls = None
    cleanup_errors = []

    def record(event):
        journal.write(encoded(event) + b"\n")
        journal.flush()
        os.fsync(journal.fileno())

    def save():
        report["elapsed_seconds"] = round(time.monotonic() - started, 6)
        if client is not None:
            report["calls"] = client.records
        write_json(output / "report.json", report)

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["sessions"].append({"initialize": transport.initialized,
                                       "protocol": transport.protocol_records,
                                       "stderr": transport.stderr()})
            transport.close()
            transport = None

    def open_transport(config_path):
        nonlocal active_config
        from tools.hia_agent_native_transport import MCPStdio
        active_config = config_path
        return MCPStdio([str(runtime), "mcp", "--path", str(output),
                         "--runtime-config", str(config_path)], cwd=source,
                        env=ssh.env, timeout=180)

    try:
        save()
        report["inputs"] = {"runtime": pin(runtime, args.expected_runtime_sha256),
                            "entry": pin(entry, args.expected_entry_sha256),
                            "helpers": pin(helpers, args.expected_helper_sha256)}
        require(entry.read_bytes()[:4] == b"\x7fELF", "native entry must be an ELF image")
        controls_path = source / "tests/hia_native_helper_mcp_integration.py"
        spec = importlib.util.spec_from_file_location("hia_route_shared_controls", controls_path)
        controls = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(controls)
        report["sources"] = {"runtime": controls.source_identity(source, args.expected_runtime_source),
                             "hepta": controls.source_identity(hepta, args.expected_hepta_source)}
        require((source / "tests/hia_native_worker_route_external.py").resolve() == Path(__file__).resolve(),
                "controller must belong to the selected Runtime source")
        report["python_source_imports"] = controls.prepare_source_imports([hepta, source], private / "import-cache")
        sys.path.insert(0, str(hepta))
        sys.path.insert(0, str(source / "deploy"))
        from hia_mcp_catalog import verify_native
        from tools.hia_agent_native_qualification import ToolClient, Session, add_program
        native_catalog = source / "src/mcp/hia_native_worker_catalog.json"
        require(pin(native_catalog)["sha256"] == NATIVE_CATALOG_SHA256
                == pin(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")["sha256"],
                "Runtime and selected native worker must share the exact b15 catalog")
        env = controls.clean_environment()
        manifest_argv = [str(entry), "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                         "--native-helpers-manifest", str(helpers),
                         "--expected-native-helpers-sha256", args.expected_helper_sha256,
                         "--installation-manifest"]
        observed = subprocess.run(manifest_argv, cwd=installation, env=env, timeout=30,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (output / "installation.stdout.json").write_bytes(observed.stdout)
        (output / "installation.stderr.log").write_bytes(observed.stderr)
        require(observed.returncode == 0 and not observed.stderr, "native installation identity was refused")
        pins = json.loads(observed.stdout)
        expected_pins = {"worker_sha256": args.expected_worker_sha256,
                         "backend_sha256": args.expected_backend_sha256,
                         "catalog_sha256": NATIVE_CATALOG_SHA256,
                         "native_helpers_sha256": args.expected_helper_sha256}
        require(all(pins.get(key) == value for key, value in expected_pins.items()),
                "native installation identity differs from mandatory caller pins")
        report["installation"] = pins
        save()
        ssh = PrivateLoopbackSSH(private, output, env)
        ssh.start()
        report["private_ssh"] = ssh.identities
        config = {"state_dir": str(private / "controller-state"),
                  "controller_workspace_roots": [str(output)],
                  "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": ssh.target,
                      "platform": "linux", "remote_state_dir": str(private / "owner-state"),
                      "allow_execute": True, "allow_write": True, "allow_job_network": True,
                      "allow_detached_fallback": False,
                      "allowed_read_path_prefixes": [str(installation), str(runtime.parent), str(output), "/usr/bin"],
                      "allowed_write_path_prefixes": [str(output)]}},
                  "hia_worker": {"host": "loopback", "mode": "native_worker",
                      "native_worker": {"launcher_executable": str(runtime),
                          "launcher_sha256": args.expected_runtime_sha256,
                          "image_path": str(entry), "image_sha256": args.expected_entry_sha256},
                      "working_directory": str(installation), "state_root": str(private / "worker-state"),
                      "artifact_roots": [], **expected_pins, "native_helpers_manifest": str(helpers),
                      "timeout_seconds": 120, "memory_max_bytes": 1073741824}}
        config_path = output / "runtime-config.json"
        write_json(config_path, config)
        transport = open_transport(config_path)
        report["tools_list"] = transport.list_tools()
        verify_native(report["tools_list"], "native-worker")
        report["checks"]["actual_native_catalog"] = True
        save()
        # Exercise the same unchanged owner deadline with a separately named
        # harmless control job. This is not a HIA machine-code safety proof.
        timeout_request = {"host": "loopback", "executable": "/usr/bin/sleep",
            "args": ["30"], "cwd": str(installation), "timeout_seconds": 1,
            "idempotency_key": "native-route-deadline/" + output.name,
            "cpu_quota_percent": 100, "memory_max_bytes": 67108864}
        timed_start = controls.generic_call(transport, "process_start", timeout_request, journal)
        timed_ref = {"host": "loopback", "job_id": timed_start["job"]["id"]}
        timed = controls.generic_call(transport, "process_wait", {**timed_ref, "timeout_seconds": 30}, journal)
        require(timed.get("state") == "timed_out" and timed.get("timed_out") is True
                and timed.get("terminal_publication_confirmed") is True,
                "shared durable owner did not confirm its original control-job deadline")
        timed_ids = controls.job_ids(transport, journal)
        timed_replay = controls.generic_call(transport, "process_start", timeout_request, journal)
        require(timed_replay["job"]["id"] == timed_ref["job_id"] and timed_replay.get("reused") is True
                and controls.job_ids(transport, journal) == timed_ids,
                "observing the expired original job renewed or replaced its execution")
        report["owner_deadline_control"] = {"request": timeout_request, "initial": timed_start,
                                            "terminal": timed, "replayed": timed_replay}
        report["checks"]["shared_owner_timeout_and_same_key_observation"] = True
        save()
        client = ToolClient(lambda tool, arguments: transport.call(tool, arguments),
                            catalog_path=native_catalog, journal=record)
        session = Session(client, prefix="whole-native-route/" + output.name)
        require(session.catalog_sha256 == NATIVE_CATALOG_SHA256, "native discovery catalog changed")
        resources = session.manifest.get("resources", {})
        require(isinstance(resources, dict), "native discovery resources must be an object")
        report["native_discovery"] = {"manifest_reference": session.discovery["manifest"],
            "manifest": session.manifest, "missing_resources": []}
        if "tool_catalog" in resources:
            raw_catalog = session.read(resources["tool_catalog"])
            require(sha256(raw_catalog).hexdigest() == NATIVE_CATALOG_SHA256
                    and raw_catalog == native_catalog.read_bytes(),
                    "native catalog resource differs from the exact registered catalog bytes")
            (output / "native-tool-catalog.json").write_bytes(raw_catalog)
            report["native_discovery"]["tool_catalog"] = {
                "reference": resources["tool_catalog"], "bytes": len(raw_catalog),
                "sha256": sha256(raw_catalog).hexdigest(), "same_bytes_as_registered": True}
        else:
            report["native_discovery"]["missing_resources"].append("tool_catalog")
        if "verification_examples" in resources:
            report["native_discovery"]["verification_examples"] = session.read_json(
                resources["verification_examples"])
        else:
            report["native_discovery"]["missing_resources"].append("verification_examples")
        # This observation concerns only the selected native installation; it
        # cannot establish a discovery gap in the separate hosted implementation.
        save()
        workload = {"schema": "hepta.hia.agent.workload.v1", "cases": [
            {"function": "transform", "arguments": [n],
             "expected": {"status": "returned", "values": [(n + 7) & 255]}}
            for n in (0, 1, 23, 127, 255)], "warmup_iterations": 0, "repetitions": 1}
        session.freeze(workload)
        candidate = session.import_program(add_program(optimized=True))
        view = client.result("hia_inspect", session.arguments(mutable=False, program=candidate, view="summary"))
        report["inspection"] = session.read_json(view["view_artifact"])
        checked = session.verify(candidate)
        require(all(row["status"] == "proved" and isinstance(row["checker"].get("native"), dict)
                    and "python" not in row["checker"] for row in checked["checks"]),
                "native worker did not return native checker provenance")
        built = session.emit(candidate, receipts=[checked["verification_receipt"]])
        encoding = session.encoding(candidate, built)
        require(all(row["status"] == "proved" for row in encoding["checks"]),
                "exact native artifact encoding claim was not proved")
        evaluation = session.evaluate(built, built, receipts=[checked["verification_receipt"], encoding["verification_receipt"]])
        require(evaluation["planned_workload_complete"] is True and evaluation["outcome"] == "unchanged",
                "same-artifact native workload did not finish with unchanged semantics")
        report["scenario"] = {"candidate": candidate, "core_check": checked, "build": built,
                              "encoding_check": encoding, "evaluation": evaluation}
        report["checks"]["native_worker_discovery_import_proof_emit_and_workload"] = True
        original = next(row for row in client.records if row["tool"] == "hia_artifact"
                        and row.get("response", {}).get("status") == "completed")
        before = controls.job_ids(transport, journal)
        owner_key = "hia-agent-" + sha256(encoded({"tool": original["tool"],
            "key": original["arguments"]["request_key"]})).hexdigest()
        records = [json.loads(path.read_bytes())
                   for path in (private / "controller-state" / "jobs").glob("*.json")]
        matching = [row for row in records if row.get("idempotency_key") == owner_key]
        require(len(matching) == 1 and matching[0]["id"] in before,
                "original mutation must retain exactly one existing durable owner")
        owner = matching[0]
        require(owner["executable"] == str(runtime) and owner["args"][0] == "hia-native-worker",
                "durable owner did not retain the selected native launcher route")
        owner_ref = {"host": "loopback", "job_id": owner["id"]}
        retained = controls.generic_call(transport, "process_read", {**owner_ref, "limit": 16384}, journal)
        require(retained.get("job_id") == owner["id"]
                and retained.get("stdout", {}).get("offset") == 0
                and retained["stdout"].get("eof") is True,
                "original worker report was not retained completely")
        retained_report = json.loads(bytes.fromhex(retained["stdout"]["bytes_hex"]))
        profile_sha = sha256(encoded(config["hia_worker"])).hexdigest()
        request_sha = sha256(encoded({"schema": "hia-agent-worker-request-v1",
            "tool": original["tool"], "arguments": original["arguments"],
            "profile_sha256": profile_sha, "catalog_sha256": NATIVE_CATALOG_SHA256})).hexdigest()
        require(retained_report.get("schema") == "hia-agent-worker-report-v1"
                and retained_report.get("complete") is True
                and retained_report.get("profile_sha256") == profile_sha
                and retained_report.get("request_sha256") == request_sha
                and retained_report.get("tool") == original["tool"]
                and retained_report.get("response") == original["response"]
                and all(retained_report.get(key) == value for key, value in expected_pins.items()),
                "native report lost its original request, profile, or installation binding")
        owner_status = controls.generic_call(transport, "process_status", owner_ref, journal)
        require(owner_status.get("state") == "succeeded" and owner_status.get("exit_code") == 0
                and owner_status.get("terminal_publication_confirmed") is True,
                "original native worker lacks a confirmed successful terminal observation")
        report["original_operation"] = {"record": owner, "status": owner_status,
                                        "retained_worker_report": retained_report}
        report["checks"]["actual_native_report_and_durable_owner_bind_same_request"] = True
        close_transport()
        transport = open_transport(config_path)
        repeated = transport.call(original["tool"], original["arguments"])
        require(repeated == original["response"] and controls.job_ids(transport, journal) == before,
                "same-key replay changed the result or allocated another job")
        report["checks"]["restart_same_key_has_same_result_and_no_new_job"] = True
        changed = copy.deepcopy(original["arguments"])
        changed["catalog_sha256"] = PYTHON_CATALOG_SHA256
        changed_result = transport.call(original["tool"], changed)
        require(changed_result["status"] == "rejected"
                and changed_result["error"]["code"] == "HIA_CATALOG_CHANGED"
                and controls.job_ids(transport, journal) == before,
                "a different catalog must be refused before allocating an operation")
        report["changed_catalog"] = changed_result
        report["checks"]["other_catalog_refused_before_owner_effect"] = True
        report["wrong_pin_cases"] = []
        for selector in ("launcher", "image", "helpers"):
            wrong = copy.deepcopy(config)
            if selector == "helpers":
                wrong["hia_worker"]["native_helpers_sha256"] = "0" * 64
            else:
                wrong["hia_worker"]["native_worker"][selector + "_sha256"] = "0" * 64
            wrong_path = output / ("wrong-" + selector + ".json")
            write_json(wrong_path, wrong)
            close_transport()
            transport = open_transport(wrong_path)
            arguments = {"section": "manifest"}
            response = transport.call("hia_describe", arguments)
            case = {"selector": selector, "initial_response": copy.deepcopy(response)}
            report["wrong_pin_cases"].append(case)
            save()
            if response.get("status") == "accepted":
                # MCPStdio.call already observes accepted under its bounded
                # deadline, but may retain its last ACK after a lost observation.
                # Only reconnect to observe that original operation; do not
                # replace its key or grant a second execution budget.
                initial_operation = response["operation"]
                require(initial_operation["host"] == "loopback", "initial ACK changed host")
                close_transport()
                transport = open_transport(wrong_path)
                case["original_owner_wait"] = controls.generic_call(transport, "process_wait",
                    {"host": "loopback", "job_id": initial_operation["job_id"],
                     "timeout_seconds": 30}, journal)
                save()
                response = transport.call("hia_describe", arguments)
                require(response.get("operation") == initial_operation,
                        "observing the original ACK replaced its operation or request binding")
            require(response["status"] == "unknown" and response["error"]["retry_action"] == "observe_original",
                    "wrong native pin must retain an unknown original operation")
            operation = response["operation"]
            require(operation["host"] == "loopback", "wrong-pin operation changed host")
            ids = controls.job_ids(transport, journal)
            close_transport()
            transport = open_transport(wrong_path)
            replay = transport.call("hia_describe", arguments)
            require(replay["status"] == "unknown" and replay["operation"] == operation
                    and controls.job_ids(transport, journal) == ids,
                    "wrong-pin restart replay lost its original unknown operation")
            status = controls.generic_call(transport, "process_status",
                {"host": operation["host"], "job_id": operation["job_id"]}, journal)
            require(status.get("state") == "failed" and status.get("exit_code") != 0
                    and status.get("terminal_publication_confirmed") is True,
                    "wrong-pin worker lacks a confirmed original terminal refusal")
            captured = controls.retain_failed_worker_output(transport, operation["job_id"], output, journal)
            case.update(response=response, replayed=replay, owner_status=status, output=captured)
            save()
        report["checks"]["wrong_native_pins_refuse_without_fallback_and_keep_original_owner"] = True
        report["sources_after"] = {"runtime": controls.source_identity(source, args.expected_runtime_source),
                                   "hepta": controls.source_identity(hepta, args.expected_hepta_source)}
        require(report["sources_after"] == report["sources"], "selected source changed")
        require(pin(entry, args.expected_entry_sha256) == report["inputs"]["entry"]
                and pin(helpers, args.expected_helper_sha256) == report["inputs"]["helpers"]
                and pin(runtime, args.expected_runtime_sha256) == report["inputs"]["runtime"],
                "selected installed inputs changed")
        report["checks"]["fixed_source_and_installed_inputs_preserved"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if controls is not None and ssh is not None and active_config is not None:
            if transport is None or transport.write_failed or transport.process.poll() is not None:
                try:
                    close_transport()
                    # Reconnect only to read/cancel the fresh controller's
                    # original owner inventory; no domain request is repeated.
                    transport = open_transport(active_config)
                    report["cleanup_reconnected_to_original_controller"] = True
                except Exception as exc:
                    cleanup_errors.append("original controller reconnect: " + str(exc))
        if transport is not None and controls is not None:
            try:
                original_ids = controls.job_ids(transport, journal)
                report["original_job_ids"] = original_ids
                for job_id in original_ids:
                    operation = {"host": "loopback", "job_id": job_id}
                    state = controls.generic_call(transport, "process_status", operation, journal)
                    if state.get("terminal_publication_confirmed") is not True:
                        if report["status"] == "PASS":
                            report["status"] = "HOLD"
                            cleanup_errors.append("qualified original operation remained nonterminal: " + job_id)
                        controls.generic_call(transport, "process_cancel", operation, journal)
                        observed = controls.generic_call(transport, "process_wait", {**operation, "timeout_seconds": 30}, journal)
                        require(observed.get("terminal_publication_confirmed") is True,
                                "original operation termination is unconfirmed: " + job_id)
            except Exception as exc:
                cleanup_errors.append("original owner reconciliation: " + str(exc))
        try:
            close_transport()
        except Exception as exc:
            cleanup_errors.append("MCP transport: " + str(exc))
        listener_errors = []
        if ssh is not None:
            listener_errors = ssh.close()
            cleanup_errors.extend(listener_errors)
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        report["private_listener_closed"] = ssh is not None and not listener_errors
        save()
        journal.close()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"], "cleanup_errors": cleanup_errors}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
