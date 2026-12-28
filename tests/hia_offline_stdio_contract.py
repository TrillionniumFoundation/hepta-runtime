#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check live Rust HIA registration and independent default Worker replies offline.

Run with python3 -I -B and an existing trusted binary. Only malformed or stale
HIA requests go to stdio. No successful MCP dispatch or remote installation is
claimed. --worker-loop also executes the paired project's native v2 fixture.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from jsonschema import Draft202012Validator


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def digest(value):
    from mcp_tool_contract import canonical
    return sha256(canonical(value)).hexdigest()


def binary_digest(path):
    hasher = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def environment(root):
    return {"HOME": str(root / "home"), "TMPDIR": str(root / "tmp"),
            "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "file", "GIT_TERMINAL_PROMPT": "0"}


def config(root, hepta, pins):
    state = str(root / "worker")
    inputs = str(root / "inputs")
    profile = dict(pins, host="loopback", python_executable=sys.executable,
                   working_directory=str(hepta), state_root=state, artifact_roots=[inputs],
                   timeout_seconds=120, memory_max_bytes=1073741824)
    host = dict(execution_mode="isolated", platform="linux", ssh_target="127.0.0.1",
                remote_state_dir=str(root / "owner"), allow_execute=True, allow_write=True,
                allow_job_network=False, allow_detached_fallback=False,
                allowed_read_path_prefixes=[str(hepta), state, inputs, sys.executable],
                allowed_cwd_prefixes=[str(hepta)], allowed_write_path_prefixes=[state])
    return dict(hia_worker=profile, hosts={"loopback": host}, state_dir=str(root / "controller"),
                controller_workspace_roots=[str(root / "workspace")])


class ProviderFrames:
    """Test-only Rust preparation and observation, separate from live MCP dispatch."""

    def __init__(self, program, trusted, root, settings):
        self.program = program.resolve(strict=True)
        self.trusted = trusted
        self.root = root
        self.settings = settings
        self.calls = 0
        self.controls = 0
        self.names = set()
        self.check_binary()

    def check_binary(self):
        require(binary_digest(self.program) == self.trusted, "unexpected Rust libtest binary")

    def frame(self, operation, name, args, **extra):
        from mcp_tool_contract import canonical
        selector = "mcp::hia_provider::offline_provider_tests::offline_provider_frame"
        request = {"op": operation, "config": self.settings, "workspace": str(self.root / "workspace"),
                   "call": {"name": name, "arguments": args}, **extra}
        result = subprocess.run([str(self.program), "--exact", selector, "--ignored", "--nocapture"],
                                cwd=self.root, env=environment(self.root), input=canonical(request),
                                capture_output=True, timeout=30, check=True)
        prefix = b"HIA_OFFLINE_PROVIDER_FRAME "
        replies = [line[len(prefix):] for line in result.stdout.split(b"\n") if line.startswith(prefix)]
        require(len(replies) == 1, "expected exactly one offline Rust libtest response")
        return json.loads(replies[0])

    def prepare(self, name, args, body):
        from mcp_tool_contract import canonical
        profile = self.settings["hia_worker"]
        params = self.frame("prepare", name, args)["params"]
        # Independently constrain every field before passing even a trusted
        # test binary's worker command to subprocess.run. No optional selections.
        argv = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", profile["state_root"]]
        for key in ("worker_sha256", "backend_sha256", "catalog_sha256"):
            argv += ["--expected-" + key.replace("_", "-"), profile[key]]
        argv += ["--artifact-root", profile["artifact_roots"][0], "--request-json-stdin"]
        key = args.get("observation_key" if name == "hia_describe" else "request_key")
        identity = ({"tool": name, "key": key} if key is not None else
                    {"tool": name, "readonly_request_sha256": body["request_sha256"]})
        expected = {
            "host": profile["host"], "executable": sys.executable, "args": argv,
            "cwd": profile["working_directory"], "stdin": canonical(body).decode() + "\n",
            "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": digest(args)},
            "timeout_seconds": profile["timeout_seconds"], "idempotency_key": "hia-agent-" + digest(identity),
            "nice": 0, "cpu_quota_percent": 100, "memory_max_bytes": profile["memory_max_bytes"],
        }
        require(canonical(params) == canonical(expected), f"{name} Rust worker launch fields differ")
        return params

    def observe(self, name, args, params, completed, response):
        from mcp_tool_contract import canonical
        result = self.frame("observe", name, args, params=params, report=completed.stdout.decode(),
                            exit_code=completed.returncode)
        wire = result["wire"]
        require(canonical(wire["structuredContent"]) == canonical(response)
                and len(wire["content"]) == 1 and wire["content"][0]["type"] == "text"
                and canonical(json.loads(wire["content"][0]["text"])) == canonical(response)
                and wire["isError"] is (response["status"] == "rejected"), f"{name} MCP wire differs")
        require(result["refused_controls"] == 8, "missing invalid-report controls")
        self.calls += 1
        self.controls += result["refused_controls"]
        self.names.add(name)

    def summary(self, loop):
        self.check_binary()
        require(self.calls >= 4 and (not loop or len(self.names) == 12), "incomplete Rust provider run")
        return {"rust_libtest_sha256": self.trusted, "checked_reports": self.calls,
                "refused_controls": self.controls, "tools": sorted(self.names),
                "launch": "local_test_driver", "native_job_owner_exercised": False,
                "resource_enforcement_verified": False}


def exercise(root, runtime, source, settings, stale, loop, provider=None, decisions=False,
             scalar_returns=False, scalar_coverage=False, pair8=False):
    from hia_mcp_catalog import verify_native
    from mcp_tool_contract import canonical, ToolContract
    from hia_agent_native_transport import MCPStdio, QualificationFailure

    def connect(name, cfg):
        path = root / (name + ".json")
        path.write_bytes(canonical(cfg))
        work = root / "workspace"
        # This host has no private SSH configuration. The empty executable
        # search path also precludes launching an SSH client if admission regresses.
        env = dict(environment(root), PATH=str(root / "empty"))
        return MCPStdio([str(runtime), "mcp", "--path", str(work), "--runtime-config", str(path)],
                        cwd=work, env=env, timeout=30)

    hidden = dict(settings, state_dir=str(root / "disabled"))
    del hidden["hia_worker"]
    with connect("disabled-profile", hidden) as server:
        control = server.list_tools()
        require(not any(t["name"].startswith("hia_") for t in control), "HIA exposed without profile")

    def refusal(server, name, arguments):
        # Never ask Rust to execute a current Worker request in this test.
        require(name != "hia_describe" and arguments["catalog_sha256"] == stale["catalog_sha256"],
                "only stale, catalog-gated requests may exercise typed Rust admission")
        inputs, outputs = schemas[name]
        inputs.validate(arguments)
        response = server.call(name, arguments)
        outputs.validate(response)
        error = response["error"]
        require(response["status"] == "rejected" and error["code"] == "HIA_CATALOG_CHANGED"
                and error["phase"] == "runtime_admission" and error["retry_action"] == "refresh_context"
                and response["request_id"] == "hia_" + digest({"tool": name, "arguments": arguments}),
                "unexpected Runtime admission identity")
        return response["request_id"]

    with connect("profile", settings) as server:
        listing = server.list_tools()
        family = verify_native(listing)
        contract = source / "deploy/contracts/hepta-hia-agent-native-v1.json"
        ToolContract(json.loads(contract.read_bytes())).verify(family)
        require(len(family) == 12, "expected default HIA family")
        require({t["name"] for t in listing if not t["name"].startswith("hia_")}
                == {t["name"] for t in control}, "unrelated registration changed")
        projected = server.rpc("tools/call", {"name": "effective_config", "arguments": {}})
        profile = json.loads(projected["content"][0]["text"])["hia_worker"]
        require(profile["scope"] == "configured_profile_only" and profile["registered_contract"] == "default"
                and profile["worker_probe_performed"] is False and profile["installed_identity_verified"] is False,
                "unexpected Worker attestation from effective_config")
        schemas = {}
        for item in family:
            name = item["name"]
            for key in ("inputSchema", "outputSchema"):
                Draft202012Validator.check_schema(item[key])
            inputs = Draft202012Validator(item["inputSchema"])
            schemas[name] = inputs, Draft202012Validator(item["outputSchema"])
            require(not inputs.is_valid({}), f"{name} advertises empty arguments")
            try:
                server.rpc("tools/call", {"name": name, "arguments": {}})
            except QualificationFailure:
                record = server.protocol_records[-1]
                require(record["request"]["params"] == {"name": name, "arguments": {}}
                        and record["response"]["error"]["code"] == -32602,
                        f"{name} did not reject missing arguments before admission")
            else:
                raise AssertionError(f"Rust accepted empty arguments for {name}")
        original = refusal(server, "hia_slot_status", stale)
    require(not any((root / "worker").iterdir()), "unexpected Worker state before local probes")
    worker, samples = worker_checks(root, settings["hia_worker"], schemas, stale, original, loop,
                                    provider, decisions, scalar_returns, scalar_coverage, pair8)
    with connect("profile", settings) as server:
        require(original == refusal(server, "hia_slot_status", stale), "Rust request identity changed on restart")
        changed = refusal(server, "hia_slot_status", dict(stale, target_slot="other"))
        require(original != changed, "changed slot kept identity")
        for name, sample in samples.items():
            refusal(server, name, dict(sample, catalog_sha256=stale["catalog_sha256"]))
    for name in ("controller/jobs", "disabled/jobs", "owner"):
        require(not any((root / name).iterdir()), f"unexpected remote work or job state in {name}")
    return worker, {"registered": len(listing), "without_profile": len(control),
                    "schemas": sorted(schemas), "empty_arguments_rejected": len(schemas),
                    "stale_request_id": original, "restart_replayed": True, "jobs_created": 0,
                    "v2_stale_admission_rejections": sorted(samples)}


def worker_checks(root, profile, schemas, stale, refused_id, loop, provider=None, decisions=False,
                  scalar_returns=False, scalar_coverage=False, pair8=False):
    from hia_agent_native_qualification import Session, ToolClient, campaign_binding, scripted_loop
    from mcp_tool_contract import canonical

    pins = {k: profile[k] for k in ("worker_sha256", "backend_sha256", "catalog_sha256")}
    command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
               "--request-json-stdin", "--state-root", profile["state_root"],
               "--artifact-root", profile["artifact_roots"][0]]
    for key, value in pins.items():
        command += ["--expected-" + key.replace("_", "-"), value]

    def request(name, args):
        inputs, outputs = schemas[name]
        inputs.validate(args)
        binding = {"tool": name, "arguments": args}
        body = dict(binding, schema="hia-agent-worker-request-v1", profile_sha256=digest(profile),
                    catalog_sha256=pins["catalog_sha256"])
        body["request_sha256"] = digest(body)
        # The stale request exercises independent Worker refusal. Rust itself
        # refuses that call before it has any launch command to check.
        if provider is None or (name == "hia_slot_status" and args == stale):
            params = None
            result = subprocess.run(command, cwd=profile["working_directory"], env=environment(root),
                                    input=canonical(body), capture_output=True, timeout=profile["timeout_seconds"],
                                    check=True)
        else:
            params = provider.prepare(name, args, body)
            result = subprocess.run([params["executable"], *params["args"]], cwd=params["cwd"],
                                    env={**environment(root), **params["env"]}, input=params["stdin"].encode(),
                                    capture_output=True, timeout=params["timeout_seconds"], check=True)
        report = json.loads(result.stdout)
        response = report.pop("response")
        expected = dict(pins, schema="hia-agent-worker-report-v1", tool=name, complete=True,
                        request_sha256=body["request_sha256"], profile_sha256=body["profile_sha256"])
        require(canonical(report) == canonical(expected), f"{name} Worker report correlation failed")
        outputs.validate(response)
        require(response["request_id"] == "r-" + digest(binding), f"{name} domain identity mismatch")
        if params is not None:
            provider.observe(name, args, params, result, response)
        return response

    observation = {"section": "manifest", "observation_key": "offline/describe"}
    first = request("hia_describe", observation)
    require(first["status"] == "completed" and first["result"]["catalog_sha256"] == pins["catalog_sha256"]
            and first["result"]["observation_key"] == observation["observation_key"], "discovery drift")
    require(canonical(request("hia_describe", observation)) == canonical(first), "describe restart drift")
    changed = dict(observation, section="language")
    conflict = request("hia_describe", changed)
    require(conflict["status"] == "rejected" and conflict["error"]["code"] == "E_HIA_REQUEST_CONFLICT",
            "changed describe arguments reused an observation key")
    fresh = request("hia_describe", dict(changed, observation_key="offline/fresh"))
    require(fresh["status"] == "completed" and fresh["request_id"] != first["request_id"],
            "fresh describe key did not establish a new observation")
    stale_response = request("hia_slot_status", stale)
    require(stale_response["status"] == "rejected" and stale_response["error"]["code"] == "E_HIA_CATALOG_STALE"
            and stale_response["request_id"] == "r-" + refused_id.removeprefix("hia_"),
            "Runtime and Worker disagree on stale request identity")
    report = {"describe_request_id": first["request_id"], "describe_restart_replayed": True,
              "changed_observation_rejected": True, "stale_body_digest_matched": True}
    samples = {}
    if loop:
        binding = campaign_binding("offline-v2")
        client = ToolClient(request)
        session = Session(client, prefix=binding["request_prefix"])
        scenario = scripted_loop(session, target_slot=binding["target_slot"], source_format="hia-asm.v2")
        require({call["tool"] for call in client.records} == set(schemas), "incomplete Worker tool coverage")
        require(scenario["adoption"]["current"] == {"generation": "1", "epoch": "1"}
                and scenario["stale_adoption"]["status"] == "rejected"
                and scenario["slot_status"]["current"] == {"generation": "0", "epoch": "2"},
                "unexpected adoption or rollback state")
        for call in client.records:
            if call["tool"] != "hia_describe" and call["response"]["status"] == "completed":
                samples.setdefault(call["tool"], call["arguments"])
        require(set(samples) == set(schemas) - {"hia_describe"}, "missing catalog-gated samples")
        report["v2"] = {"calls": len(client.records), "tools": len(schemas),
                        "adoption": scenario["adoption"]["current"], "stale_adoption": "rejected",
                        "after_rollback": scenario["slot_status"]["current"]}
    if decisions:
        from hia_offline_context import trial
        report["decisions"] = trial(ToolClient(request))
    if scalar_returns:
        from hia_offline_scalar_returns import trial as return_trial
        report["scalar_returns"] = return_trial(ToolClient(request), profile)
    if scalar_coverage:
        from hia_offline_scalar_returns import coverage
        report["scalar_coverage"] = coverage(ToolClient(request))
    if pair8:
        from hia_offline_pair8 import trial as pair_trial
        report["pair8"] = pair_trial(ToolClient(request), profile)
    return report, samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--runtime-sha256", required=True)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--worker-loop", action="store_true")
    parser.add_argument("--context-decisions", action="store_true",
                        help="exercise the same candidate against two frozen size objectives")
    parser.add_argument("--scalar-returns", action="store_true",
                        help="check scalar return equivalence and mandatory proof consumption")
    parser.add_argument("--scalar-coverage", action="store_true",
                        help="check mixed public returns and abstract call models on both v8 and v9")
    parser.add_argument("--pair8", action="store_true",
                        help="read exact Worker Core bytes and run local build-pair8 and recheck-pair8")
    parser.add_argument("--provider-libtest", type=Path)
    parser.add_argument("--provider-libtest-sha256")
    args = parser.parse_args()
    require((args.provider_libtest is None) == (args.provider_libtest_sha256 is None),
            "supply the Rust provider libtest path and trusted digest together")
    require(not args.context_decisions or (args.worker_loop and args.provider_libtest is not None),
            "context decisions require --worker-loop and both libtest arguments")
    require(not (args.scalar_returns or args.scalar_coverage) or args.provider_libtest is not None,
            "scalar checks require both libtest arguments")
    require(not args.pair8 or args.provider_libtest is not None, "pair8 requires both libtest arguments")
    require(sys.flags.isolated and sys.dont_write_bytecode, "run with python3 -I -B")
    source, runtime, hepta = (p.resolve(strict=True) for p in (args.runtime_source, args.runtime, args.hepta_root))
    require(binary_digest(runtime) == args.runtime_sha256, "unexpected Runtime binary digest")
    with tempfile.TemporaryDirectory(prefix="hia-offline-") as private:
        root = Path(private).resolve()
        for name in ("workspace", "home", "tmp", "worker", "owner", "inputs", "empty"):
            (root / name).mkdir(mode=0o700)
        check = subprocess.run([sys.executable, "-I", "-B", str(source / "scripts/check_hia_source_pair.py"),
                                "--hepta-root", str(hepta), "--observe-default-worker"],
                               cwd=root, env=environment(root), capture_output=True, check=True, timeout=120)
        pair = json.loads(check.stdout)
        require(pair["status"] == "SOURCE_PAIR_CHECKED" and pair["default_worker_observed"] is True,
                "missing paired installation observation")
        sys.path[:0] = [str(source / "deploy"), str(hepta / "tools")]
        if args.context_decisions or args.scalar_returns or args.scalar_coverage or args.pair8:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
        settings = config(root, hepta, pair["default_worker_installation"])
        stale = {"catalog_sha256": "0" * 64, "request_key": "offline/stale", "target_slot": "main"}
        require(stale["catalog_sha256"] != pair["catalog_sha256"], "stale control is current")
        provider = (None if args.provider_libtest is None else
                    ProviderFrames(args.provider_libtest, args.provider_libtest_sha256, root, settings))
        worker, stdio = exercise(root, runtime, source, settings, stale, args.worker_loop,
                                 provider, args.context_decisions, args.scalar_returns, args.scalar_coverage, args.pair8)
        if provider is not None:
            summary = provider.summary(args.worker_loop)
            calls = 4 + sum(worker.get(name, {}).get("calls", 0) for name in
                            ("v2", "decisions", "scalar_returns", "scalar_coverage", "pair8"))
            require(summary["checked_reports"] == calls and summary["refused_controls"] == 8 * calls,
                    "incomplete provider coverage")
            worker["offline_provider"] = summary
        require(binary_digest(runtime) == args.runtime_sha256, "Runtime binary changed during test")
    print(json.dumps({"hepta_source_sha": pair["hepta_source_sha"], "runtime_binary_sha256": args.runtime_sha256,
                      "installation": pair["default_worker_installation"], "rust_stdio": stdio,
                      "independent_worker": worker, "mcp_worker_dispatch_exercised": False,
                      "production_activated": False}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
