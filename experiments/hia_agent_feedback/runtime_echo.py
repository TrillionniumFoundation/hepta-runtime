#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Review existing feedback, or explicitly exercise the private loopback fixture."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
HEPTA = "0785eef9cebb818efdf88cfb31617acaeb839466"
BASE = "660ba3f1766a512ecd4a20c530b2efaab4912619"
PROFILE = "private-local-ssh-v1"
FIXTURE = "tests/hia_native_helper_mcp_integration.py"
PRIVATE = "tests/hia_private_local_ssh.py"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


class Hold(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def options(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode")
    for mode in ("preflight", "run"):
        p = modes.add_parser(mode, allow_abbrev=False)
        for name in ("hepta-root", "controls", "runtime"):
            p.add_argument("--" + name, type=Path, required=True)
        p.add_argument("--expected-runtime-source", required=True)
        p.add_argument("--expected-runtime-sha256", required=True)
        if mode == "run":
            p.add_argument("--environment-profile", choices=(PROFILE,), required=True)
            p.add_argument("--allow-private-local-sshd", action="store_true", required=True)
            p.add_argument("--private-local-root", type=Path, required=True)
            p.add_argument("--allow-job-network", action="store_true", required=True,
                           help="explicit operator-mode permission required by the original Runtime")
            p.add_argument("--output", type=Path, required=True)
            p.add_argument("--campaign-id", required=True)
            p.set_defaults(allow_disposable_sshd=False, existing_dev_root=None, existing_dev_ssh_target=None)
    args = parser.parse_args(argv)
    if not args.mode:
        parser.print_help()
        return None
    if (not re.fullmatch("[0-9a-f]{40}", args.expected_runtime_source)
            or not re.fullmatch("[0-9a-f]{64}", args.expected_runtime_sha256)):
        parser.error("exact Runtime commit and independently reviewed binary digest required")
    return args


def checked_binary(args):
    path = args.runtime
    need(path.is_absolute() and path.resolve(strict=True) == path and os.access(path, os.X_OK),
         "canonical executable required")
    info = path.stat()
    need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 1 << 30 and not info.st_mode & 0o022,
         "unreviewed executable permissions or size")
    with path.open("rb") as stream:
        digest = sha256()
        for part in iter(lambda: stream.read(1 << 20), b""):
            digest.update(part)
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_mtime_ns, s.st_ctime_ns, s.st_size)
    need(stamp(info) == stamp(path.stat()) and digest.hexdigest() == args.expected_runtime_sha256,
         "Runtime binary mismatch")
    return {"sha256": digest.hexdigest(), "bytes": info.st_size}


@contextmanager
def fixture_git():
    # The Runtime's passive Git check has already screened the original
    # environment and local repository. Limit the fixture's own Git reads.
    settings = dict(ENV, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                    GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                    GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", GIT_CONFIG_COUNT="1",
                    GIT_CONFIG_KEY_0="core.hooksPath", GIT_CONFIG_VALUE_0=os.devnull)
    previous = {k: os.environ.get(k) for k in settings}
    try:
        os.environ.update(settings)
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def admit(args):
    need(sys.flags.isolated and sys.dont_write_bytecode and __debug__, "use Python -I -B")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    need(not any(k.startswith(("HEPTA_HIA_", "HIA_TRANSPORT_")) for k in os.environ),
         "inherited HIA configuration")
    for path in (args.hepta_root, args.controls):
        need(path.is_absolute() and path.resolve(strict=True) == path and path.is_dir(),
             "canonical source and input directories required")
    sys.pycache_prefix = os.devnull
    sys.path.insert(0, str(ROOT / "scripts"))
    from local_qualification import git, check_source_bytes
    for path, commit in ((ROOT, args.expected_runtime_source), (args.hepta_root, HEPTA)):
        need(git(path, "rev-parse", "HEAD").decode().strip() == commit
             and Path(git(path, "rev-parse", "--show-toplevel").decode().strip()) == path,
             "wrong source checkout")
    fmt, count = check_source_bytes(ROOT)
    need(git(ROOT, "show", "-s", "--format=%P", "HEAD").decode().strip() == BASE,
         "use the dedicated feedback test commit")
    for relative in (FIXTURE, PRIVATE):
        raw = git(ROOT, "show", BASE + ":" + relative)
        need((ROOT / relative).read_bytes() == raw, "original fixture changed")
        if relative == FIXTURE:
            helper = ModuleType("selected_runtime_test_support")
            helper.__file__ = str(ROOT / relative)
            exec(compile(raw, helper.__file__, "exec"), vars(helper))
    with fixture_git():
        sources = {"runtime": helper.source_identity(ROOT, args.expected_runtime_source),
                   "hepta": helper.source_identity(args.hepta_root, HEPTA)}
    return helper, {"sources": sources, "runtime_binary": checked_binary(args),
                    "runtime_files": count, "object_format": fmt, "python": sys.version,
                    "fixture_sha256": helper.digest(ROOT / FIXTURE),
                    "private_fixture_sha256": helper.digest(ROOT / PRIVATE)}


def selected_inputs(args, f, client):
    folder = args.controls
    captures = []
    for label in ("before", "after"):
        item = folder / label
        need(item.resolve(strict=True) == item, "trial directory changed")
        captures.append(f.review(args.hepta_root, client, f.snapshot(item / "report.json")[0],
                                 f.snapshot(item / "calls.jsonl", 32 << 20)[0]))
    result = f.compare(*captures)
    saved = f.snapshot(folder / "feedback.json")[0]
    f.same(result, f.parse(saved), "previous feedback mismatch")
    common, after, choice = captures[1]
    need(all(row[1]["mode"] == f.LOCAL and row[1]["text_review"] for row in captures),
         "two retained local text comparisons required")
    source = f.snapshot(HERE.parent / "hia_plan_mcp/branches.hepta", 32768)[0]
    data = f.snapshot(folder / "after.hiamachine", 131072)[0]
    preview = f.snapshot(folder / "after.preview.json", 512 << 10)[0]
    work = f.parse(f.snapshot(folder / "cases.json")[0])
    need(data == f.snapshot(HERE.parent / "hia_plan_mcp/branches.hiamachine", 131072)[0]
         and f.digest(source) == common["source_sha256"]
         and f.digest(f.wire(work)) == common["workload_sha256"]
         and f.digest(preview) == after["text_review"]["preview_sha256"]
         and f.digest(data) == after["text_review"]["sidecar_sha256"], "controlled inputs changed")
    if args.mode == "run":
        need(args.campaign_id not in {row[1]["campaign"] for row in captures}, "need a separate campaign")
        client.campaign_binding(args.campaign_id)
    return captures, source.decode("utf-8"), work, choice, f.digest(saved)


def destinations(args, helper):
    workspace = helper.private_local_workspace(args, os.environ)
    out = args.output
    private = out.with_name(out.name + ".private")
    for path in (out, private):
        need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent
             and path.resolve() == path and path.is_relative_to(workspace)
             and not path.exists() and not path.is_symlink()
             and all(not path.is_relative_to(root) for root in (args.controls, ROOT, args.hepta_root)),
             "fresh private workspace paths required")
    return out, private


def configuration(args, ssh, pins, private):
    need(args.environment_profile == PROFILE and args.allow_private_local_sshd and args.allow_job_network,
         "private fixture authorization required")
    # Use only the selected fixture's target and client configuration. All
    # comparison artifacts arrive inline. No capture roots or optional helpers.
    host = {"execution_mode": "operator", "ssh_target": ssh.target, "platform": "linux",
            "ssh_config_file": str(ssh.ssh_config_file), "remote_state_dir": str(private / "owner-state"),
            "allow_execute": True, "allow_write": True, "allow_job_network": args.allow_job_network,
            "allow_detached_fallback": False,
            "allowed_read_path_prefixes": [str(args.hepta_root), str(args.output), str(private),
                                           str(Path(sys.executable).parent), "/usr/bin"],
            "allowed_write_path_prefixes": [str(private), str(args.output)]}
    profile = {"host": "loopback", "python_executable": sys.executable,
               "working_directory": str(args.hepta_root), "state_root": str(private / "worker-state"),
               "artifact_roots": [], "timeout_seconds": 120, "memory_max_bytes": 1 << 30, **pins}
    return {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(args.output)],
            "hosts": {"loopback": host}, "hia_worker": profile}


def operation(helper, profile, tool, arguments):
    digest = lambda data: sha256(helper.encoded(data)).hexdigest()
    request = {"schema": "hia-agent-worker-request-v1", "tool": tool, "arguments": arguments,
               "profile_sha256": digest(profile), "catalog_sha256": profile["catalog_sha256"]}
    request_sha = digest(request)
    key = arguments.get("observation_key" if tool == "hia_describe" else "request_key")
    identity = ({"tool": tool, "key": key} if key is not None else
                {"tool": tool, "readonly_request_sha256": request_sha})
    return "hia-agent-" + digest(identity), request_sha


def prove_owners(helper, owner, config, calls, journal, report):
    # The private controller started empty. A repeated hia_read may reuse
    # the original request. Bind operations to unique jobs, never call counts.
    expected = {}
    for row in calls:
        key, digest = operation(helper, config["hia_worker"], row["tool"], row["arguments"])
        need(expected.setdefault(key, digest) == digest, "owner key refers to changed request")
    observed = {}
    for path in (Path(config["state_dir"]) / "jobs").glob("*.json"):
        record = json.loads(path.read_bytes())
        key = record["idempotency_key"]
        need(key in expected and key not in observed, "unrelated or duplicate controller job")
        observed[key] = record["id"]
    need(observed.keys() == expected.keys() and len(set(observed.values())) == len(expected)
         and sorted(observed.values()) == helper.job_ids(owner, journal), "incomplete controller inventory")
    report["owners"] = [{"idempotency_key": key, "request_sha256": digest, "job_id": observed[key]}
                        for key, digest in expected.items()]


def compare_on_port(args, helper, f, client, ssh, transport, cfg, journal, pair, inputs, preview, report):
    out, echo = args.output, args.output / "echo"
    captures, source, workload, choice, saved_sha = inputs
    listed = f.plan.verify_native(transport.list_tools())
    need(len(listed) == 12, "current HIA registration required")
    worker = helper.generic_call(transport, "effective_config", {}, journal)["hia_worker"]
    need(worker["host"] == "loopback" and worker["registered_contract"] == "default"
         and worker["worker_probe_performed"] is False and worker["installed_identity_verified"] is False
         and all(v is None or v is False for v in worker["selected_profiles"].values()),
         "wrong active configuration")
    report["configured"] = worker
    need(helper.job_ids(transport, journal) == [], "controller must start empty")
    report["empty_initial_inventory"] = True
    report["dispatched"] = {}
    echo.mkdir(mode=0o700)

    def fence():
        with fixture_git():
            observed = [helper.source_import_inventory(root) for root in (args.hepta_root, ROOT)]
        need(observed == report["imports"], "source import bytes changed")
        ssh.check_selection()

    def checked_call(tool, arguments):
        need(tool in f.CHECKED, "operation outside the object comparison")
        if tool == "hia_emit":
            need(arguments["output_kind"] == "object", "only object emission")
        fence()
        key, request_sha = operation(helper, cfg["hia_worker"], tool, arguments)
        need(report["dispatched"].setdefault(key, request_sha) == request_sha, "crossed operation")
        response = transport.call(tool, arguments)
        fence()
        return response

    with (echo / "calls.jsonl").open("xb") as log:
        helper.record(log, {"phase": "tools/list", "tools": listed})
        api = client.ToolClient(checked_call, journal=lambda event: helper.record(log, event))
        session = client.Session(api, prefix=client.campaign_binding(args.campaign_id)["request_prefix"])
        result = f.plan.run(session, pair, source, workload, choice, example=False, evaluate=False,
                            metric="artifact_bytes", m3_root=args.hepta_root, preview=preview)
        result.update(schema="hepta.runtime.agent-plan-comparison.v1", mode=f.MCP, source_check=pair,
                      campaign_id=args.campaign_id)
        with (echo / "report.json").open("xb") as stream:
            helper.record(stream, result)
    report["application_calls"] = len(api.records)
    report["registered_hia_tools"] = len(listed)
    prove_owners(helper, transport, cfg, api.records, journal, report)
    pins = pair["default_worker_installation"]
    emissions = [row for row in api.records if row["tool"] == "hia_emit"]
    need([r["arguments"]["codegen"]["kind"] for r in emissions] == ["canonical", "agent_plan"],
         "missing paired emissions")
    report["emissions"] = {}
    for label, row in zip(("canonical", "planned"), emissions):
        fence()
        observed = helper.retain_selected_worker_report(transport, cfg, row, pins, out, journal,
                                                        directory_name="owner-" + label)
        f.same(observed["worker"]["response"], row["response"], "different selected worker output")
        report["emissions"][label] = {"job_id": observed["owner"]["id"],
            "request_sha256": observed["worker"]["request_sha256"],
            "profile_sha256": observed["worker"]["profile_sha256"],
            "stdout": observed["capture"]["streams"]["stdout"]}
    fence()
    # Keep the feedback reader isolated. Its only data inputs are completed
    # application journals and reports. It has no transport or fixture handle.
    data = subprocess.check_output([sys.executable, "-I", "-B", HERE / "feedback.py",
        "--hepta-root", args.hepta_root, "--before", args.controls / "before",
        "--after", args.controls / "after", "--runtime-echo", echo], env=ENV, timeout=180)
    observed = f.parse(data)
    prior = f.parse(f.snapshot(args.controls / "feedback.json")[0])
    need(helper.digest(args.controls / "feedback.json") == saved_sha, "original feedback changed")
    f.same(observed["controls"], prior["controls"], "different control")
    for label in ("before", "after"):
        f.same(observed["trials"][label], prior["trials"][label], "original trial changed")
    replay = observed["trials"]["runtime_echo"]
    need(replay["tools_list_sha256"] == f.digest(f.wire(listed)) and replay["registered_hia_tools"] == 12
         and replay["campaign"] == args.campaign_id and replay["evaluation"] is None
         and replay["mode"] == f.MCP and set(replay["tools_called"]) == f.CHECKED,
         "missing verified comparison")
    with (out / "feedback.json").open("xb") as stream:
        stream.write(data)
    report["feedback_sha256"] = f.digest(data)
    report["calls_sha256"] = replay["calls_sha256"]
    report["tools_called"] = replay["tools_called"]
    report["planned_object_sha256"] = replay["planned"]["object_sha256"]


def reconcile(helper, transport, journal, report, cfg):
    # The same explicit, empty controller owns this fixture's work. Preserve
    # original identities and the bounded cancellation/wait cleanup on HOLD.
    jobs = helper.job_ids(transport, journal)
    final = report["terminal_jobs"] = []
    owned = set()
    for path in (Path(cfg["state_dir"]) / "jobs").glob("*.json"):
        record = json.loads(path.read_bytes())
        if record.get("host") == "loopback" and record.get("idempotency_key") in report["dispatched"]:
            owned.add(record["id"])
    for ident in jobs:
        try:
            need(ident in owned, "unexpected controller job")
            args = {"host": "loopback", "job_id": ident}
            status = helper.generic_call(transport, "process_status", args, journal)
            need(status.get("job_id") == ident, "unexpected owner status")
            if status.get("terminal_publication_confirmed") is not True:
                report["cleanup_errors"].append("unsettled original job")
                helper.generic_call(transport, "process_cancel", args, journal)
                status = helper.generic_call(transport, "process_wait", dict(args, timeout_seconds=30), journal)
            need(status.get("job_id") == ident and status.get("terminal_publication_confirmed") is True,
                 "unconfirmed terminal job")
            final.append(status)
            need(status.get("state") == "succeeded" and type(status.get("exit_code")) is int
                 and status["exit_code"] == 0, "unsuccessful original job")
        except BaseException as exc:
            report["cleanup_errors"].append("owner " + type(exc).__name__)
    if "owners" in report:
        need(jobs == sorted(r["job_id"] for r in report["owners"]), "final inventory changed")


def formal(args, helper, identity):
    out, private = destinations(args, helper)
    os.umask(0o077)
    out.mkdir(mode=0o700)
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.hia.feedback-loopback.v1", "status": "HOLD",
              "selection": identity, "environment_profile": PROFILE, "campaign": args.campaign_id,
              "operator_job_network_permission": args.allow_job_network,
              "external_network_isolation_proved": False, "target_invocations": 0,
              "production_deployed": False, "original_github_qualification_inherited": False,
              "cleanup_errors": []}
    cleanup = report["cleanup_errors"]
    transport = ssh = None
    helper.write_json(out / "started.json", report)
    journal = (out / "owner-calls.jsonl").open("xb")

    def finish(label, fn):
        try:
            fn()
        except BaseException as exc:
            cleanup.append(label + " " + type(exc).__name__)

    try:
        report["phase"] = "source"
        with fixture_git():
            report["imports"] = helper.prepare_source_imports(
                [args.hepta_root, ROOT], private / "qualification-import-cache")
        sys.path.insert(0, str(HERE))
        import feedback as f
        pair = f.plan.check_pair(args.hepta_root, observe_default_worker=True, capacity_v97_m3=True)
        f.source_record(pair)
        client = f.load_client(args.hepta_root)
        report["phase"] = "original_trials"
        inputs = selected_inputs(args, f, client)
        captures, source, workload, choice, report["prior_feedback_sha256"] = inputs
        sys.path.insert(0, str(args.hepta_root))
        preview = f.plan.checked_sidecar(pair, source, workload, args.controls / "after.hiamachine",
                                         args.controls / "after.preview.json")
        f.same(preview.plan, choice, "sidecar does not reproduce the recorded plan")
        need(f.digest(preview.object_bytes) == captures[1][1]["planned"]["object_sha256"]
             and preview.response_sha256 == captures[1][1]["text_review"]["preview_sha256"],
             "changed preview object")
        report["phase"] = "authorized_fixture"
        with fixture_git():
            ssh = helper.private_local_ssh_fixture(ROOT, args.expected_runtime_source, private, out, ENV)
        need(ssh.source_sha256 == identity["private_fixture_sha256"], "wrong fixture identity")
        ssh.start()
        ssh.check_selection()
        report["phase"] = "rust_stdio"
        cfg = configuration(args, ssh, pair["default_worker_installation"], private)
        path = out / "runtime-config.json"
        helper.write_json(path, cfg)
        report["config_sha256"] = helper.digest(path)
        need(checked_binary(args) == identity["runtime_binary"], "binary changed")
        transport = client.MCPStdio([str(args.runtime), "mcp", "--path", str(out),
            "--runtime-config", str(path)], cwd=ROOT, env=ssh.env, timeout=180)
        report["controller_pid"] = transport.process.pid
        report["initialize"] = transport.initialized
        report["phase"] = "object_comparison"
        compare_on_port(args, helper, f, client, ssh, transport, cfg, journal, pair, inputs, preview, report)
        need(helper.digest(path) == report["config_sha256"], "configuration changed")
        report["phase"] = "checked"
    except BaseException as exc:
        report["error_type"] = type(exc).__name__
        if isinstance(exc, Hold):
            report["reason"] = str(exc)
    finally:
        if transport is not None:
            if report.get("empty_initial_inventory"):
                finish("original jobs", lambda: reconcile(helper, transport, journal, report, cfg))
            finish("protocol", lambda: helper.write_json(out / "protocol.json", transport.protocol_records,
                                                         compact=True))
            finish("stdio", transport.close)
            report["controller_exit"] = transport.process.poll()
            if report["controller_exit"] != 0:
                cleanup.append("controller exit")
        if ssh is not None:
            finish("fixture", lambda: cleanup.extend(ssh.close()))
        finish("journal", journal.close)
    if report["phase"] == "checked" and not cleanup:
        try:
            closed = f.parse(f.snapshot(out / "private-local-ssh-cleanup.json")[0])
            need(closed["errors"] == [] and type(closed["original_daemon_returncode"]) is int,
                 "unconfirmed private fixture cleanup")
            report["fixture_cleanup_sha256"] = helper.digest(out / "private-local-ssh-cleanup.json")
            _, observed = admit(args)
            need(observed == identity, "source or binary changed")
            f.same(pair, f.plan.check_pair(args.hepta_root, observe_default_worker=True, capacity_v97_m3=True),
                   "Worker selection changed")
            report["sources_and_worker_rechecked"] = True
            report["status"] = "PASS"
        except BaseException as exc:
            report["phase"] = "final_identity"
            report["error_type"] = type(exc).__name__
    helper.write_json(out / "report.json", report, compact=True)
    return {"status": report["status"], "phase": report["phase"], "cleanup_errors": len(cleanup),
            "report_sha256": helper.digest(out / "report.json")}


def main(argv=None):
    args = options(sys.argv[1:] if argv is None else argv)
    if args is None:
        return 0
    helper, identity = admit(args)
    if args.mode == "preflight":
        sys.path.insert(0, str(HERE))
        import feedback as f
        f.plan.check_pair(args.hepta_root, observe_default_worker=False, capacity_v97_m3=True)
        _, _, _, _, prior = selected_inputs(args, f, f.load_client(args.hepta_root))
        print(json.dumps({"status": "PREFLIGHT_ONLY", "selection": identity, "prior_feedback_sha256": prior,
                          "sshd_started": False, "runtime_started": False, "worker_dispatched": False}))
        return 0
    summary = formal(args, helper, identity)
    print(json.dumps(summary))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        message = str(exc) if isinstance(exc, Hold) else type(exc).__name__
        print("Feedback loopback refused (" + message + ").", file=sys.stderr)
        raise SystemExit(1)
