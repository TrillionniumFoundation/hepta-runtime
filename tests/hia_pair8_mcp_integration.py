#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify a Worker-to-local Pair8 handoff over real Rust stdio MCP and private SSH.

Use a clean selected Runtime and Hepta checkout with the reviewed test pair.
The Worker proves and returns Core snapshots. Only the separate local client
builds and rechecks the Pair8 ELF files. The explicit native option also
retains the ordinary Worker backend as a separate reference. No image loading, adoption or activation.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback

ENVIRONMENT = "private-local-ssh-v1"
DRIVER = "tests/hia_pair8_mcp_integration.py"
PAIR = "tests/fixtures/hia_pair8_source_pair.json"
OPERATOR_PAIR = "tests/fixtures/hia_pair8_operator_source_pair.json"
WORKER_PAIR = "tests/fixtures/hia_pair8_worker_source_pair.json"
PUBLICATION_PAIR = "tests/fixtures/hia_pair8_publication_source_pair.json"
NATIVE_PAIR = "tests/fixtures/hia_pair8_native_source_pair.json"
NATIVE_HELPER = "tests/hia_pair8_native_refinement.py"
V9_PAIR = "tests/fixtures/hia_pair8_scalar_v9_source_pair.json"
V9_HELPER = "tests/hia_pair8_scalar_v9.py"
BASELINE_PAIR = "tests/fixtures/hia_pair8_baseline_source_pair.json"
BASELINE_HELPER = "tests/hia_pair8_baseline.py"
PUBLICATION_HELPER = "tests/hia_pair8_worker_publication.py"
OPERATOR_HELPER = "tests/hia_pair8_operator_package.py"
CATALOG = "src/mcp/hia_tool_catalog.json"
CONTRACT = "deploy/contracts/hepta-hia-agent-native-v1.json"
HELPERS = ("tests/hia_native_helper_mcp_integration.py", "tests/hia_complete_pipeline_mcp_integration.py",
           "tests/hia_complete_pipeline_prepared_context.py")
INPUTS = (DRIVER, PAIR, CATALOG, CONTRACT, *HELPERS, "tests/hia_private_local_ssh.py",
          "tests/hia_offline_pair8.py", "tests/hia_offline_scalar_returns.py",
          "scripts/check_hia_source_pair.py", "scripts/sync_hia_catalog.py",
          "scripts/local_qualification.py", "scripts/source_byte_boundary.py", "scripts/qualification_path_fence.py")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(data):
    return sha256(data).hexdigest()


def argument_parser():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime", "runtime-source", "hepta", "output", "private-local-root"):
        p.add_argument("--" + name, required=True, type=Path)
    for name in ("runtime-source", "hepta-source", "runtime-binary-sha256"):
        p.add_argument("--expected-" + name, required=True)
    p.add_argument("--environment-profile", choices=[ENVIRONMENT], required=True)
    p.add_argument("--allow-private-local-sshd", action="store_true", required=True)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--operator-package", action="store_true",
                      help="Also qualify the separate operator package over a fresh private loopback")
    mode.add_argument("--worker-package-review", action="store_true",
                      help="Select the explicit retained-package Worker review protocol on private loopback")
    mode.add_argument("--worker-checked-publication", action="store_true",
                      help="After both private fixtures close, require the original Worker proofs for static publication")
    mode.add_argument("--worker-native-refinement", action="store_true",
                      help="Retain ordinary MCP emission and require the separate local Pair8 build and proof receipts")
    mode.add_argument("--worker-scalar-v9", action="store_true",
                      help="Also require the ordinary Worker to prove and return the retained v9 ELF via hia_verify")
    mode.add_argument("--worker-frozen-baseline", action="store_true",
                      help="Also bind a frozen ordinary baseline and its v9 proof to the retained specialist build")
    p.set_defaults(allow_disposable_sshd=False)
    return p


def scenario(args):
    if args.worker_frozen_baseline:
        return BASELINE_PAIR, (*INPUTS, BASELINE_PAIR, OPERATOR_HELPER, PUBLICATION_HELPER,
                               NATIVE_HELPER, V9_HELPER, BASELINE_HELPER)
    if args.worker_scalar_v9:
        return V9_PAIR, (*INPUTS, V9_PAIR, OPERATOR_HELPER, PUBLICATION_HELPER, NATIVE_HELPER, V9_HELPER)
    if args.worker_native_refinement:
        return NATIVE_PAIR, (*INPUTS, NATIVE_PAIR, OPERATOR_HELPER, PUBLICATION_HELPER, NATIVE_HELPER)
    if args.worker_checked_publication:
        return PUBLICATION_PAIR, (*INPUTS, PUBLICATION_PAIR, OPERATOR_HELPER, PUBLICATION_HELPER)
    selected = WORKER_PAIR if args.worker_package_review else OPERATOR_PAIR if args.operator_package else PAIR
    return selected, ((*INPUTS, selected, OPERATOR_HELPER) if selected != PAIR else INPUTS)


def reviewed_inputs(root, commit, names=INPUTS):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args], timeout=15)
    require(re.fullmatch("[a-f0-9]{40}", commit) and git("rev-parse", "HEAD").decode().strip() == commit,
            "Runtime source revision changed")
    tree = set(git("ls-tree", "-z", commit, "--", *names).split(b"\0"))
    result = {}
    for name in names:
        path = root / name
        require(path.resolve(strict=True) == path and path.is_file(), "redirected qualification input")
        raw = path.read_bytes()
        blob = sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(any(f"{mode} blob {blob}\t{name}".encode() in tree for mode in ("100644", "100755")),
                "qualification input differs from Git: " + name)
        result[name] = raw
    return result


def support_modules(root, admitted, helpers=HELPERS):
    for name in helpers:
        path = root / name
        spec = importlib.util.spec_from_file_location("pair8_" + path.stem, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(admitted[name], str(path), "exec"), module.__dict__)
        yield module


def project_pair(private, admitted, pair=PAIR):
    """Supply the original checker with three admitted files, leaving defaults untouched."""
    root = private / "research-pair"
    root.mkdir(mode=0o700)
    for name, target in ((pair, "config/hia-source-pair.json"), (CATALOG, CATALOG), (CONTRACT, CONTRACT)):
        path = root / target
        path.parent.mkdir(mode=0o700, parents=True)
        with path.open("xb") as out:
            out.write(admitted[name])
    return root


def configuration(hepta, output, private, target, pins):
    host = dict(execution_mode="operator", ssh_target=target, platform="linux",
        remote_state_dir=str(private / "owner-state"), allow_execute=True, allow_write=True,
        allow_job_network=True, allow_detached_fallback=False,
        allowed_read_path_prefixes=[str(hepta), str(output), str(private), str(Path(sys.executable).parent), "/usr/bin"],
        allowed_write_path_prefixes=[str(private), str(output)])
    profile = dict(pins, host="loopback", python_executable=sys.executable, working_directory=str(hepta),
        state_root=str(private / "worker-state"), artifact_roots=[str(output / "inputs")],
        timeout_seconds=120, memory_max_bytes=1073741824)
    return dict(hosts={"loopback": host}, state_dir=str(private / "controller-state"),
                controller_workspace_roots=[str(output)], hia_worker=profile)


def validate_reads(records, before, after, proof):
    """For this exact small fixture each of the three final reads fits in one UTF-8 page."""
    expected = ("describe read artifact artifact artifact context artifact candidate artifact candidate "
                "verify read read read").split()
    require([c["tool"] for c in records] == ["hia_" + k for k in expected]
            and all(c["response"]["status"] == "completed" for c in records), "incomplete Pair8 call sequence")
    a, b = (records[i]["response"]["result"]["candidate"] for i in (7, 9))
    verify = records[10]
    subject = verify["arguments"]
    require(subject["base_program"] == a and subject["candidate"] == b and a != b
            and subject["context"] == records[5]["response"]["result"]["context"], "wrong verification pair")
    claim, = (c for c in verify["response"]["result"]["checks"] if c["claim"] == "behavior_equivalence")
    require(claim["status"] == "proved" and claim["subject"]["candidate"] == b
            and claim["subject"]["base_program"] == a and claim["subject"]["context"] == subject["context"]
            and proof["base_sha256"] == a["sha256"] and proof["candidate_sha256"] == b["sha256"],
            "Worker equivalence does not cover both selected snapshots")
    for row, ref, payload in zip(records[-3:], (claim["evidence_artifact"], a, b), (proof, before, after), strict=True):
        page = row["response"]["result"]
        require(row["arguments"]["artifact"] == page["artifact"] == ref and "cursor" not in row["arguments"]
                and page["encoding"] == "utf8" and page["next_cursor"] is None, "unexpected artifact page")
        raw = page["content"].encode()
        require(digest(raw) == ref["sha256"] and (raw == payload if type(payload) is bytes else json.loads(raw) == payload),
                "issued bytes changed at the client boundary")


def retain_owner(support, common, custody, transport, config, pins, row, output, journal, index):
    """Reconcile the original process input and terminal with its exact Worker reply."""
    name = f"worker-{index:02}-{row['tool']}"
    captured = support.retain_selected_worker_report(transport, config, row, pins, output, journal, directory_name=name)
    owner, worker = captured["owner"], captured["worker"]
    job = owner["id"]
    require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job) and owner["launch_state"] == "launched"
            and owner["host"] == "loopback" and owner["execution_mode"] == "operator", "unexpected original owner")
    remote = Path(config["hosts"]["loopback"]["remote_state_dir"]) / "jobs" / job
    require(owner["remote_job_dir"] == str(remote), "original process directory changed")
    process_raw = custody.read_original(remote / "request.json")
    stdin = custody.read_original(remote / "stdin.bin", limit=512 << 10)
    process, body = map(common.decode_json, (process_raw, stdin))
    profile = config["hia_worker"]
    expected = dict(schema="hia-agent-worker-request-v1", tool=row["tool"], arguments=row["arguments"],
                    profile_sha256=digest(common.encoded(profile)), catalog_sha256=pins["catalog_sha256"])
    expected["request_sha256"] = digest(common.encoded(expected))
    require(stdin == common.encoded(expected) + b"\n" and body == expected
            and worker["request_sha256"] == expected["request_sha256"], "worker stdin is not the selected MCP call")
    argv = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", profile["state_root"]]
    for key in ("worker_sha256", "backend_sha256", "catalog_sha256"):
        argv += ["--expected-" + key.replace("_", "-"), pins[key]]
    argv += ["--artifact-root", profile["artifact_roots"][0], "--request-json-stdin"]
    expected_process = dict(args=argv, executable=profile["python_executable"], cwd=profile["working_directory"],
        env={"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": digest(common.encoded(row["arguments"]))},
        memory_max_bytes=1073741824, timeout_seconds=120, cpu_quota_percent=100, nice=0)
    require(all(process[k] == v for k, v in expected_process.items()) and process["job_id"] == job
            and process["job_dir"] == str(remote) and process["stdin_path"] == str(remote / "stdin.bin")
            and "stdin" not in process and process["execution_mode"] == "operator"
            and process["terminal_publication_protocol"] == 1, "original Worker command or limits changed")
    binding = dict(expected_process, stdin=stdin.decode(), host="loopback")
    require(process["request_digest"] == owner["request_digest"] == digest(common.encoded(binding)),
            "original process digest mismatch")
    custody.validate_terminal(captured["status"], job, process["launch_nonce"])
    custody.create(output / name / "request.json", process_raw)
    custody.create(output / name / "stdin.bin", stdin)
    common.write_json(output / name / "capture.json", captured)
    return dict(directory=name, owner=job, nonce=process["launch_nonce"], worker_request_sha256=worker["request_sha256"])


def local_stage(pair, custody, checkout, out, snapshots):
    """Only reached after the SSH fixture has closed and the owners survived restart."""
    import tempfile
    base, candidate, proof = snapshots
    out.mkdir(mode=0o700)
    (out / "empty").mkdir()
    before, after, obj, image = (out / n for n in ("base.hepta", "candidate.hepta", "pair.o", "pair.so"))
    custody.create(before, base)
    custody.create(after, candidate)
    build = pair.invoke(checkout, out, "build-pair8", before, after, "-o", image)
    native, claims = build["native"], build["claims"]
    custody.create(obj, bytes.fromhex(native["object_bytes_hex"]))
    hashes = dict(base=digest(base), candidate=digest(candidate),
                  object=digest(obj.read_bytes()), image=digest(image.read_bytes()))
    require(build["status"] == "verified_core_direct_native_bound"
            and native["encoder"] == "bounded-hia-core-vm" and native["object_writer"] == "hosted"
            and native["object_sha256"] == hashes["object"] and native["artifact_sha256"] == hashes["image"]
            and native["toolchain"]["sha256"] == build["binding"]["linker_sha256"]
            == digest(Path("/usr/bin/ld").read_bytes()) and native["text_bytes"] == len(pair.TEXT)
            and all(claims[k] is True for k in ("direct_machine_code", "final_artifact_bound",
                    "independent_final_image_refinement_checked"))
            and all(claims[k] is False for k in ("assembler_used", "llvm_codegen_used", "fallback_used",
                    "performance_qualified", "whole_language_soundness_proved", "native_execution_qualified")),
            "unexpected local producer or authority")
    queries = pair.validate(build, hashes, proof)
    directory = out / "queries"
    replay = pair.invoke(checkout, out, "recheck-pair8", before, after, "--object", obj, "--image", image,
                         "--query-directory", directory)
    require(replay["status"] == "verified" and replay["claims"]["artifact_executed"] is False
            and replay["claims"]["producer_reemission_used"] is False
            and replay["claims"]["fresh_core_equivalence_checked"] is True
            and replay["claims"]["fresh_final_image_checked"] is True
            and pair.validate(replay, hashes, proof) == queries, "fresh supplied-byte replay differs")
    results = pair.replay_queries(directory, queries)
    with tempfile.TemporaryDirectory(dir=out) as scratch:
        refusals = pair.mutations(checkout, Path(scratch), before, after, obj, image)
    for key, path in zip(("base", "candidate", "object", "image"), (before, after, obj, image), strict=True):
        require(digest(path.read_bytes()) == hashes[key], "Pair8 subject changed")
    for name, value in (("build", build), ("recheck", replay), ("behavior", proof)):
        custody.create(out / (name + ".json"), custody.encoded(value) + b"\n")
    return dict(sha256=hashes, text_hex=pair.TEXT.hex(), encoder=native["encoder"],
                object_writer=native["object_writer"], linker_sha256=native["toolchain"]["sha256"],
                recheck_claims=replay["claims"], results=results, refused=refusals)


def verify_replay(support, custody, transport, journal, calls, owners, *, expected=14):
    """Reopen stdio, replay the exact operands and proof, then reconcile all selected terminals."""
    ids = sorted(row["owner"] for row in owners)
    require(len(ids) == len(set(ids)) == len(calls) == expected
            and support.job_ids(transport, journal) == ids, "missing or extra original owners")
    for row in calls:
        require(transport.call(row["tool"], row["arguments"]) == row["response"],
                "restart changed an original response")
    statuses = []
    for original in owners:
        job = original["owner"]
        status = support.generic_call(transport, "process_status", dict(host="loopback", job_id=job), journal)
        custody.validate_terminal(status, job, original["nonce"])
        statuses.append(status)
    require(support.job_ids(transport, journal) == ids, "restart launched a replacement Worker")
    return statuses


def main(argv=None):
    args = argument_parser().parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode, "run this qualifier with Python -I -B")
    rt, binary, hepta = (p.resolve(strict=True) for p in (args.runtime_source, args.runtime, args.hepta))
    require(Path(__file__).resolve() == rt / DRIVER, "driver must be the selected Runtime source")
    selected, inputs = scenario(args)
    worker_review = selected in (WORKER_PAIR, PUBLICATION_PAIR, NATIVE_PAIR, V9_PAIR, BASELINE_PAIR)
    admitted = reviewed_inputs(rt, args.expected_runtime_source, inputs)
    support, common, custody = support_modules(rt, admitted)
    root = support.private_local_workspace(args, os.environ)
    selection = common.decode_json(admitted[selected])
    require(selection["hepta_source_sha"] == args.expected_hepta_source, "different Hepta research pair")
    require(digest(binary.read_bytes()) == args.expected_runtime_binary_sha256, "different Runtime binary")
    output = args.output.resolve()
    require(output != root and output.is_relative_to(root) and not output.is_relative_to(rt)
            and not output.is_relative_to(hepta), "select a new private output outside either source checkout")
    os.umask(0o077)
    private = output.with_name(output.name + ".private")
    for folder in (output, private, output / "inputs"):
        folder.mkdir(mode=0o700)
    report = dict(schema="hepta.runtime.pair8-mcp.v1", status="STARTED", checks={}, transport_sessions=[],
        environment_profile=ENVIRONMENT, runtime_binary_sha256=args.expected_runtime_binary_sha256,
        qualification_inputs={k: digest(v) for k, v in admitted.items()},
        scope=dict(transport="Rust_stdio_MCP_private_loopback_SSH", worker_pair8_emission=False,
                   local_cli=True, image_executed=False, deployment_authority=False, production_deployed=False,
                   whole_worker_native=False, whole_language_soundness_proved=False, performance_qualified=False))
    started = time.monotonic_ns()
    ssh = transport = client = None
    journal = (output / "calls.jsonl").open("xb")
    errors = []
    phase, workspace = report, output
    config_path = workspace / "runtime-config.json"

    def save():
        if client is not None:
            phase["calls"] = client.records
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        common.write_json(output / "report.json", report)

    def sources():
        return dict(runtime=support.source_identity(rt, args.expected_runtime_source),
                    hepta=support.source_identity(hepta, args.expected_hepta_source))

    def check():
        require([support.source_import_inventory(path) for path in (hepta, rt)] == report["python_source_imports"]
                and digest(custody.read_original(config_path)) == phase["config_sha256"],
                "source imports or Runtime configuration changed")
        ssh.check_selection()

    def check_binary():
        require(digest(binary.read_bytes()) == report["runtime_binary_sha256"], "Runtime binary changed")

    def connect():
        check()
        check_binary()
        actual = MCPStdio([str(binary), "mcp", "--path", str(workspace), "--runtime-config", str(config_path)],
                          cwd=rt, env=ssh.env, timeout=180)
        try:
            check()
            return common.PrivateTransport(actual, check)
        except BaseException:
            actual.close()
            raise

    def disconnect():
        nonlocal transport
        if transport is not None:
            active, transport = transport, None
            try:
                phase["transport_sessions"].append(dict(initialize=active.initialized,
                    protocol=active.protocol_records, stderr=active.stderr()))
            finally:
                active.close()
            save()

    def close_ssh():
        nonlocal ssh
        if ssh is not None:
            active, ssh = ssh, None
            errors.extend(active.close())

    try:
        save()
        report["sources"] = sources()
        report["python_source_imports"] = support.prepare_source_imports([hepta, rt], private / "import-cache")
        sys.path[:0] = [str(rt / "scripts"), str(rt / "tests"), str(hepta / "tools")]
        from check_hia_source_pair import check_pair
        from hia_mcp_catalog import verify_native
        projected = project_pair(private, admitted, selected)
        report["pair"] = check_pair(hepta, runtime_root=projected, observe_default_worker=True)
        pins = report["pair"]["default_worker_installation"]
        require(pins == selection["default_worker_installation"] and report["pair"]["source_bytes_checked"] is True,
                "ordinary Worker installation differs")
        from hia_agent_native_qualification import ToolClient, MCPStdio
        import hia_offline_pair8 as pair
        report["checks"]["exact_source_pair_and_ordinary_installation"] = True
        ssh = support.private_local_ssh_fixture(rt, args.expected_runtime_source, private, output, os.environ)
        report["private_local_ssh_fixture_sha256"] = ssh.source_sha256
        ssh.start()
        config = configuration(hepta, output, private, ssh.target, pins)
        common.bind_private_ssh(ssh, private, config["hosts"]["loopback"])
        raw = common.encoded(config) + b"\n"
        custody.create(config_path, raw)
        report["config_sha256"] = digest(raw)
        transport = connect()
        report["tools_list"] = transport.list_tools()
        verify_native(report["tools_list"])
        report["checks"]["registered_family_private_ssh"] = True
        client = ToolClient(transport.call, catalog_path=hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                            journal=lambda event: support.record(journal, event))
        snapshots = pair.worker_snapshots(client, config["hia_worker"], hepta)
        validate_reads(client.records, *snapshots)
        native = scalar = baseline = None
        expected_owners = 14
        if selected in (NATIVE_PAIR, V9_PAIR, BASELINE_PAIR):
            native, = support_modules(rt, admitted, (NATIVE_HELPER,))
            native.collect(common, client, pins)
            expected_owners = native.COUNT
            report["checks"]["ordinary_emit_verify_and_exact_receipt_reads"] = True
        if selected in (V9_PAIR, BASELINE_PAIR):
            scalar, = support_modules(rt, admitted, (V9_HELPER,))
            scalar.collect(common, native, client, pins)
            expected_owners = scalar.COUNT
            report["checks"]["explicit_v9_worker_profile_receipt_and_five_query_reads"] = True
        if selected == BASELINE_PAIR:
            baseline, = support_modules(rt, admitted, (BASELINE_HELPER,))
            baseline.collect(common, native, scalar, client, pins)
            expected_owners = baseline.COUNT
            report["checks"]["frozen_baseline_equivalence_and_v9_worker_originals"] = True
        report["checks"]["admission_equivalence_and_exact_core_reads"] = True
        owners = report["original_owners"] = []
        for index, row in enumerate(client.records):
            owners.append(retain_owner(support, common, custody, transport, config, pins, row, output, journal, index))
        report["checks"]["all_worker_stdin_reports_and_original_terminals"] = True
        disconnect()
        transport = connect()
        report["replayed_terminals"] = verify_replay(support, custody, transport, journal, client.records,
            owners, expected=expected_owners)
        report["checks"]["restart_exact_responses_original_owners_no_new_jobs"] = True
        disconnect()
        close_ssh()
        require(not errors, "private SSH cleanup incomplete")
        report["checks"]["private_ssh_closed_before_client_build"] = True
        save()
        check_binary()
        require(sources() == report["sources"] and reviewed_inputs(rt, args.expected_runtime_source, inputs) == admitted,
                "selected sources changed before handoff")
        report["local"] = local_stage(pair, custody, hepta, output / "local", snapshots)
        report["checks"]["pair8_build_fresh_recheck_queries_and_refusals"] = True
        if native is not None:
            prior = report if scalar is None else dict(report, calls=report["calls"][:native.COUNT])
            report["ordinary_native"] = native.verify_ordinary(common, custody, output, prior, pins, hepta)
            report["checks"]["ordinary_worker_supplied_v9_elf_independent_client_proof"] = True
        if scalar is not None:
            prior = report if baseline is None else dict(report, calls=report["calls"][:scalar.COUNT])
            report["scalar_v9"] = scalar.verify(common, custody, native, output, prior, pins, hepta)
            report["checks"]["worker_v3_matches_exact_client_elf_and_query_bytes"] = True
        if selected != PAIR:
            # The first daemon and both stdio sessions have already closed. A
            # fresh state root keeps the original Worker inventory intact.
            save()
            journal.close()
            client = None
            operator, = support_modules(rt, admitted, (OPERATOR_HELPER,))
            workspace, isolated = output / "operator", private / "operator"
            for folder in (workspace, isolated, workspace / "inputs"):
                folder.mkdir(mode=0o700)
            journal = (workspace / "calls.jsonl").open("xb")
            schema = "hepta.runtime.pair8-worker-mcp.v1" if worker_review else "hepta.runtime.pair8-operator-mcp.v1"
            phase = report["worker_package" if worker_review else "operator_package"] = dict(
                schema=schema, transport_sessions=[], profile=operator.PROFILE, worker_opaque_artifact_only=not worker_review,
                worker_package_verification=worker_review, explicit_operator_process=True,
                image_executed=False, deployment_authority=False)
            if worker_review:
                phase.update(ordinary_hia_verify_used_for_package=False, publication_or_execution_authority=False)
            check_binary()
            raw, expected = operator.prepare(common, custody, hepta, output / "local", report["local"], snapshots)
            phase["expected_review"] = expected
            report["checks"]["operator_package_bound_to_issued_subjects_and_queries"] = True
            require(sources() == report["sources"] and reviewed_inputs(rt, args.expected_runtime_source, inputs) == admitted,
                    "selected inputs changed before package transport")
            config_path = workspace / "runtime-config.json"
            ssh = support.private_local_ssh_fixture(rt, args.expected_runtime_source, isolated, workspace, os.environ)
            require(ssh.source_sha256 == report["private_local_ssh_fixture_sha256"], "different SSH fixture")
            ssh.start()
            config = configuration(hepta, workspace, isolated, ssh.target, pins)
            common.bind_private_ssh(ssh, isolated, config["hosts"]["loopback"])
            config_raw = common.encoded(config) + b"\n"
            custody.create(config_path, config_raw)
            phase["config_sha256"] = digest(config_raw)
            transport = connect()
            phase["tools_list"] = transport.list_tools()
            verify_native(phase["tools_list"])
            client = ToolClient(transport.call, catalog_path=hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                                journal=lambda event: support.record(journal, event))
            if worker_review:
                cases = operator.worker_roundtrip(client, common, pins, raw, expected)
            else:
                recovered = operator.roundtrip(client, common, pins, raw)
                cases = operator.controls(common, recovered, expected)
            phase["calls"] = client.records
            phase["original_owners"] = [retain_owner(support, common, custody, transport, config, pins,
                row, workspace, journal, index) for index, row in enumerate(client.records)]
            report["checks"]["worker_review_both_packages_upload_readback_and_owners" if worker_review
                             else "package_opaque_worker_bytes_and_original_owners"] = True
            operator.run(support, common, custody, transport, journal, config, workspace, phase, cases,
                         worker_review=worker_review)
            report["checks"]["worker_review_verified_and_rehashed_proof_refused" if worker_review
                             else "operator_process_verified_and_rehashed_proof_refused"] = True
            disconnect()
            transport = connect()
            operator.run(support, common, custody, transport, journal, config, workspace, phase, cases,
                         worker_review=worker_review, restart=True)
            report["checks"]["package_restart_retained_six_workers_two_worker_reviews" if worker_review
                             else "package_restart_retained_four_workers_two_verifiers"] = True
            disconnect()
            close_ssh()
            require(not errors and custody.read_original(output / "local/supplied.json") == raw
                    and reviewed_inputs(rt, args.expected_runtime_source, inputs) == admitted,
                    "package fixture cleanup incomplete or inputs changed")
            report["checks"]["operator_package_fixture_closed"] = True
            if selected in (PUBLICATION_PAIR, NATIVE_PAIR, V9_PAIR, BASELINE_PAIR):
                require(transport is None and ssh is None and sources() == report["sources"],
                        "unclosed private fixture or changed publication source")
                publication, = support_modules(rt, admitted, (PUBLICATION_HELPER,))
                core_report = report if native is None else dict(report, calls=report["calls"][:14])
                report["static_publication"] = publication.run(common, custody, hepta, output, private, core_report, pins)
                require(reviewed_inputs(rt, args.expected_runtime_source, inputs) == admitted,
                        "publication inputs changed")
                report["checks"]["original_core_and_worker_review_required_for_static_publication"] = True
                report["checks"]["wrong_core_pin_and_rehashed_worker_report_refused"] = True
                if native is not None:
                    report["native_refinement"] = native.issue_and_recheck(common, custody, hepta, output,
                                                                          private, report, pins)
                    require(reviewed_inputs(rt, args.expected_runtime_source, inputs) == admitted,
                            "native qualification inputs changed")
                    report["checks"]["local_pair8_native_build_receipt_and_refinement_replayed"] = True
                    report["checks"]["wrong_native_receipt_pins_refused"] = True
                if baseline is not None:
                    report["frozen_baseline"] = baseline.recheck(common, custody, native, scalar, hepta,
                                                                  output, private, report, pins)
                    require(reviewed_inputs(rt, args.expected_runtime_source, inputs) == admitted,
                            "baseline qualification inputs changed")
                    report["checks"]["frozen_baseline_client_v3_and_retained_build_bound"] = True
                    report["checks"]["wrong_baseline_receipt_pins_refused"] = True
        report["sources_after"] = sources()
        require(report["sources_after"] == report["sources"]
                and check_pair(hepta, runtime_root=projected, observe_default_worker=True) == report["pair"],
                "source or installation drifted")
        check_binary()
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = dict(type=type(exc).__name__, message=str(exc), traceback=traceback.format_exc())
    finally:
        if transport is not None and report["status"] != "PASS":
            try:
                for job in support.job_ids(transport, journal):
                    params = dict(host="loopback", job_id=job)
                    status = support.generic_call(transport, "process_status", params, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        support.generic_call(transport, "process_cancel", params, journal)
                        status = support.generic_call(transport, "process_wait", dict(params, timeout_seconds=30), journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        errors.append("unconfirmed original job: " + job)
                    if status.get("state") != "succeeded":
                        support.retain_failed_worker_output(transport, job, workspace, journal, directory_name="failed-" + job)
            except Exception as exc:
                errors.append("original owner reconciliation: " + str(exc))
        for action in (disconnect, close_ssh, journal.close):
            try:
                action()
            except Exception as exc:
                errors.append(str(exc))
        report["cleanup_errors"] = errors
        if errors:
            report["status"] = "HOLD"
        save()
    print(json.dumps(dict(status=report["status"], checks=report["checks"], elapsed_ns=report["elapsed_ns"])))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
