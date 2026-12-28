# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Separate, explicit private-loopback tests for a checked Pair8 operator package.

The ordinary Worker stores and returns opaque bytes. A distinct original process
runs the operator's bounded supplied-byte checker. No image is executed.
"""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
import time


PROFILE = "u32-pair-select8.supplied-package.v1"
CLAIMS = dict(fresh_core_equivalence_checked=True, fresh_final_image_checked=True,
              producer_reemission_used=False, artifact_executed=False,
              loaded_bytes_bound=False, deployment_authority=False)
REFUSAL = dict(ok=False, code="E_HIA_PAIR8_PACKAGE",
               message="E_HIA_PAIR8_PACKAGE: fresh checked package differs")


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def same(api, left, right):
    require(api.encoded(left) == api.encoded(right), "changed typed package evidence")


def matches(api, row, **expected):
    same(api, {key: row[key] for key in expected}, expected)


def prepare(api, custody, hepta, directory, local, snapshots):
    """Package four admitted originals after closure of the first SSH fixture."""
    before, after, evidence = snapshots
    base, candidate, obj, image = [directory / name for name in ("base.hepta", "candidate.hepta", "pair.o", "pair.so")]
    target = directory / "supplied.json"
    command = [sys.executable, "-B", "-E", "-s", "-m", "hepta", "--bootstrap", "package-pair8",
               base, "--candidate", candidate, "--route", "standalone-hia", "--object", obj,
               "--image", image, "--output", target]
    result = subprocess.run(command, cwd=hepta, stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
        env=dict(HOME=str(directory), TMPDIR=str(directory), LC_ALL="C.UTF-8", PATH=str(directory / "empty")))
    require(result.returncode == 0 and not result.stderr, "explicit operator package failed")
    custody.create(directory / "package-receipt.json", result.stdout)
    receipt = api.decode_json(result.stdout)
    raw = custody.read_original(target, limit=65536)
    package = api.decode_json(raw)
    require(raw == api.encoded(package) + b"\n", "noncanonical operator package")
    inputs = {key: custody.read_original(path) for key, path in
              (("base", base), ("candidate", candidate), ("object", obj), ("image", image))}
    require((inputs["base"], inputs["candidate"]) == (before, after), "different Worker Core")
    hashes = {k: digest(v) for k, v in inputs.items()}
    same(api, hashes, local["sha256"])
    matches(api, package, schema="hepta.hia.pair8-supplied-package.v1", profile=PROFILE, claims=CLAIMS,
            subject_sha256=hashes, subjects={k: v.hex() for k, v in inputs.items()})
    core, = evidence["obligations"]
    machine = []
    for index, row in enumerate(local["results"]):
        path = directory / "queries" / f"{index:02}-{row['name']}.smt2"
        query = custody.read_original(path)
        require(digest(query) == row["query_sha256"], "changed supplied-image query")
        machine.append(dict(row, smt2=query.decode()))
    text_sha = digest(bytes.fromhex("89f039f70f42c7c3"))
    require(len(machine) == 5 and core["result"] == "unsat" and digest(core["smt2"].encode()) == core["smt2_sha256"],
            "unexpected original proof")
    matches(api, package["proof"], target="x86_64-unknown-linux-gnu", instruction_profile="u32-pair-select8.v1",
            entry_symbol="calculate", request=[2, 0], text_sha256=text_sha,
            core_checker_sha256=evidence["checker_sha256"], policy_sha256=evidence["policy_sha256"],
            solver={k: v for k, v in evidence["solver"].items() if k != "library_path"},
            core_queries=[dict(name="core_0", result="unsat", query_sha256=core["smt2_sha256"], smt2=core["smt2"])],
            machine_queries=machine)
    expected = dict(schema="hepta.hia.pair8-package-review.v1", ok=True, status="verified", profile=PROFILE,
                    package_sha256=digest(raw), package_bytes=len(raw), subject_sha256=hashes,
                    target="x86_64-unknown-linux-gnu", entry_symbol="calculate", request=[2, 0], text_sha256=text_sha,
                    core_queries=1, machine_queries=5, claims=CLAIMS, execution_authority=False, release_qualified=False)
    same(api, receipt, dict(expected, publication=dict(bytes=len(raw), sha256=digest(raw))))
    return raw, expected


def roundtrip(client, api, pins, raw):
    from hia_agent_native_qualification import Session

    session = Session(client, prefix="pair8-operator-package")
    same(api, session.manifest["installation"], pins)
    artifact = session.artifact(raw.decode())
    recovered = session.read(artifact)
    require(recovered == raw, "changed package after Worker read")
    validate_pages(api, client.records, raw, session.profiles["artifact"])
    return recovered


def validate_pages(api, records, raw, profile):
    require([x["tool"] for x in records] == ["hia_describe", "hia_read", "hia_artifact", "hia_read"]
            and all(x["response"]["status"] == "completed" for x in records), "unexpected package tool")
    upload, read = records[-2:]
    matches(api, upload["arguments"], source=dict(kind="utf8", text=raw.decode()), artifact_profile=profile)
    result = upload["response"]["result"]
    ref = result["artifact"]
    require(ref["sha256"] == digest(raw), "Worker did not retain the submitted bytes")
    same(api, result, dict(artifact=ref, byte_length=str(len(raw)),
                           content_admitted_as_program=False, execution_authority_granted=False))
    require("cursor" not in read["arguments"] and read["arguments"]["artifact"] == ref, "changed read authority")
    same(api, read["response"]["result"], dict(artifact=ref, encoding="utf8", content=raw.decode(), next_cursor=None))


def arguments(config, path, pin, name):
    profile = config["hia_worker"]
    host = config["hosts"]["loopback"]
    target = re.fullmatch(r"ssh://([a-zA-Z0-9_-]+)@127\.0\.0\.1:([1-9][0-9]{3,4})", host["ssh_target"])
    require(set(config["hosts"]) == {"loopback"} and profile["host"] == "loopback"
            and host["execution_mode"] == "operator" and host["platform"] == "linux"
            and target and target[1] != "root" and 1024 <= int(target[2]) <= 65535
            and profile["python_executable"] == sys.executable
            and len(config["controller_workspace_roots"]) == 1
            and host["allow_detached_fallback"] is False
            and host["ssh_config_file"] == str(Path(profile["state_root"]).parent / "ssh/ssh_config")
            and name in ("issued", "changed-proof")
            and path == Path(config["controller_workspace_roots"][0]) / (name + ".json")
            and re.fullmatch("[a-f0-9]{64}", pin), "private operator boundary changed")
    return dict(host="loopback", executable=profile["python_executable"],
        args=["-B", "-E", "-s", "-m", "hepta", "--bootstrap", "recheck-pair8-package", str(path),
              "--expected-sha256", pin],
        cwd=profile["working_directory"], env={}, timeout_seconds=120, cpu_quota_percent=100,
        memory_max_bytes=1073741824, nice=0, idempotency_key=f"pair8-review/{name}/{pin}")


def terminal(api, status, job, nonce, expected_code, length):
    require(type(expected_code) is int and expected_code in (0, 2)
            and re.fullmatch("[0-9a-f]{32}", nonce), "unexpected review control")
    matches(api, status, job_id=job, state="succeeded" if expected_code == 0 else "failed",
            launch_nonce=nonce, terminal_publication_protocol=1, exit_code=expected_code,
            automatic_retry=False, terminal_publication_confirmed=True, cancelled=False, timed_out=False,
            output_complete=True, output_durable=True, audit_recorded=True,
            log_synced=dict(stdout=True, stderr=True), log_truncated=dict(stdout=False, stderr=False),
            log_errors=dict(stdout=None, stderr=None),
            log_bytes=dict(stdout=dict(seen=length, stored=length), stderr=dict(seen=0, stored=0)))


def validate_owner(api, config, args, launch, previous):
    owner = launch["job"]
    job = owner["id"]
    require(type(job) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job),
            "unexpected review owner")
    host = config["hosts"]["loopback"]
    body = {k: v for k, v in args.items() if k != "idempotency_key"}
    binding = digest(api.encoded(dict(body, stdin=None)))
    matches(api, owner, host="loopback", ssh_target=host["ssh_target"], execution_mode="operator",
            cwd=args["cwd"], args=args["args"], env_keys=[], executable=args["executable"],
            request_digest=binding, request_fingerprint=int(binding[:16], 16),
            launch_state="launched", launch_error=None, system_jobctl=False,
            unit="hepta-runtime-job-" + job, idempotency_key=args["idempotency_key"],
            remote_job_dir=host["remote_state_dir"] + "/jobs/" + job)
    matches(api, launch, reused=previous is not None, audit_recorded=True)
    if previous is not None:
        matches(api, launch, retried_launch=False, launch=None)
        same(api, previous["owner"], owner)
    return owner


def review(support, api, custody, transport, journal, config, output, name, raw, expected, *, previous=None):
    path = output / (name + ".json")
    if previous is None:
        custody.create(path, raw)
    require(custody.read_original(path) == raw, "changed retained package")
    args = arguments(config, path, digest(raw), name)
    before = support.job_ids(transport, journal)
    if previous is not None:
        require(previous["owner"]["id"] in before, "missing original verifier")
    deadline = time.monotonic() + 120
    launch = support.generic_call(transport, "process_start", args, journal)
    owner = validate_owner(api, config, args, launch, previous)
    job = owner["id"]
    params = dict(host="loopback", job_id=job)
    status = support.generic_call(transport, "process_status", params, journal)
    while status.get("terminal_publication_confirmed") is not True:
        require(time.monotonic() < deadline and previous is None, "unconfirmed operator terminal")
        status = support.generic_call(transport, "process_wait", dict(params, timeout_seconds=30), journal)
    require(time.monotonic() <= deadline, "operator terminal outside observation budget")
    after = support.job_ids(transport, journal)
    require((after == before) if previous is not None else (job not in before and after == sorted([*before, job])),
            "unexpected replacement or additional job")
    owner_raw = custody.read_original(Path(config["state_dir"]) / "jobs" / (job + ".json"))
    same(api, api.decode_json(owner_raw), owner)
    process_raw = custody.read_original(Path(owner["remote_job_dir"]) / "request.json")
    process = api.decode_json(process_raw)
    require("stdin" not in process and "stdin_path" not in process, "unexpected process input")
    matches(api, process, **{k: v for k, v in args.items() if k not in ("host", "idempotency_key")},
            job_dir=owner["remote_job_dir"], job_id=job, unit=owner["unit"], execution_mode="operator",
            platform="linux", allow_detached_fallback=False, request_digest=owner["request_digest"],
            request_fingerprint=owner["request_digest"], terminal_publication_protocol=1)
    label = name + ("-replay" if previous is not None else "-original")
    capture = support.retain_failed_worker_output(transport, job, output, journal, directory_name=label)
    directory = output / label
    stdout = custody.read_original(directory / (job + ".stdout"), limit=8192)
    require(capture["status"] == "COMPLETE" and custody.read_original(directory / (job + ".stderr")) == b"",
            "incomplete operator transcript")
    terminal(api, status, job, process["launch_nonce"], 0 if name == "issued" else 2, len(stdout))
    same(api, api.decode_json(stdout), expected)
    require(custody.read_original(path) == raw, "package changed across review")
    custody.create(directory / "request.json", process_raw)
    custody.create(directory / "owner-record.json", owner_raw)
    observation = dict(owner=owner, status=status, capture=capture, outcome=expected, input_sha256=digest(raw),
                       owner_record_sha256=digest(owner_raw), request_sha256=digest(process_raw))
    if previous is not None:
        same(api, observation, previous)
    return observation


def controls(api, raw, expected):
    # Pin the changed package itself. Refusal must come from fresh regeneration,
    # not an outdated outer SHA or a malformed byte stream.
    altered = api.decode_json(raw)
    last = altered["proof"]["machine_queries"][-1]
    require(last["result"] == "unsat", "unexpected original proof")
    last["result"] = "sat"
    return (("issued", raw, expected), ("changed-proof", api.encoded(altered) + b"\n", REFUSAL))


def run(support, api, custody, transport, journal, config, output, phase, cases, *, restart=False):
    calls, owners = phase["calls"], phase["original_owners"]
    names = [owner["owner"] for owner in owners]
    require(len(calls) == len(owners) == len(set(names)) == 4, "wrong package owner count")
    if restart:
        names += [obs["owner"]["id"] for obs in phase["reviewers"]]
    require(support.job_ids(transport, journal) == sorted(names), "unexpected owner inventory")
    if restart:
        for row in calls:
            same(api, transport.call(row["tool"], row["arguments"]), row["response"])
        statuses = phase["replayed_terminals"] = []
        for owner in owners:
            params = dict(host="loopback", job_id=owner["owner"])
            status = support.generic_call(transport, "process_status", params, journal)
            custody.validate_terminal(status, owner["owner"], owner["nonce"])
            original = api.decode_json(custody.read_original(output / owner["directory"] / "capture.json"))
            same(api, original["status"], status)
            statuses.append(status)
    reviewers = phase["replayed_reviewers" if restart else "reviewers"] = []
    for index, (name, raw, expected) in enumerate(cases):
        previous = phase["reviewers"][index] if restart else None
        reviewers.append(review(support, api, custody, transport, journal, config, output, name, raw, expected,
                                previous=previous))
    if not restart:
        names += [x["owner"]["id"] for x in reviewers]
    require(len(names) == len(set(names)) == 6 and support.job_ids(transport, journal) == sorted(names),
            "operator package requires four Worker and two original verifier owners")
