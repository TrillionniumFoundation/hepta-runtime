# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Require the ordinary Core proof and separate Worker review after private fixture cleanup."""
from hashlib import sha256
import os
import re
import subprocess
import sys


def digest(raw):
    return sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def same(api, left, right):
    require(api.encoded(left) == api.encoded(right), "different typed publication evidence")


def expected_evidence(api, rows, pins, expected, original):
    """Derive every expected field from the previous tool responses and original review."""
    require(len(rows) == 14 and rows[10]["tool"] == "hia_verify", "missing original verification")
    first = rows[0]["response"]["result"]["manifest"]
    page = rows[1]["response"]["result"]
    contents = page["content"].encode()
    require(page["artifact"] == first and page["encoding"] == "utf8" and page["next_cursor"] is None
            and digest(contents) == first["sha256"], "different original discovery")
    manifest = api.decode_json(contents)
    same(api, manifest["installation"], pins)
    profile = manifest["resources"]["checked_release"]["sha256"]
    call = rows[10]
    response, args = call["response"], call["arguments"]
    request = digest(api.encoded(dict(tool="hia_verify", arguments=args)))
    receipt = response["result"]["verification_receipt"]["sha256"]
    claims = ["core_admission", "behavior_equivalence"]
    require(args["claims"] == claims and response["status"] == "completed"
            and response["request_id"] == "r-"+request and args["subject"] == {"kind": "core"}
            and all(re.fullmatch("[0-9a-f]{64}", pin) for pin in (profile, receipt)), "wrong Core request")
    proof = api.decode_json(rows[11]["response"]["result"]["content"].encode())
    core = dict(request_sha256=request, receipt_sha256=receipt, context_sha256=args["context"]["sha256"],
                claims=claims, verification_sha256=proof["verification_sha256"])
    review = original["outcome"]
    same(api, review["review"], expected)
    require(review["status"] == "verified" and review["installation"] == pins
            and review["package_sha256"] == expected["package_sha256"], "wrong original review")
    return dict(schema="hepta.hia.pair8-worker-evidence.v1", installation=pins, core_verification=core,
        checked_release_profile="hia-checked-release-v1", checked_release_sha256=profile,
        checked_release_available=False, required_claims=claims+["lowering_refinement"],
        outstanding=["adoption", "baseline_equivalence", "future_calls", "loaded_bytes", "native_refinement"],
        review_sha256=original["report_sha256"], review_request_sha256=review["request_sha256"],
        upload_request_sha256=review["upload_request_sha256"], package_sha256=review["package_sha256"],
        subject_sha256=expected["subject_sha256"], supplied_image_reverified=True,
        native_build_receipt_checked=False, loaded_bytes_bound=False, evaluation_baseline_bound=False,
        slot_adopted=False, execution_authority=False, deployment_authority=False, release_qualified=False)


def run(api, custody, hepta, output, private, report, pins):
    """Use only the two closed fixtures' retained files. No Runtime or SSH dispatch."""
    phase = report["worker_package"]
    require(phase["worker_package_verification"] is True
            and all(report["checks"][name] is True for name in (
                "private_ssh_closed_before_client_build", "operator_package_fixture_closed",
                "package_restart_retained_six_workers_two_worker_reviews",
                "restart_exact_responses_original_owners_no_new_jobs")), "incomplete private fixture lifecycle")
    original = phase["reviewers"][0]
    same(api, original, phase["replayed_reviewers"][0])
    return _publish(api, custody, hepta, output, private, report["calls"], pins, original, phase["expected_review"])


def _publish(api, custody, hepta, output, private, rows, pins, original, expected):
    owner = original["owner"]["id"]
    require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", owner), "invalid review owner")
    evidence = expected_evidence(api, rows, pins, expected, original)
    workspace, local = output/"operator", output/"local"
    request = workspace/"issued-original"/"stdin.bin"
    stdout = workspace/"issued-original"/(owner+".stdout")
    raw_stdout = custody.read_original(stdout, limit=8192)
    raw_request = custody.read_original(request, limit=4096)
    require(digest(raw_request) == original["stdin_sha256"] and digest(raw_stdout) == original["report_sha256"]
            and raw_stdout == api.encoded(original["outcome"])+b"\n", "changed review originals")
    draft = custody.read_original(local/"supplied.json", limit=65536)
    require(digest(draft) == expected["package_sha256"] and draft == custody.read_original(workspace/"issued.json"),
            "changed supplied package")
    folder = output/"static-publication"
    folder.mkdir(mode=0o700)
    target = folder/"checked.json"
    pack = ["package-pair8", local/"base.hepta", "--candidate", local/"candidate.hepta",
            "--route", "standalone-hia", "--object", local/"pair.o", "--image", local/"pair.so", "-o", target]
    verify = ["recheck-pair8-package", target, "--expected-sha256", digest(draft)]
    key = rows[10]["arguments"]["request_key"]
    receipt = evidence["core_verification"]["receipt_sha256"]

    def invoke(name, action, *, pin=receipt, capture=stdout, mark=digest(raw_stdout), error=None):
        args = [sys.executable, "-B", "-E", "-s", "-m", "hepta", "--bootstrap", *action,
                "--worker-state-root", private/"operator"/"worker-state", "--core-state-root", private/"worker-state",
                "--worker-artifact-root", workspace/"inputs", "--worker-review-request", request,
                "--worker-review-report", capture, "--expected-worker-review-sha256", mark,
                "--worker-verification-key", key, "--expected-core-receipt-sha256", pin]
        result = subprocess.run(args, cwd=hepta, stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
            env=dict(HOME=str(folder), TMPDIR=str(folder), LC_ALL="C.UTF-8", PATH=str(local/"empty")))
        require(result.returncode == (2 if error else 0) and not result.stderr and len(result.stdout) <= 16384,
                "unexpected local publication process result for "+name)
        custody.create(folder/(name+".json"), result.stdout)
        answer = api.decode_json(result.stdout)
        if error:
            same(api, answer, dict(ok=False, code="E_HIA_PAIR8_PACKAGE", message="E_HIA_PAIR8_PACKAGE: "+error))
            require(not os.path.lexists(target), "publication despite invalid evidence")
        else:
            expected_result = dict(expected, worker_release_evidence=evidence)
            if action == pack:
                expected_result["publication"] = dict(bytes=len(draft), sha256=digest(draft))
            same(api, answer, expected_result)
            require(custody.read_original(target) == draft, "changed static publication")
        return digest(result.stdout)

    changed = api.encoded(dict(original["outcome"], release_qualified=True))+b"\n"
    altered = folder/"altered.stdout"
    custody.create(altered, changed)
    results = dict(wrong_core=invoke("wrong-core", pack, pin="0"*64, error="different Core receipt"),
                   changed_review=invoke("changed-review", pack, capture=altered, mark=digest(changed),
                                         error="review report is not the fresh Worker result"),
                   published=invoke("published", pack), rechecked=invoke("rechecked", verify))
    require(custody.read_original(stdout) == raw_stdout and custody.read_original(request) == raw_request
            and custody.read_original(local/"supplied.json") == draft, "originals changed at final publication")
    return dict(schema="hepta.runtime.pair8-worker-publication.v1", worker_release_evidence=evidence,
                cli_report_sha256=results, published_bytes=len(draft), release_qualified=False,
                local_only=True, image_executed=False, deployment_authority=False)
