#!/usr/bin/env python3
"""Bind partitioned original HIA CI routes to one Runtime build and full coverage."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess


ROUTES = ("native-main", "native-slot", "complete-pipeline")
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
COVERAGE = "config/hia-audited-route-coverage.json"
BUILD_COMMAND = ["cargo", "+1.95.0", "build", "--locked", "--all-features", "--bin", "hepta-runtime"]
STAGES = {"build", "cold", "language", "integration", "source_controls",
          "typed_installed", "typed_agent", "typed_selection", "complete_pipeline_controls",
          "complete_pipeline_api", "complete_pipeline_agent", "complete_pipeline_mcp",
          "complete_pipeline_object_consumer"}


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def read(path, limit):
    path = Path(path)
    require(path.resolve(strict=True) == path.absolute(), "input path traverses a symlink")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit,
                "input is not a bounded regular file")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    named = path.stat(follow_symlinks=False)
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) == getattr(named, key) for key in fields)
            and len(raw) == before.st_size, "input changed during read")
    return raw


def load(path, limit=262144):
    raw = read(path, limit)
    value = json.loads(raw)
    require(type(value) is dict, "JSON record must be an object")
    return value, {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())


def source_identity(root, expected):
    require(re.fullmatch(r"[0-9a-f]{40}", expected) is not None, "expected source is not a full commit")
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args], text=True).strip()
    require(git("rev-parse", "HEAD") == expected, "source commit changed")
    require(not git("status", "--porcelain", "--untracked-files=no"), "tracked source is dirty")
    return {"commit": expected, "tree": git("rev-parse", "HEAD^{tree}")}


def context(args):
    require(re.fullmatch(r"[1-9][0-9]*", args.run_id) is not None
            and re.fullmatch(r"[1-9][0-9]*", args.run_attempt) is not None, "invalid run identity")
    require(re.fullmatch(r"[0-9a-f]{40}", args.expected_hepta) is not None, "invalid Hepta identity")
    return {"repository": REPOSITORY, "run_id": args.run_id, "run_attempt": args.run_attempt,
            "runtime": source_identity(args.source, args.expected_runtime),
            "hepta_commit": args.expected_hepta}


def coverage(root):
    value, identity = load(Path(root) / COVERAGE)
    require(value["schema"] == "hepta.runtime.audited-route-coverage.v1", "unknown coverage schema")
    main, slot = (set(value["native_route_checks"][name]) for name in ROUTES[:2])
    require(len(main) == 119 and len(slot) == 17 and len(main | slot) == 123
            and len(main & slot) == 13 and len(value["native_route_checks"]["native-main"]) == 119
            and len(value["native_route_checks"]["native-slot"]) == 17, "original native assertion coverage changed")
    for name, key in (("hia_native_helper_mcp_integration.py", "native_driver_sha256"),
                      ("hia_complete_pipeline_mcp_integration.py", "pipeline_driver_sha256")):
        require(sha256(read(Path(root) / "tests" / name, 1048576)).hexdigest() == value[key],
                "original integration driver changed; coverage requires a new review")
    return value, identity


def build_manifest(args):
    ctx = context(args)
    _, cov = coverage(args.source)
    binary = read(args.binary, 536870912)
    require(binary.startswith(b"\x7fELF"), "Runtime build is not an ELF file")
    manifest = {"schema": "hepta.runtime.audited-shared-build.v1", "context": ctx,
                "build_command": BUILD_COMMAND, "coverage": cov,
                "cargo_lock_sha256": sha256(read(args.source / "Cargo.lock", 8388608)).hexdigest(),
                "binary": {"name": "hepta-runtime", "bytes": len(binary),
                           "sha256": sha256(binary).hexdigest(), "executable_mode": "0755"}}
    write(args.manifest, manifest)
    print("manifest_sha256=" + sha256(encoded(manifest)).hexdigest())


def verify_manifest(manifest, expected_digest, ctx, cov):
    require(re.fullmatch(r"[0-9a-f]{64}", expected_digest) is not None, "invalid build manifest digest")
    require(sha256(encoded(manifest)).hexdigest() == expected_digest, "build manifest digest changed")
    require(manifest["schema"] == "hepta.runtime.audited-shared-build.v1"
            and manifest["context"] == ctx and manifest["coverage"] == cov
            and manifest["build_command"] == BUILD_COMMAND, "foreign build source, run or recipe")
    binary = manifest["binary"]
    require(binary["name"] == "hepta-runtime" and binary["executable_mode"] == "0755"
            and type(binary["bytes"]) is int and 0 < binary["bytes"] <= 536870912
            and re.fullmatch(r"[0-9a-f]{64}", binary["sha256"]) is not None, "invalid binary identity")


def verify_build(args):
    ctx = context(args)
    _, cov = coverage(args.source)
    manifest, identity = load(args.manifest)
    require(identity["sha256"] == args.expected_manifest, "downloaded manifest is not the producer output")
    verify_manifest(manifest, args.expected_manifest, ctx, cov)
    require(manifest["cargo_lock_sha256"] == sha256(read(args.source / "Cargo.lock", 8388608)).hexdigest(),
            "Cargo.lock differs from the producer checkout")
    binary = read(args.binary, 536870912)
    require(len(binary) == manifest["binary"]["bytes"]
            and sha256(binary).hexdigest() == manifest["binary"]["sha256"], "Runtime binary changed")
    return manifest, cov


def check_stages(stage, route, ctx):
    require(stage.get("schema") == "hepta.runtime.common-candidate-route-stages.v3"
            and stage.get("route") == route and stage.get("status") == "PASS", "route stages did not pass")
    require(stage.get("runtime_source") == ctx["runtime"]["commit"]
            and stage.get("hepta_source") == ctx["hepta_commit"]
            and stage.get("original_job_timeout_minutes") == 60, "stage identity or timeout changed")
    sections = [stage.get(name) for name in ("original_stage_outcomes", "typed_stage_outcomes",
                                             "complete_pipeline_stage_outcomes")]
    require(all(type(section) is dict for section in sections), "stage sections must be objects")
    keys = [set(section) for section in sections]
    require(sum(map(len, keys)) == 13 and all(keys[i].isdisjoint(keys[j])
            for i in range(3) for j in range(i + 1, 3)), "duplicate or missing stage across sections")
    outcomes = {key: value for section in sections for key, value in section.items()}
    omitted = {"integration"} if route == "complete-pipeline" else {
        "complete_pipeline_mcp", "complete_pipeline_object_consumer"}
    require(set(outcomes) == STAGES and all(value == ("skipped" if key in omitted else "success")
            for key, value in outcomes.items()), "missing, skipped or failed original stage")
    return outcomes


def check_report(report, checks, ctx, manifest, *, native=False, driver_sha=None):
    require(report.get("status") == "PASS" and report.get("cleanup_errors") == [],
            "original report is incomplete or cleanup failed")
    sources = report.get("sources")
    require(type(sources) is dict and sources == report.get("sources_after")
            and sources.get("runtime") == ctx["runtime"]
            and sources.get("hepta", {}).get("commit") == ctx["hepta_commit"]
            and re.fullmatch(r"[0-9a-f]{40}", sources.get("hepta", {}).get("tree", "")) is not None,
            "report source binding changed")
    require(report.get("runtime_binary_sha256") == manifest["binary"]["sha256"], "report used another Runtime binary")
    actual = report.get("checks")
    require(type(actual) is dict and set(actual) == set(checks)
            and all(value is True for value in actual.values()), "original assertion coverage is incomplete")
    if native:
        require(report.get("schema") == "hepta.runtime.hia-native-helper-integration.v1"
                and report.get("client_sha256") == driver_sha, "native driver identity changed")
    else:
        require(report.get("schema") == "hepta.runtime.complete-pipeline-source-mcp.v1", "unknown pipeline report")
    return sources["hepta"]


def route_receipt(args):
    manifest, cov_id = verify_build(args)
    cov, _ = coverage(args.source)
    ctx = manifest["context"]
    stage, stage_id = load(args.evidence / "hia-common-stage" / "stage-outcomes.json")
    outcomes = check_stages(stage, args.route, ctx)
    reports = {}
    checks = cov["pipeline_report_checks"] if args.route == "complete-pipeline" else {
        "hia-common-native": cov["native_route_checks"][args.route]}
    hepta = None
    for directory, expected in checks.items():
        report, identity = load(args.evidence / directory / "report.json", 268435456)
        observed = check_report(report, expected, ctx, manifest, native=args.route != "complete-pipeline",
                                driver_sha=cov["native_driver_sha256"])
        require(hepta is None or hepta == observed, "route reports use different Hepta trees")
        hepta = observed
        if directory == "hia-complete-pipeline-object-consumer":
            consumer = report.get("external_object_consumer", {})
            require(consumer.get("status") == "PASS" and consumer.get("generated_object_executed") is True,
                    "actual linked object consumer did not execute")
        reports[directory] = {**identity, "checks": sorted(expected)}
    value = {"schema": "hepta.runtime.audited-route-receipt.v1", "status": "PASS", "route": args.route,
             "build_manifest": manifest, "build_manifest_sha256": args.expected_manifest,
             "coverage": cov_id, "hepta": hepta, "stage_identity": stage_id,
             "stage_outcomes": outcomes, "original_reports": reports,
             "native_features": cov["native_route_features"].get(args.route, []),
             "single_runner_monolith_replayed": False, "production_deployed": False}
    write(args.output, value)


def aggregate_receipts(receipts, expected_manifest, ctx, cov, cov_id):
    require(len(receipts) == len(ROUTES) and {row.get("route") for row in receipts} == set(ROUTES),
            "missing or duplicate original route")
    first = receipts[0]["build_manifest"]
    verify_manifest(first, expected_manifest, ctx, cov_id)
    hepta = receipts[0]["hepta"]
    for row in receipts:
        require(row.get("schema") == "hepta.runtime.audited-route-receipt.v1" and row.get("status") == "PASS"
                and row["build_manifest"] == first and row["build_manifest_sha256"] == expected_manifest
                and row["coverage"] == cov_id and row["hepta"] == hepta, "foreign or mixed route receipt")
        route = row["route"]
        expected = cov["pipeline_report_checks"] if route == "complete-pipeline" else {
            "hia-common-native": cov["native_route_checks"][route]}
        require(set(row["original_reports"]) == set(expected)
                and all(row["original_reports"][key]["checks"] == sorted(value) for key, value in expected.items()),
                "receipt dropped an original assertion")
        require(row["native_features"] == cov["native_route_features"].get(route, []), "feature coverage changed")
        omitted = {"integration"} if route == "complete-pipeline" else {
            "complete_pipeline_mcp", "complete_pipeline_object_consumer"}
        require(set(row["stage_outcomes"]) == STAGES and all(value == ("skipped" if key in omitted else "success")
                for key, value in row["stage_outcomes"].items()), "aggregate contains an incomplete stage")
    require(hepta.get("commit") == ctx["hepta_commit"], "aggregate Hepta source changed")
    return {"schema": "hepta.runtime.audited-partitioned-qualification.v1", "status": "PASS",
            "context": ctx, "build_manifest_sha256": expected_manifest, "binary": first["binary"],
            "hepta": hepta, "routes": list(ROUTES), "native_original_assertion_union": 123,
            "qualification_scope": "all_declared_original_assertions_on_independent_runners",
            "single_runner_monolith_replayed": False, "historical_failures_reclassified": False,
            "production_deployed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "verify", "route", "aggregate"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--expected-runtime", required=True)
    parser.add_argument("--expected-hepta", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--expected-manifest")
    parser.add_argument("--route", choices=ROUTES)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--receipts", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.command == "build":
        build_manifest(args)
    elif args.command == "verify":
        verify_build(args)
    elif args.command == "route":
        route_receipt(args)
    else:
        cov, cov_id = coverage(args.source)
        paths = sorted(args.receipts.glob("*/route-receipt.json"))
        rows = [load(path)[0] for path in paths]
        result = aggregate_receipts(rows, args.expected_manifest, context(args), cov, cov_id)
        result["receipt_files"] = [{"name": str(path.relative_to(args.receipts)), **load(path)[1]} for path in paths]
        write(args.output, result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
