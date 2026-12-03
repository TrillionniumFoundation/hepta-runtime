#!/usr/bin/env python3
"""Select an exact current source tuple; never infer an absent distribution.

Admission is not execution qualification. The original distribution, cold,
language, release and MCP readers remain mandatory after these identity checks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


CONTRACT_PATH = ".github/hia-common-source-tuple.json"
CATALOG_PATH = "src/mcp/hia_tool_catalog.json"
CURRENT_CANDIDATE_PATH = ".github/hia-current-native-candidate.json"
LEGACY_PROFILE = "legacy_add_only_bootstrap_distribution"
CURRENT_PROFILE = "committed_seven_roots_and_derived_native_frontend"


def require(value, message):
    if not value:
        raise ValueError(message)


def strict_json(raw):
    def fields(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field: " + key)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=fields)


def pin(value, digits=40):
    return (type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % digits, value)
            is not None and value != "0" * digits)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git(root, *arguments):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), *arguments],
        stderr=subprocess.PIPE, timeout=30)


def identity(root, expected):
    require(pin(expected), "full lowercase source commit required")
    actual = git(root, "rev-parse", "HEAD").decode().strip()
    require(actual == expected, "source checkout is not the selected commit")
    require(not git(root, "status", "--porcelain", "--untracked-files=no").strip(),
            "selected checkout has modified tracked source")
    return {"commit": actual, "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()}


def contract(raw):
    value = strict_json(raw)
    require(type(value) is dict, "invalid common source tuple contract")
    schema = value.get("schema")
    keys = {"schema", "target", "current", "historical_references"}
    if schema == "hepta.runtime.common-native-source-tuple.v2":
        keys.add("profile")
        require(value.get("profile") == CURRENT_PROFILE, "unsupported current qualification profile")
    else:
        require(schema == "hepta.runtime.common-native-source-tuple.v1",
                "invalid common source tuple contract")
    require(set(value) == keys and value["target"] == "linux-x86_64",
            "invalid common source tuple contract")
    current = value["current"]
    require(type(current) is dict and set(current) == {"hepta_source", "bootstrap_distribution"},
            "invalid current tuple inventory")
    source = current["hepta_source"]
    require(type(source) is dict and set(source) == {"commit", "tree", "catalog_sha256"}
        and pin(source["commit"]) and pin(source["tree"]) and pin(source["catalog_sha256"], 64),
        "current source requires exact commit, tree and catalog SHA256")
    distribution = current["bootstrap_distribution"]
    if distribution is not None:
        require(type(distribution) is dict and set(distribution) == {"commit", "tree", "parent"}
            and all(pin(distribution[key]) for key in distribution)
            and distribution["commit"] != source["commit"]
            and distribution["parent"] == source["commit"],
            "current distribution must declare its exact tree and sole source parent")
    history = value["historical_references"]
    require(type(history) is list, "historical tuples must be an explicit list")
    seen = set()
    for row in history:
        require(type(row) is dict and set(row) == {
            "hepta_source_commit", "bootstrap_distribution_commit"}
            and all(pin(row[key]) for key in row)
            and row["hepta_source_commit"] != row["bootstrap_distribution_commit"],
            "invalid historical reference tuple")
        pair = (row["hepta_source_commit"], row["bootstrap_distribution_commit"])
        require(pair not in seen, "duplicate historical reference tuple")
        seen.add(pair)
    return value


def select_tuple(value, event, requested_source, requested_distribution):
    require(event in {"push", "pull_request", "workflow_dispatch"}, "unsupported trigger event")
    current = value["current"]
    source, distribution = current["hepta_source"], current["bootstrap_distribution"]
    kind = "current_candidate"
    profile = value.get("profile", LEGACY_PROFILE)
    if event == "workflow_dispatch":
        require(pin(requested_source) and pin(requested_distribution)
                and requested_source != requested_distribution,
                "manual invocation requires two distinct full lowercase commits")
        if distribution is None or (requested_source, requested_distribution) != (
                source["commit"], distribution["commit"]):
            source = {"commit": requested_source, "tree": None, "catalog_sha256": None}
            distribution = {"commit": requested_distribution, "tree": None, "parent": requested_source}
            historical = {"hepta_source_commit": requested_source,
                          "bootstrap_distribution_commit": requested_distribution}
            kind = ("historical_reference" if historical in value["historical_references"]
                    else "explicit_manual_tuple")
            profile = LEGACY_PROFILE
    return {"classification": kind, "qualification_profile": profile, "hepta_source": source,
            "bootstrap_distribution": distribution}


def current_candidate_contract(raw, selected):
    require(selected["qualification_profile"] == CURRENT_PROFILE
            and selected["classification"] == "current_candidate",
            "current qualification requires the explicit committed candidate")
    distribution = selected["bootstrap_distribution"]
    expected = {"schema": "hepta.runtime.current-native-candidate.v1",
        "profile": CURRENT_PROFILE, "target": "linux-x86_64",
        "hepta": {"commit": distribution["commit"], "tree": distribution["tree"],
                  "catalog_sha256": selected["hepta_source"]["catalog_sha256"]}}
    require(strict_json(raw) == expected,
            "common tuple and installed candidate must bind the same D, tree, catalog and profile")
    return expected


def current_candidate_binding(root, expected_runtime, selected):
    raw = (root / CURRENT_CANDIDATE_PATH).read_bytes()
    require(raw == git(root, "show", expected_runtime + ":" + CURRENT_CANDIDATE_PATH),
            "installed candidate differs from the exact Runtime commit")
    expected = current_candidate_contract(raw, selected)
    return {"path": CURRENT_CANDIDATE_PATH, "sha256": sha(raw), "candidate": expected}


def write_report(path, value):
    with Path(path).open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True) + "\n")


def select(args):
    report = {"schema": "hepta.runtime.common-native-tuple-admission.v1", "status": "HOLD",
              "trigger_event": args.event, "runtime_source": None, "selection": None,
              "blockers": [], "qualification_executed": False,
              "installed_acceptance": {"status": "NOT_RUN", "runtime_source": None,
                  "hepta_source": None, "bootstrap_distribution": None,
                  "installed_image_sha256": None, "report_sha256": None}}
    try:
        root = Path(args.runtime_source).resolve(strict=True)
        report["runtime_source"] = identity(root, args.expected_runtime_source)
        raw = (root / CONTRACT_PATH).read_bytes()
        require(raw == git(root, "show", args.expected_runtime_source + ":" + CONTRACT_PATH),
                "source tuple differs from the exact Runtime commit")
        report["tuple_contract_sha256"] = sha(raw)
        value = contract(raw)
        selected = select_tuple(value, args.event, args.source, args.distribution)
        report["selection"] = selected
        report["historical_references"] = value["historical_references"]
        catalog = (root / CATALOG_PATH).read_bytes()
        require(catalog == git(root, "show", args.expected_runtime_source + ":" + CATALOG_PATH),
                "Runtime catalog differs from the selected commit")
        report["runtime_catalog_sha256"] = sha(catalog)
        distribution = selected["bootstrap_distribution"]
        report["installed_acceptance"].update(runtime_source=report["runtime_source"],
            hepta_source=selected["hepta_source"], bootstrap_distribution=distribution)
        if distribution is None:
            report["blockers"].append("current_source_has_no_published_bootstrap_distribution")
        expected_catalog = selected["hepta_source"]["catalog_sha256"]
        if expected_catalog is not None and expected_catalog != report["runtime_catalog_sha256"]:
            report["blockers"].append("current_hepta_and_runtime_catalog_bytes_differ")
        if selected["qualification_profile"] == CURRENT_PROFILE and distribution is not None:
            report["current_candidate_binding"] = current_candidate_binding(
                root, args.expected_runtime_source, selected)
        if not report["blockers"]:
            report["status"] = "ADMITTED"
            with Path(args.github_env).open("a", encoding="utf-8") as stream:
                stream.write("HEPTA_SOURCE_SHA=" + selected["hepta_source"]["commit"] + "\n")
                stream.write("HEPTA_BOOTSTRAP_DISTRIBUTION_SHA=" + distribution["commit"] + "\n")
            if args.github_output:
                with Path(args.github_output).open("a", encoding="utf-8") as stream:
                    stream.write("qualification_profile=" + selected["qualification_profile"] + "\n")
                    stream.write("hepta_source_sha=" + selected["hepta_source"]["commit"] + "\n")
                    stream.write("distribution_sha=" + distribution["commit"] + "\n")
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        report["status"] = "HOLD"
        report["blockers"].append(str(exc))
    write_report(args.output, report)
    if report["status"] != "ADMITTED":
        print("HOLD: " + "; ".join(report["blockers"]), file=sys.stderr)
        return 1
    return 0


def verify(args):
    admission = strict_json(Path(args.selection).read_bytes())
    require(admission["status"] == "ADMITTED", "source tuple was not admitted")
    selected = admission["selection"]
    expected_source, expected_distribution = (selected[name] for name in
        ("hepta_source", "bootstrap_distribution"))
    runtime = identity(args.runtime_source, admission["runtime_source"]["commit"])
    require(runtime == admission["runtime_source"], "Runtime tree differs from tuple admission")
    source = identity(args.hepta, expected_source["commit"])
    distribution = identity(args.distribution_root, expected_distribution["commit"])
    for expected, observed in ((expected_source, source), (expected_distribution, distribution)):
        require(expected["tree"] is None or observed["tree"] == expected["tree"],
                "checked out tree differs from the reviewed tuple")
    commit = git(args.distribution_root, "cat-file", "commit", distribution["commit"])
    parents = [row[7:].decode("ascii") for row in commit.split(b"\n\n", 1)[0].splitlines()
               if row.startswith(b"parent ")]
    require(parents == [source["commit"]], "actual distribution is not a direct sole child of F")
    catalog = (Path(args.hepta) / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes()
    require(catalog == (Path(args.runtime_source) / CATALOG_PATH).read_bytes(),
            "actual Hepta and Runtime catalogs differ")
    require(sha(catalog) == admission["runtime_catalog_sha256"], "catalog changed after admission")
    require(expected_source["catalog_sha256"] is None
            or sha(catalog) == expected_source["catalog_sha256"], "Hepta catalog pin differs")
    profile = selected.get("qualification_profile", LEGACY_PROFILE)
    require(profile in {LEGACY_PROFILE, CURRENT_PROFILE}, "unknown selected qualification profile")
    require(not admission.get("current_candidate_binding") or profile == CURRENT_PROFILE,
            "current installed candidate cannot use a historical qualification profile")
    current_binding = None
    if profile == CURRENT_PROFILE:
        root = Path(args.runtime_source)
        raw = (root / CONTRACT_PATH).read_bytes()
        require(raw == git(root, "show", runtime["commit"] + ":" + CONTRACT_PATH)
                and sha(raw) == admission["tuple_contract_sha256"],
                "current tuple changed after admission")
        value = contract(raw)
        require(value.get("profile") == CURRENT_PROFILE
                and selected == select_tuple(value, "push", "", ""),
                "current qualification selection differs from the exact Runtime tuple")
        current_binding = current_candidate_binding(root, runtime["commit"], selected)
        require(current_binding == admission.get("current_candidate_binding"),
                "installed candidate binding changed after admission")
        require((Path(args.distribution_root) / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes()
                == catalog, "delivered current distribution catalog differs from F and Runtime")
    write_report(args.output, {"schema": "hepta.runtime.common-native-checkout-binding.v1",
        "status": "IDENTITIES_MATCHED", "classification": selected["classification"],
        "qualification_profile": profile, "current_candidate_binding": current_binding,
        "runtime_source": runtime, "hepta_source": source,
        "bootstrap_distribution": {**distribution, "parent": parents[0]},
        "catalog_sha256": sha(catalog), "tuple_contract_sha256": admission["tuple_contract_sha256"],
        "qualification_executed": False, "installed_acceptance": admission["installed_acceptance"]})
    return 0


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    choose = commands.add_parser("select")
    for name in ("runtime-source", "expected-runtime-source", "event", "github-env", "output"):
        choose.add_argument("--" + name, required=True)
    choose.add_argument("--source", default="")
    choose.add_argument("--distribution", default="")
    choose.add_argument("--github-output", default="")
    checked = commands.add_parser("verify")
    for name in ("selection", "runtime-source", "hepta", "distribution-root", "output"):
        checked.add_argument("--" + name, required=True)
    args = parser.parse_args()
    return select(args) if args.operation == "select" else verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
