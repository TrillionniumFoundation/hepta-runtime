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
CURRENT_DISTRIBUTION_PROFILE = "committed-seven-roots-thirteen-delivery-v1"
CURRENT_TUPLE_SCHEMA = "hepta.runtime.common-native-source-tuple.v2"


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


CURRENT_SELECTOR_PATH = ".github/scripts/hia_common_candidate.py"
CURRENT_RUNTIME_PATHS = tuple(sorted((
    CURRENT_SELECTOR_PATH, CONTRACT_PATH, CATALOG_PATH, CURRENT_CANDIDATE_PATH,
)))
CURRENT_RUNTIME_SCOPE = "hepta.runtime.current-selector-input-scope.v1"


def current_git(root, *arguments):
    # This path can inspect the Git object graph and the two named committed
    # documents. It cannot refresh the index or read arbitrary worktree inputs.
    metadata = (arguments == ("rev-parse", "HEAD")
                or (len(arguments) == 2 and arguments[0] == "rev-parse"
                    and type(arguments[1]) is str and arguments[1].endswith("^{tree}")
                    and pin(arguments[1][:-7]))
                or (len(arguments) == 4 and arguments[:3] == ("ls-tree", "-r", "-z")
                    and pin(arguments[3])))
    document = (len(arguments) == 2 and arguments[0] == "show"
                and type(arguments[1]) is str and ":" in arguments[1]
                and pin(arguments[1].split(":", 1)[0])
                and arguments[1].split(":", 1)[1] in (CONTRACT_PATH, CATALOG_PATH))
    require(metadata or document, "current Git command is outside metadata and selected documents")
    environment = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0",
                       GIT_NO_REPLACE_OBJECTS="1", GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_GLOBAL="/dev/null")
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), *arguments],
        env=environment, stderr=subprocess.PIPE, timeout=30)


def current_metadata(root, expected):
    require(pin(expected), "full lowercase Runtime source commit required")
    actual = current_git(root, "rev-parse", "HEAD").decode("ascii").strip()
    require(actual == expected, "Runtime checkout is not the selected commit")
    tree = current_git(root, "rev-parse", expected + "^{tree}").decode("ascii").strip()
    require(pin(tree), "Runtime tree identity is incomplete")
    listing = current_git(root, "ls-tree", "-r", "-z", expected)
    entries = {}
    for row in listing.split(b"\0"):
        if not row:
            continue
        header, raw_name = row.split(b"\t", 1)
        mode, kind, blob = header.decode("ascii").split(" ")
        name = raw_name.decode("utf-8")
        require(name and not name.startswith("/") and "\\" not in name
                and all(part not in ("", ".", "..") for part in name.split("/"))
                and all(ord(character) >= 32 for character in name)
                and name not in entries and pin(blob) and kind in ("blob", "commit"),
                "complete Runtime Git metadata is malformed")
        entries[name] = {"mode": mode, "kind": kind, "blob": blob}
    require(entries and set(CURRENT_RUNTIME_PATHS) <= entries.keys(),
            "a selected Runtime input is missing from the committed tree")
    return ({"commit": actual, "tree": tree}, entries,
            {"bytes": len(listing), "sha256": sha(listing)})


def current_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def current_input(root, name, entry, directories):
    import stat
    require(name in CURRENT_RUNTIME_PATHS and entry["kind"] == "blob"
            and entry["mode"] in ("100644", "100755"),
            "physical Runtime input is outside the explicit ordinary-file scope")
    target = root / name
    descriptors = []
    try:
        descriptors.append(os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
        prefix = Path("/")
        for component in (None, *target.parts[1:-1]):
            if component is not None:
                descriptors.append(os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                           dir_fd=descriptors[-1]))
                prefix = prefix / component
            value = current_stamp(os.fstat(descriptors[-1]))
            # Unrelated changes outside Runtime are not Runtime source changes.
            observed = value if prefix == root or prefix.is_relative_to(root) else value[:5]
            key = str(prefix)
            require(key not in directories or directories[key] == observed,
                    "selected Runtime input ancestor changed")
            directories[key] = observed
        parent = descriptors[-1]
        descriptor = os.open(target.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=parent)
        descriptors.append(descriptor)
        before = os.fstat(descriptor)
        mode = 0o755 if entry["mode"] == "100755" else 0o644
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and stat.S_IMODE(before.st_mode) == mode and 0 < before.st_size <= 1 << 20,
                "selected Runtime input type, mode, links or size differs")
        chunks, size = [], 0
        while size <= before.st_size:
            block = os.read(descriptor, min(65536, before.st_size + 1 - size))
            if not block:
                break
            chunks.append(block)
            size += len(block)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size
                and current_stamp(before) == current_stamp(os.fstat(descriptor))
                == current_stamp(os.stat(target.name, dir_fd=parent, follow_symlinks=False)),
                "selected Runtime input changed during its complete read")
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(blob == entry["blob"], "selected Runtime bytes differ from the committed complete blob")
        return raw, current_stamp(before)
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def current_recheck(root, physical, directories):
    """Close the double-read observation with current no-follow path identities.

    The portable binding deliberately omits these host-specific stamps. They
    remain mandatory within each select/verify observation; this is not a lock.
    """
    for name in CURRENT_RUNTIME_PATHS:
        target = root / name
        descriptors = []
        try:
            descriptors.append(os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
            prefix = Path("/")
            for component in (None, *target.parts[1:-1]):
                if component is not None:
                    descriptors.append(os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                               dir_fd=descriptors[-1]))
                    prefix = prefix / component
                value = current_stamp(os.fstat(descriptors[-1]))
                observed = value if prefix == root or prefix.is_relative_to(root) else value[:5]
                require(directories.get(str(prefix)) == observed,
                        "selected Runtime input ancestor changed before final physical observation")
            parent = descriptors[-1]
            descriptor = os.open(target.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=parent)
            descriptors.append(descriptor)
            require(physical[name] == current_stamp(os.fstat(descriptor))
                    == current_stamp(os.stat(target.name, dir_fd=parent, follow_symlinks=False)),
                    "selected Runtime input changed before final physical observation")
        finally:
            for descriptor in reversed(descriptors):
                os.close(descriptor)


def capture_current_runtime_inputs(root, expected):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root,
            "canonical Runtime input root required")
    require(Path(__file__).absolute() == root / CURRENT_SELECTOR_PATH,
            "current selector must execute from its selected Runtime path")
    observed, entries, listing = current_metadata(root, expected)
    directories, physical, contents, files = {}, {}, {}, {}
    for name in CURRENT_RUNTIME_PATHS:
        raw, stamp = current_input(root, name, entries[name], directories)
        contents[name], physical[name] = raw, stamp
        files[name] = {"bytes": len(raw), "sha256": sha(raw),
                       "git_blob": entries[name]["blob"], "git_mode": entries[name]["mode"]}
    # Reread all four complete inputs, including the executed selector, after
    # capturing the final one. Git tree observation never reads other worktree files.
    for name in CURRENT_RUNTIME_PATHS:
        raw, stamp = current_input(root, name, entries[name], directories)
        require(raw == contents[name] and stamp == physical[name],
                "selected Runtime input changed before capture completed")
    require(current_metadata(root, expected) == (observed, entries, listing),
            "Runtime Git metadata changed during selected-input capture")
    current_recheck(root, physical, directories)
    binding = {"schema": CURRENT_RUNTIME_SCOPE, "runtime_source": observed,
               "physical_scope": "current_selector_two_documents_and_catalog_only",
               "whole_runtime_physical_inventory": False,
               "complete_git_tree_metadata": {"tracked_entries": len(entries), "listing": listing},
               "files": files}
    return binding, contents, {"files": physical, "directories": directories}


def source_root_boundary(runtime, sources, runtime_names=()):
    """Observe source-root identities without opening any source-file contents.

    Hepta checkouts may be children of Runtime, as in the existing workflow.
    They must not cover Runtime itself, its tracked names, or each other.
    This is a repeated no-follow observation, not a filesystem lock.
    """
    runtime = Path(runtime)
    require(type(sources) is tuple and 1 <= len(sources) <= 2,
            "one or two explicit Hepta source roots required")
    roots = (runtime, *(Path(value) for value in sources))
    for root in roots:
        require(root.is_absolute() and root.resolve(strict=True) == root,
                "original source root must be canonical")
    for source in roots[1:]:
        require(source != runtime and not runtime.is_relative_to(source),
                "Hepta source root must not equal or contain Runtime")
        if source.is_relative_to(runtime):
            relative = source.relative_to(runtime).as_posix()
            require(".git" not in source.relative_to(runtime).parts,
                    "Hepta source root must not enter Runtime Git metadata")
            require(not any(name == relative or name.startswith(relative + "/")
                            for name in runtime_names),
                    "Hepta source root covers tracked Runtime source")
    if len(roots) == 3:
        require(not roots[1].is_relative_to(roots[2])
                and not roots[2].is_relative_to(roots[1]),
                "Hepta F and D source roots must not overlap")
    observed = []
    for root in roots:
        descriptor = None
        chain = []
        try:
            descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            prefix = Path("/")
            for component in (None, *root.parts[1:]):
                if component is not None:
                    child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                    dir_fd=descriptor)
                    os.close(descriptor)
                    descriptor = child
                    prefix = prefix / component
                info = os.fstat(descriptor)
                current = [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]
                chain.append({"path": str(prefix), "identity": current})
            observed.append({"path": str(root), "identity": chain[-1]["identity"], "ancestors": chain})
        finally:
            if descriptor is not None:
                os.close(descriptor)
    require(len({tuple(row["identity"][:2]) for row in observed}) == len(roots),
            "source roots must have distinct device/inode identities")
    for index, row in enumerate(observed[1:], 1):
        require(tuple(row["identity"][:2]) not in
                {tuple(item["identity"][:2]) for item in observed[0]["ancestors"]},
                "Hepta source root physically aliases a Runtime ancestor")
        for other in range(1, len(observed)):
            if other != index:
                require(tuple(row["identity"][:2]) not in
                        {tuple(item["identity"][:2]) for item in observed[other]["ancestors"]},
                        "Hepta F and D roots physically overlap")
    return {"runtime": observed[0], "hepta": observed[1:]}


def current_candidate_input(raw, selected):
    current_candidate(raw, selected)
    return {"path": CURRENT_CANDIDATE_PATH, "bytes": len(raw), "sha256": sha(raw)}



def contract(raw):
    value = strict_json(raw)
    if type(value) is dict and value.get("schema") == CURRENT_TUPLE_SCHEMA:
        require(set(value) == {"schema", "target", "current", "historical_references"}
                and type(value.get("current")) is dict
                and set(value["current"]) == {"hepta_source", "bootstrap_distribution", "distribution_profile"}
                and value["current"]["distribution_profile"] == CURRENT_DISTRIBUTION_PROFILE,
                "current committed-root tuple requires its explicit complete profile")
        retained = dict(value, schema="hepta.runtime.common-native-source-tuple.v1")
        retained["current"] = {key: value["current"][key]
                               for key in ("hepta_source", "bootstrap_distribution")}
        contract(json.dumps(retained))
        return value
    require(type(value) is dict and set(value) == {
        "schema", "target", "current", "historical_references"}
        and value["schema"] == "hepta.runtime.common-native-source-tuple.v1"
        and value["target"] == "linux-x86_64", "invalid common source tuple contract")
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
    selected = {"classification": kind, "hepta_source": source,
                "bootstrap_distribution": distribution}
    if kind == "current_candidate" and value["schema"] == CURRENT_TUPLE_SCHEMA:
        selected["distribution_profile"] = value["current"]["distribution_profile"]
    return selected



def current_candidate(raw, selected):
    """Bind current F/D to the independently selected installed-delivery D."""
    require(selected.get("distribution_profile") == CURRENT_DISTRIBUTION_PROFILE
            and selected["classification"] == "current_candidate"
            and selected["bootstrap_distribution"] is not None,
            "current delivery comparison requires a complete explicitly selected tuple")
    value = strict_json(raw)
    require(type(value) is dict and set(value) == {"schema", "profile", "target", "hepta"}
            and value["schema"] == "hepta.runtime.current-native-candidate.v1"
            and value["profile"] == "committed_seven_roots_and_derived_native_frontend"
            and value["target"] == "linux-x86_64",
            "installed candidate has another complete profile")
    distribution = selected["bootstrap_distribution"]
    require(value["hepta"] == {"commit": distribution["commit"], "tree": distribution["tree"],
                               "catalog_sha256": selected["hepta_source"]["catalog_sha256"]},
            "current F/D and installed-candidate selectors differ")
    return value


def selected_current_candidate(root, runtime_commit, selected):
    raw = (Path(root) / CURRENT_CANDIDATE_PATH).read_bytes()
    require(raw == git(root, "show", runtime_commit + ":" + CURRENT_CANDIDATE_PATH),
            "installed candidate differs from the exact Runtime commit")
    current_candidate(raw, selected)
    return {"path": CURRENT_CANDIDATE_PATH, "bytes": len(raw), "sha256": sha(raw)}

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
    scoped_runtime = False
    try:
        root = Path(args.runtime_source).resolve(strict=True)
        require(pin(args.expected_runtime_source), "full Runtime source commit required")
        committed = current_git(root, "show", args.expected_runtime_source + ":" + CONTRACT_PATH)
        declared = contract(committed)
        scoped_runtime = declared["schema"] == CURRENT_TUPLE_SCHEMA
        runtime_capture = None
        if scoped_runtime:
            require(Path(args.runtime_source).is_absolute() and Path(args.runtime_source) == root,
                    "canonical Runtime input root required for current selection")
            runtime_capture = capture_current_runtime_inputs(root, args.expected_runtime_source)
            report["runtime_source_scope"] = runtime_capture[0]
            report["runtime_source"] = runtime_capture[0]["runtime_source"]
            raw = runtime_capture[1][CONTRACT_PATH]
        else:
            report["runtime_source"] = identity(root, args.expected_runtime_source)
            raw = (root / CONTRACT_PATH).read_bytes()
        require(raw == committed,
                "source tuple differs from the exact Runtime commit")
        report["tuple_contract_sha256"] = sha(raw)
        value = contract(raw)
        selected = select_tuple(value, args.event, args.source, args.distribution)
        report["selection"] = selected
        report["historical_references"] = value["historical_references"]
        catalog = (runtime_capture[1][CATALOG_PATH] if scoped_runtime
                   else (root / CATALOG_PATH).read_bytes())
        catalog_git = current_git if scoped_runtime else git
        require(catalog == catalog_git(root, "show", args.expected_runtime_source + ":" + CATALOG_PATH),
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
        if not report["blockers"]:
            if "distribution_profile" in selected:
                require(scoped_runtime, "current delivery requires explicit selected-input admission")
                report["current_native_candidate"] = current_candidate_input(
                    runtime_capture[1][CURRENT_CANDIDATE_PATH], selected)
            if scoped_runtime:
                require(capture_current_runtime_inputs(root, args.expected_runtime_source) == runtime_capture,
                        "selected Runtime inputs changed before publishing admission")
            report["status"] = "ADMITTED"
            with Path(args.github_env).open("a", encoding="utf-8") as stream:
                stream.write("HEPTA_SOURCE_SHA=" + selected["hepta_source"]["commit"] + "\n")
                stream.write("HEPTA_BOOTSTRAP_DISTRIBUTION_SHA=" + distribution["commit"] + "\n")
                if "distribution_profile" in selected:
                    stream.write("HIA_DISTRIBUTION_PROFILE=" + selected["distribution_profile"] + "\n")
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        if scoped_runtime:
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
    runtime_root = Path(args.runtime_source).resolve(strict=True)
    expected_runtime = admission["runtime_source"]["commit"]
    require(pin(expected_runtime), "complete admitted Runtime commit required")
    committed = current_git(runtime_root, "show", expected_runtime + ":" + CONTRACT_PATH)
    declared = contract(committed)
    scoped_runtime = declared["schema"] == CURRENT_TUPLE_SCHEMA
    runtime_capture = None
    if scoped_runtime:
        require(Path(args.runtime_source).is_absolute() and Path(args.runtime_source) == runtime_root,
                "canonical Runtime input root required for current verification")
        runtime_capture = capture_current_runtime_inputs(runtime_root, expected_runtime)
        require(runtime_capture[0] == admission.get("runtime_source_scope"),
                "current Runtime input scope differs from tuple admission")
        require(sha(runtime_capture[1][CONTRACT_PATH]) == admission.get("tuple_contract_sha256"),
                "current tuple changed after selection")
        # Recompute every v2 selection, including manual historical selections.
        # A removed profile field cannot turn a current admission into v1.
        require(type(expected_source) is dict and type(expected_distribution) is dict,
                "current admission selection is incomplete")
        require(select_tuple(declared, admission.get("trigger_event"),
                             expected_source.get("commit"), expected_distribution.get("commit")) == selected,
                "current admission selection differs from its committed tuple and trigger")
        runtime = runtime_capture[0]["runtime_source"]
    else:
        require("distribution_profile" not in selected and "runtime_source_scope" not in admission,
                "current scope cannot be inferred from a legacy tuple")
        runtime = identity(args.runtime_source, expected_runtime)
    require(runtime == admission["runtime_source"], "Runtime tree differs from tuple admission")
    if "distribution_profile" in selected:
        require(scoped_runtime, "current profile requires explicit Runtime inputs")
        raw = runtime_capture[1][CONTRACT_PATH]
        require(raw == current_git(args.runtime_source, "show", runtime["commit"] + ":" + CONTRACT_PATH)
                and sha(raw) == admission["tuple_contract_sha256"],
                "current tuple changed after selection")
        require(select_tuple(contract(raw), "push", "", "") == selected,
                "current selection is not the exact committed F/D profile")
        require(current_candidate_input(runtime_capture[1][CURRENT_CANDIDATE_PATH], selected)
                == admission.get("current_native_candidate"),
                "installed-candidate binding changed after selection")
    if scoped_runtime:
        commits = (expected_runtime, expected_source["commit"], expected_distribution["commit"])
        require(all(pin(value) for value in commits) and len(set(commits)) == 3,
                "current Runtime, F and D require three distinct complete commits")
        hepta_roots = (Path(args.hepta), Path(args.distribution_root))
        roots_before = source_root_boundary(runtime_root, hepta_roots)
        observed_runtime, runtime_entries, runtime_listing = current_metadata(runtime_root, expected_runtime)
        require(observed_runtime == runtime
                and runtime_listing == runtime_capture[0]["complete_git_tree_metadata"]["listing"]
                and len(runtime_entries) == runtime_capture[0]["complete_git_tree_metadata"]["tracked_entries"],
                "Runtime metadata changed before Hepta root admission")
        source_roots = source_root_boundary(runtime_root, hepta_roots, runtime_entries)
        require(source_roots == roots_before
                and source_roots["runtime"]["identity"]
                    == list(runtime_capture[2]["directories"][str(runtime_root)][:5]),
                "source roots changed during current checkout admission")
        current_recheck(runtime_root, runtime_capture[2]["files"], runtime_capture[2]["directories"])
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
    runtime_catalog = (runtime_capture[1][CATALOG_PATH] if scoped_runtime
                       else (Path(args.runtime_source) / CATALOG_PATH).read_bytes())
    require(catalog == runtime_catalog,
            "actual Hepta and Runtime catalogs differ")
    require(sha(catalog) == admission["runtime_catalog_sha256"], "catalog changed after admission")
    require(expected_source["catalog_sha256"] is None
            or sha(catalog) == expected_source["catalog_sha256"], "Hepta catalog pin differs")
    report = {"schema": "hepta.runtime.common-native-checkout-binding.v1",
        "status": "IDENTITIES_MATCHED", "classification": selected["classification"],
        "runtime_source": runtime, "hepta_source": source,
        "bootstrap_distribution": {**distribution, "parent": parents[0]},
        "catalog_sha256": sha(catalog), "tuple_contract_sha256": admission["tuple_contract_sha256"],
        "qualification_executed": False, "installed_acceptance": admission["installed_acceptance"]}
    if scoped_runtime:
        require(capture_current_runtime_inputs(runtime_root, expected_runtime) == runtime_capture,
                "selected Runtime inputs changed during checkout verification")
        require(source_root_boundary(runtime_root, hepta_roots, runtime_entries) == source_roots,
                "Hepta source root boundary changed during current checkout verification")
        current_recheck(runtime_root, runtime_capture[2]["files"], runtime_capture[2]["directories"])
        report["runtime_source_scope"] = runtime_capture[0]
        report["hepta_source_root_boundary"] = {
            "schema": "hepta.runtime.current-selector-source-roots.v1",
            "commits": list(commits), "roots": source_roots,
            "runtime_tracked_names_excluded": True}
    write_report(args.output, report)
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
    checked = commands.add_parser("verify")
    for name in ("selection", "runtime-source", "hepta", "distribution-root", "output"):
        checked.add_argument("--" + name, required=True)
    args = parser.parse_args()
    return select(args) if args.operation == "select" else verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
