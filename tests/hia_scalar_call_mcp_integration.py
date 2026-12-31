#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify explicit scalar-call execution through actual ordinary Runtime MCP.

This separate gate retains the old common and complete-pipeline gates. It uses
real Rust stdio MCP, configured SSH, original process owners and a fixed hosted
lease consumer. A prior Worker/proof report cannot supply execution authority.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback


ROOT = Path(__file__).resolve().parents[1]
SOURCE_PAIR_PATH = "config/hia-source-pair.json"
PROFILE = "scalar-call-loaded-execution-v1"
FIELD = "scalar_call_execution_profile"
DRIVER = "tests/hia_scalar_call_mcp_integration.py"
SUPPORT = "tests/hia_native_helper_mcp_integration.py"
COMMON = "tests/hia_complete_pipeline_mcp_integration.py"
PRODUCT_BASE = "e4f87155d28e06759d2331fe0a597df30d4bfce2"
CASES = ("repeated", "depth4")
CONTEXT_WALL_MS = 600000
NATIVE_WALL_MS = 10000
CHILD_MEMORY_BYTES = 536870912
WORKER_WALL_SECONDS = 120
WORKER_MEMORY_BYTES = 1073741824
GITHUB_ENVIRONMENT = "github-disposable-ssh-v1"
EXISTING_DEV_ENVIRONMENT = "existing-dev-ssh-v1"
PRIVATE_LOCAL_ENVIRONMENT = "private-local-ssh-v1"
CONSUMER_SCHEMA = "hepta.runtime.scalar-call-lease-consumer.v1"
CONSUMER_REQUEST_SCHEMA = "hepta.runtime.scalar-call-lease-request.v1"
CONSUMER_ACTIONS = ("acquire", "invoke", "release", "released-invoke")
CORE_EQ_METHOD = "independent_scalar_call_core_equivalence"
CORE_EQ_CHECKER = "hepta.hia_scalar_call_equivalence.validate_equivalence"
CORE_EQ_OBLIGATIONS = (
    ("well_typed_input_domain_nonempty", "sat"),
    ("both_call_closures_return_for_all_inputs", "unsat"),
    ("complete_exported_return_values_equal", "unsat"),
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def decode_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "original JSON contains a duplicate key")
            result[key] = value
        return result

    def constant(_value):
        raise RuntimeError("original JSON contains a nonfinite number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def decode_source_pair(raw, expected_hepta_source=None):
    """Decode one current manifest with original installation and size bounds."""
    pair = decode_json(raw)
    require(type(pair) is dict and pair.get("schema") == "hepta.runtime.source-pair.v1"
            and pair.get("hepta_repository") == "TrillionniumFoundation/Hepta"
            and type(pair.get("hepta_source_sha")) is str
            and re.fullmatch("[0-9a-f]{40}", pair["hepta_source_sha"]) is not None
            and type(pair.get("catalog_sha256")) is str
            and re.fullmatch("[0-9a-f]{64}", pair["catalog_sha256"]) is not None
            and type(pair.get("catalog_bytes")) is int and 0 < pair["catalog_bytes"] <= 8 << 20
            and type(pair.get("tool_count")) is int and pair["tool_count"] == 12
            and pair.get("production_activated") is False,
            "exact declared Core/catalog pair and original scope required")
    installation = pair.get("default_worker_installation")
    require(type(installation) is dict
            and set(installation) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(type(pin) is str and re.fullmatch("[0-9a-f]{64}", pin) is not None
                    for pin in installation.values())
            and installation["catalog_sha256"] == pair["catalog_sha256"],
            "declared default installation must retain the same complete catalog")
    require(expected_hepta_source is None or expected_hepta_source == pair["hepta_source_sha"],
            "this qualification requires the exact paired Hepta source")
    return pair


def _capture_source_pair(runtime_source):
    """Capture the exact committed current pair before importing or executing code."""
    path = Path(runtime_source) / SOURCE_PAIR_PATH
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "current source pair must be a canonical nonsymlink file")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
            and before.st_nlink == 1 and not before.st_mode & 0o022
            and 0 < before.st_size <= 65536, "bounded owned current source pair required")
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    signature = lambda item: tuple(getattr(item, key) for key in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    primary = None
    try:
        require(signature(os.fstat(descriptor)) == signature(before),
                "current source pair changed before read")
        parts, length = [], 0
        while True:
            part = os.read(descriptor, 65537 - length)
            if not part:
                break
            parts.append(part)
            length += len(part)
            require(length <= 65536, "current source pair exceeds its byte bound")
        raw = b"".join(parts)
        require(len(raw) == before.st_size and signature(os.fstat(descriptor)) == signature(before)
                and signature(path.lstat()) == signature(before), "current source pair changed during read")
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            os.close(descriptor)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("current source pair close: " + repr(error))
    value = decode_source_pair(raw)
    return value, raw, "100755" if before.st_mode & 0o111 else "100644"


def selected_source_pair(runtime_source):
    return _capture_source_pair(runtime_source)[0]


SELECTED_SOURCE_PAIR = selected_source_pair(ROOT)
HEPTA_SOURCE = SELECTED_SOURCE_PAIR["hepta_source_sha"]
CATALOG_SHA256 = SELECTED_SOURCE_PAIR["catalog_sha256"]


def require_source_pair(runtime_source, expected_hepta_source):
    require(expected_hepta_source == HEPTA_SOURCE
            and selected_source_pair(runtime_source) == SELECTED_SOURCE_PAIR,
            "this qualification requires the unchanged exact paired Core and catalog")


def write_json(path, value):
    with Path(path).open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def retain_bytes(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def load_reviewed_support(runtime_source, expected, *, expected_hepta_source=None):
    """Compile only tracked exact-head bytes, before permitting repository imports."""
    require_source_pair(runtime_source, HEPTA_SOURCE)
    require(re.fullmatch("[0-9a-f]{40}", expected) is not None, "complete Runtime commit required")
    actual = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime_source),
        "rev-parse", "HEAD"], text=True, timeout=10).strip()
    require(actual == expected, "Runtime source differs from the frozen commit")
    require(Path(__file__).resolve() == runtime_source / DRIVER,
            "qualification driver must be the selected Runtime source file")
    admitted = {}
    for name in (DRIVER, SUPPORT, COMMON, SOURCE_PAIR_PATH):
        path = runtime_source / name
        require(not path.is_symlink() and path.is_file(), "qualification source must be an ordinary file")
        if name == SOURCE_PAIR_PATH:
            selected, raw, actual_mode = _capture_source_pair(runtime_source)
            require(selected == SELECTED_SOURCE_PAIR, "current source pair changed before Git admission")
        else:
            raw = path.read_bytes()
        blob = sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        tree = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime_source),
            "ls-tree", "-z", "HEAD", "--", name], timeout=10)
        modes = (actual_mode,) if name == SOURCE_PAIR_PATH else ("100644", "100755")
        require(tree in {(mode + " blob " + blob + "\t" + name + "\0").encode()
                         for mode in modes}, "qualification source differs from Git: " + name)
        admitted[name] = raw
    pair = decode_source_pair(admitted[SOURCE_PAIR_PATH], expected_hepta_source)
    modules = []
    for name, module_name in ((SUPPORT, "hia_scalar_owner_support"), (COMMON, "hia_scalar_common_support")):
        path = runtime_source / name
        module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(module_name, path))
        # -B disables writes, not reads of timestamp-valid bytecode.
        exec(compile(admitted[name], str(path), "exec"), module.__dict__)
        modules.append(module)
    return (*modules, {name: digest(raw) for name, raw in admitted.items()}, pair)


def installation_command(python):
    return [str(python), "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--scalar-call-execution-profile", PROFILE, "--installation-manifest"]


def require_product_ancestry(runtime_source, expected, *, base=PRODUCT_BASE):
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(runtime_source),
        "merge-base", "--is-ancestor", base, expected], stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=10)
    require(result.returncode == 0,
            "selected Runtime ancestry is unavailable or differs: provision history through the frozen product base; "
            "a depth-one checkout is insufficient and this qualifier never fetches source")
    return {"base": base, "selected": expected, "ancestry_observed": True}


PRODUCT_ANCESTRY_SCHEMA = "hepta.runtime.product-ancestry.raw-commit-path.v1"
PRODUCT_ANCESTRY_PATH = "config/hia-product-ancestry.json"
PRODUCT_ANCESTRY_MAX_NODES = 256
PRODUCT_ANCESTRY_MAX_COMMIT_BYTES = 65536
PRODUCT_ANCESTRY_MAX_RAW_BYTES = 1 << 20
PRODUCT_ANCESTRY_MAX_JSON_BYTES = 2 << 20


def ancestry_time_left(deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "product ancestry deadline expired")
    return remaining


def product_commit(raw, oid, deadline):
    """Decode actual Git commit bytes, without trusting shallow graph traversal."""
    ancestry_time_left(deadline)
    require(type(raw) is bytes and 0 < len(raw) <= PRODUCT_ANCESTRY_MAX_COMMIT_BYTES,
            "bounded raw product commit required")
    require(type(oid) is str and re.fullmatch("[0-9a-f]{40}", oid) is not None,
            "invalid product commit OID")
    require(sha1(b"commit " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest() == oid,
            "product commit raw bytes differ from OID")
    require(b"\n\n" in raw, "product commit header separator is missing")
    header = raw.split(b"\n\n", 1)[0].split(b"\n")
    require(header and re.fullmatch(b"tree [0-9a-f]{40}", header[0]) is not None
            and all(b"\0" not in line and b"\r" not in line for line in header),
            "invalid product commit header")
    parents, cursor = [], 1
    # Git reads only this contiguous parent prefix immediately after the tree.
    while cursor < len(header) and header[cursor].startswith(b"parent "):
        line = header[cursor]
        require(re.fullmatch(b"parent [0-9a-f]{40}", line) is not None,
                "invalid product commit parent")
        parents.append(line[7:].decode("ascii"))
        cursor += 1
    require(not any(line.startswith(b"parent ") for line in header[cursor:]),
            "product commit parent after contiguous prefix")
    require(not any(line.startswith(b"tree ") for line in header[1:]),
            "duplicate product commit tree")
    require(len(parents) == len(set(parents)), "duplicate product commit parent")
    require(cursor + 1 < len(header) and header[cursor].startswith(b"author ")
            and header[cursor + 1].startswith(b"committer ")
            and len(header[cursor]) > len(b"author ")
            and len(header[cursor + 1]) > len(b"committer ")
            and sum(line.startswith(b"author ") for line in header) == 1
            and sum(line.startswith(b"committer ") for line in header) == 1,
            "product commit author and committer headers required")
    ancestry_time_left(deadline)
    return {"oid": oid, "tree": header[0][5:].decode("ascii"), "parents": parents}


def decode_product_ancestry(raw, *, expected, head_raw, deadline, base=PRODUCT_BASE):
    """Verify a complete bounded raw parent path to the unchanged product base."""
    import base64
    import binascii

    ancestry_time_left(deadline)
    require(type(raw) is bytes and 0 < len(raw) <= PRODUCT_ANCESTRY_MAX_JSON_BYTES,
            "bounded product ancestry JSON required")
    value = decode_json(raw)
    require(type(value) is dict and set(value) ==
            {"schema", "anchor_commit", "required_ancestor", "commits"}
            and value["schema"] == PRODUCT_ANCESTRY_SCHEMA,
            "closed product ancestry schema required")
    require(type(base) is str and re.fullmatch("[0-9a-f]{40}", base) is not None
            and value["required_ancestor"] == base, "product ancestry base differs")
    anchor = value["anchor_commit"]
    require(type(anchor) is str and re.fullmatch("[0-9a-f]{40}", anchor) is not None,
            "invalid product ancestry anchor")
    rows = value["commits"]
    require(type(rows) is list and 0 < len(rows) <= PRODUCT_ANCESTRY_MAX_NODES,
            "product ancestry node bound exceeded or empty")
    total, observed, seen, originals = 0, [], set(), []
    for row in rows:
        ancestry_time_left(deadline)
        require(type(row) is dict and set(row) ==
                {"oid", "bytes", "sha256", "raw_commit_base64"},
                "closed product ancestry commit record required")
        require(type(row["bytes"]) is int
                and 0 < row["bytes"] <= PRODUCT_ANCESTRY_MAX_COMMIT_BYTES
                and type(row["sha256"]) is str
                and re.fullmatch("[0-9a-f]{64}", row["sha256"]) is not None
                and type(row["raw_commit_base64"]) is str
                and len(row["raw_commit_base64"]) <= 4 * ((PRODUCT_ANCESTRY_MAX_COMMIT_BYTES + 2) // 3),
                "invalid product ancestry commit size or encoding")
        try:
            body = base64.b64decode(row["raw_commit_base64"], validate=True)
        except (ValueError, binascii.Error) as error:
            raise RuntimeError("invalid product ancestry base64") from error
        require(base64.b64encode(body).decode("ascii") == row["raw_commit_base64"]
                and len(body) == row["bytes"] and digest(body) == row["sha256"],
                "product ancestry commit content differs")
        total += len(body)
        require(total <= PRODUCT_ANCESTRY_MAX_RAW_BYTES, "product ancestry total byte bound exceeded")
        parsed = product_commit(body, row["oid"], deadline)
        require(parsed["oid"] not in seen, "duplicate product ancestry commit")
        seen.add(parsed["oid"])
        observed.append(parsed)
        originals.append(body)
    require(observed[0]["oid"] == anchor and observed[-1]["oid"] == base,
            "product ancestry endpoints differ")
    require(all(right["oid"] in left["parents"] for left, right in zip(observed, observed[1:])),
            "product ancestry parent edge is missing")
    current = product_commit(head_raw, expected, deadline)
    require(expected == anchor or anchor in current["parents"],
            "product ancestry anchor is not current HEAD or its direct parent")
    if expected == anchor:
        require(originals[0] == head_raw, "product ancestry HEAD bytes differ")
    ancestry_time_left(deadline)
    return {"base": base, "selected": expected, "anchor": anchor,
            "method": "bounded_raw_commit_parent_path", "ancestry_observed": True,
            "nodes": len(observed), "raw_commit_bytes": total,
            "evidence_bytes": len(raw), "evidence_sha256": digest(raw),
            "complete_git_history_claimed": False}


def read_product_ancestry(path, deadline):
    """Read one owned evidence file with the source byte and descriptor boundary."""
    ancestry_time_left(deadline)
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "product ancestry path must be canonical without symlinks")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
            and before.st_nlink == 1 and not before.st_mode & 0o022
            and 0 < before.st_size <= PRODUCT_ANCESTRY_MAX_JSON_BYTES,
            "product ancestry requires one bounded owned regular file")
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    signature = lambda item: tuple(getattr(item, key) for key in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    primary = None
    try:
        require(signature(os.fstat(descriptor)) == signature(before),
                "product ancestry changed before read")
        parts, length = [], 0
        while True:
            ancestry_time_left(deadline)
            part = os.read(descriptor, min(65536, PRODUCT_ANCESTRY_MAX_JSON_BYTES + 1 - length))
            if not part:
                break
            parts.append(part)
            length += len(part)
            require(length <= PRODUCT_ANCESTRY_MAX_JSON_BYTES, "product ancestry JSON exceeds bound")
        raw = b"".join(parts)
        require(len(raw) == before.st_size
                and signature(os.fstat(descriptor)) == signature(before)
                and signature(path.lstat()) == signature(before),
                "product ancestry changed during read")
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            os.close(descriptor)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("product ancestry descriptor close: " + repr(error))
    ancestry_time_left(deadline)
    return raw, {"path": str(path), "physical": signature(before),
                 "bytes": len(raw), "sha256": digest(raw)}


def refuse_product_promisor(raw):
    """Keep implicit object retrieval outside this local proof boundary."""
    require(type(raw) is bytes, "effective Git configuration bytes required")
    for row in raw.split(b"\0"):
        if not row:
            continue
        key = row.split(b"\n", 1)[0].lower()
        require(key != b"extensions.partialclone"
                and not (key.startswith(b"remote.")
                         and (key.endswith(b".promisor") or key.endswith(b".partialclonefilter"))),
                "product ancestry refuses partial or promisor Git configuration")


def recorded_product_ancestry(runtime_source, expected, evidence, *, base=PRODUCT_BASE):
    """Explicit shallow-checkout route; it never changes or repairs Git history."""
    deadline = time.monotonic() + 10
    require(base == PRODUCT_BASE, "recorded ancestry cannot select a different product base")
    require(type(expected) is str and re.fullmatch("[0-9a-f]{40}", expected) is not None,
            "complete expected Runtime commit required")
    evidence = Path(evidence)
    require(evidence == runtime_source / PRODUCT_ANCESTRY_PATH,
            "recorded ancestry must use the declared tracked evidence path")
    environment = dict(os.environ)
    environment.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")

    def git(arguments, *, input_bytes=None):
        result = subprocess.run(["git", "--no-replace-objects", "-C", str(runtime_source),
            *arguments], input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=environment, timeout=ancestry_time_left(deadline))
        ancestry_time_left(deadline)
        return result

    config = git(["config", "--includes", "--null", "--list"])
    require(config.returncode == 0, "effective Git configuration is unavailable")
    refuse_product_promisor(config.stdout)
    original = git(["merge-base", "--is-ancestor", base, expected])
    require(original.returncode in (0, 1, 128), "original product ancestry command failed")
    head = git(["rev-parse", "HEAD"])
    require(head.returncode == 0 and head.stdout == (expected + "\n").encode(),
            "recorded ancestry Runtime HEAD differs")
    size = git(["cat-file", "-s", expected])
    require(size.returncode == 0 and re.fullmatch(b"[1-9][0-9]*\n", size.stdout) is not None
            and int(size.stdout) <= PRODUCT_ANCESTRY_MAX_COMMIT_BYTES,
            "bounded current Runtime commit required")
    head_raw = git(["cat-file", "commit", expected])
    require(head_raw.returncode == 0, "current Runtime commit bytes are unavailable")
    raw, custody = read_product_ancestry(evidence, deadline)
    # Supplied evidence is always checked, including when merge-base succeeded.
    observed = decode_product_ancestry(raw, expected=expected, head_raw=head_raw.stdout,
                                      deadline=deadline, base=base)
    blob = sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    tracked = git(["ls-tree", "-z", expected, "--", PRODUCT_ANCESTRY_PATH])
    mode = "100755" if custody["physical"][2] & 0o111 else "100644"
    require(tracked.returncode == 0 and tracked.stdout ==
            (mode + " blob " + blob + "\t" + PRODUCT_ANCESTRY_PATH + "\0").encode(),
            "product ancestry evidence differs from exact HEAD source")
    shallow = git(["rev-parse", "--is-shallow-repository"])
    require(shallow.returncode == 0 and shallow.stdout in (b"true\n", b"false\n"),
            "product ancestry shallow state is unavailable")
    if original.returncode:
        require(shallow.stdout == b"true\n", "recorded ancestry cannot replace a nonshallow rejection")
        if original.returncode == 128:
            missing = git(["cat-file", "--batch-check"],
                          input_bytes=(base + "\n").encode())
            require(missing.returncode == 0 and missing.stdout == (base + " missing\n").encode(),
                    "original ancestry error is not an unavailable shallow ancestor")
    observed.update(original_git_returncode=original.returncode,
                    is_shallow_repository=shallow.stdout == b"true\n",
                    evidence_path=PRODUCT_ANCESTRY_PATH, evidence_custody=custody)
    ancestry_time_left(deadline)
    return observed, raw, custody


def validate_pins(pins, hepta, runtime_source, pair):
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) for value in pins.values()),
            "installation requires the original three complete identities")
    raw = (hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes()
    require(pins["catalog_sha256"] == pair["catalog_sha256"] == digest(raw)
            == digest((runtime_source / "src/mcp/hia_tool_catalog.json").read_bytes())
            and len(raw) == pair["catalog_bytes"]
            and len(decode_json(raw)["tools"]) == pair["tool_count"],
            "Hepta and Runtime do not share the selected complete twelve-tool catalog")


def runtime_configuration(*, hepta, runtime_source, output, private, inputs, target, pins, python):
    return {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(output)],
        "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": target, "platform": "linux",
            "remote_state_dir": str(private / "owner-state"), "allow_execute": True, "allow_write": True,
            "allow_job_network": True, "allow_detached_fallback": False,
            "allowed_read_path_prefixes": [str(hepta), str(runtime_source), str(output), str(private),
                                            str(Path(python).parent), "/usr/bin"],
            "allowed_write_path_prefixes": [str(private), str(output)]}},
        "hia_worker": {"host": "loopback", "python_executable": str(python),
            "working_directory": str(hepta), "state_root": str(private / "worker-state"),
            "artifact_roots": [str(inputs)], **pins, FIELD: PROFILE,
            "timeout_seconds": WORKER_WALL_SECONDS, "memory_max_bytes": WORKER_MEMORY_BYTES}}


def source_case(hepta, name):
    """The same genuine examples and inputs as the existing Hepta Worker gate."""
    from hepta.hia_program import execute_program, verify_program
    require(name in CASES, "unknown scalar-call case")
    source = hepta / "examples/hia_safe_core" / ("scalar_calls_" + name + ".core.hepta")
    raw = source.read_bytes()
    document = decode_json(raw)
    if name == "repeated":
        document["functions"].reverse()
    program = verify_program(document)
    entry = program.as_dict()["exports"][0]
    arguments = [0, 35, (1 << 32) - 1] if name == "repeated" else [0, 35, 255]
    cases = [{"function": entry, "arguments": [value], "expected": {
        "status": "returned", "values": execute_program(program, entry, [value])["values"]}}
        for value in arguments]
    return {"name": name, "source": str(source.relative_to(hepta)), "source_sha256": digest(raw),
        "document": document, "core_sha256": program.sha256, "entry": entry, "cases": cases,
        "workload": {"schema": "hepta.hia.agent.workload.v1", "cases": cases,
                     "warmup_iterations": 0, "repetitions": 1}}


def equivalent_repeated_document(fixture):
    """Change actual u32 operations, preserving the original exported call DAG."""
    require(fixture["name"] == "repeated", "Core equivalence uses the original repeated fixture")
    document = deepcopy(fixture["document"])
    helpers = [fn for fn in document["functions"] if fn["name"] == "helper"]
    require(len(helpers) == 1 and len(helpers[0]["blocks"]) == 1,
            "original repeated helper changed")
    additions = [op for op in helpers[0]["blocks"][0]["ops"] if op["op"] == "int.add.wrap"]
    require(len(additions) == 1 and additions[0]["args"] == ["x", "one"],
            "original repeated helper no longer has the selected addition")
    additions[0]["args"] = ["one", "x"]
    return document


def validate_discovery(session, readback, pins):
    from hepta.hia_proof_contract import SCALAR_CALL_METHOD
    manifest = readback.json(session.discovery["manifest"], "manifest")
    require(manifest == session.manifest and manifest["installation"] == pins,
            "MCP discovery changed installation identity")
    backend = readback.json(manifest["profile_manifests"]["backend"], "backend")
    require(backend.get("execution_profile") == PROFILE and backend.get("output_kinds") == ["shared"]
            and backend.get("codegen_kinds") == ["canonical"] and backend.get("max_exports") == 1
            and backend.get("retained_receipt_authorizes_execution") is False
            and backend.get("full_rax_observed") is True and backend.get("foreign_buffer_exports") is False,
            "MCP backend differs from finite scalar-call execution selection")
    proof = readback.json(manifest["profile_manifests"]["validation_scalar_calls"], "proof-profile")
    require(proof.get("method") == SCALAR_CALL_METHOD and proof.get("claims") == ["lowering_refinement"]
            and proof.get("subject_kind") == "native_artifact" and proof.get("output_kind") == "shared"
            and proof.get("execution_authority_granted") is False,
            "scalar-call proof discovery changed its finite scope or granted loading authority")
    validation = readback.json(manifest["profile_manifests"]["validation"], "validation-profile")
    equivalence = validation.get("scalar_call_core_equivalence", {})
    require(equivalence.get("method") == CORE_EQ_METHOD
            and equivalence.get("claim") == "behavior_equivalence"
            and equivalence.get("subject_kind") == "core"
            and all(equivalence.get(key) is True for key in (
                "exact_base_program_required", "required_for_changed_Core",
                "raw_SMT2_retained", "machine_refinement_is_separate")),
            "ordinary validation discovery omitted the selected scalar Core equivalence scope")
    require(digest(readback.read(manifest["resources"]["tool_catalog"], "catalog")) == pins["catalog_sha256"],
            "MCP catalog differs from the pinned original")
    readback.read(manifest["resources"]["scalar_call_execution_guide"], "execution-guide")
    return {"manifest": manifest, "backend": backend, "proof_profile": proof,
            "validation_profile": validation}


def validate_checked_release_binding(manifest, description, objective, context, result, arguments, pins):
    """Check retained issued bytes; this predicate alone is not MCP evidence."""
    profiles, resources = manifest["profiles"], manifest["resources"]
    profile = profiles.get("checked_release")
    required = ["core_admission", "behavior_equivalence", "lowering_refinement"]
    require(type(profile) is dict and profile.get("id") == "hia-checked-release-v1"
            and resources.get("checked_release") == manifest["profile_manifests"].get("checked_release")
            and profile.get("sha256") == resources["checked_release"]["sha256"]
            and description.get("schema") == "hepta.hia.agent.checked-release.v1"
            and description.get("profile") == profile["id"] and description.get("available") is True
            and description.get("installation") == pins
            and description.get("execution_profile") == PROFILE
            and description.get("backend_profile") == profiles["backend"]
            and description.get("core_validation_profile") == profiles["validation"]
            and description.get("native_validation_profile") == profiles["validation_scalar_calls"]
            and description.get("required_claims") == required,
            "checked release discovery lost its installed finite proof profile")
    require(description.get("claims", {}).get("execution_authority_granted") is False
            and description["claims"].get("absolute_safety_proved") is False
            and description["claims"].get("whole_language_soundness_proved") is False
            and description.get("selection", {}).get("tool") == "hia_context"
            and description["selection"].get("argument") == "objective"
            and description["selection"].get("resource") == "checked_release_objective",
            "checked release discovery overstated authority or changed its existing context selection")
    require(objective.get("schema") == "hepta.hia.agent.objective.v1"
            and objective.get("required_claims") == required
            and arguments["objective"] == resources.get("checked_release_objective")
            and context.get("objective") == arguments["objective"]
            and context.get("acceptance_profile") == profile
            and context.get("installation") == pins
            and context.get("catalog_sha256") == pins["catalog_sha256"]
            and all(context.get(key) == arguments[key] for key in (
                "compiler_profile", "target_profile", "baseline_program", "workload", "budget"))
            and result["context"]["sha256"] == result["manifest"]["sha256"]
            and result.get("context_is_execution_authority") is False
            and context.get("context_is_execution_authority") is False,
            "checked release context did not bind the issued objective, profile and original budget")


def checked_release_context_scene(session, readback, pins):
    """Observe an additional context through the actual MCP client, without execution."""
    first = len(session.client.records)
    manifest = readback.json(session.discovery["manifest"], "release-manifest")
    require(manifest == session.manifest and manifest["installation"] == pins,
            "checked release discovery changed its original installation")
    resources = manifest["resources"]
    description = readback.json(resources["checked_release"], "release-profile")
    objective = readback.json(resources["checked_release_objective"], "release-objective")
    example = readback.json(resources["examples"], "release-example")
    arguments = session.arguments(context=False, compiler_profile=session.profiles["compiler"],
        target_profile=session.profiles["target"], baseline_program=session.artifact(example["core"]),
        workload=session.artifact(example["workload"]), objective=resources["checked_release_objective"],
        budget={"max_candidates": 128, "max_model_tokens": 0,
            "max_total_wall_ms": CONTEXT_WALL_MS, "max_native_wall_ms": NATIVE_WALL_MS,
            "max_memory_bytes": str(CHILD_MEMORY_BYTES),
            "cost_policy": session.artifact(example["cost_policy"])})
    result = session.client.result("hia_context", arguments)
    context = readback.json(result["manifest"], "release-context")
    validate_checked_release_binding(manifest, description, objective, context, result, arguments, pins)
    calls = [row for row in session.client.records[first:] if "request_key" in row["arguments"]]
    require(len(calls) == 4 and all(row.get("response", {}).get("status") == "completed" for row in calls)
            and len({row["arguments"]["request_key"] for row in calls}) == len(calls),
            "checked release context requires four original completed artifact/context requests")
    return {"selection_observed": True, "execution_observed": False, "adoption_qualified": False,
        "description": description, "objective": objective, "context": context,
        "context_result": result, "context_arguments": arguments, "original_calls": calls,
        "readback": readback.rows}


def business_scene(session, fixture, pins):
    client, first = session.client, len(session.client.records)
    # Upload before starting the original, unreplenished context clock.
    source = session.artifact(encoded(fixture["document"]).decode("utf-8"))
    equivalent_source = (session.artifact(encoded(equivalent_repeated_document(fixture)).decode("utf-8"))
                         if fixture["name"] == "repeated" else None)
    objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
        "required_claims": ["core_admission", "lowering_refinement"],
        "allow_unchanged": True, "min_improvement_ratio": 0.0}
    context = session.freeze(fixture["workload"], objective=objective)
    admitted = client.result("hia_candidate", session.arguments(change={
        "kind": "import", "format": "core-json", "source": source}))
    require(admitted.get("core_admitted") is True and admitted.get("behavior_equivalence_proved") is False,
            "candidate changed its Core-admission scope")
    candidate = admitted["candidate"]
    core_proof = session.verify(candidate)
    equivalence = None
    if equivalent_source is not None:
        comparison = client.result("hia_candidate", session.arguments(change={
            "kind": "import", "format": "core-json", "source": equivalent_source}))
        require(comparison.get("core_admitted") is True
                and comparison.get("behavior_equivalence_proved") is False
                and comparison["candidate"]["sha256"] != candidate["sha256"],
                "equivalence requires a separately admitted different canonical Core")
        proof = session.verify(comparison["candidate"], base=candidate,
                               subject={"kind": "core"}, claims=["behavior_equivalence"])
        require(len(proof.get("checks", [])) == 1
                and proof["checks"][0].get("status") == "proved"
                and proof["checks"][0].get("checker", {}).get("method") == CORE_EQ_METHOD,
                "ordinary MCP did not prove the changed scalar Core with its selected checker")
        equivalence = {"source": equivalent_source, "admitted": comparison,
            "baseline": candidate, "candidate": comparison["candidate"], "proof": proof,
            "changed_Core_execution_or_adoption_qualified": False}
    built = session.emit(candidate, receipts=[core_proof["verification_receipt"]])
    require(built.get("codegen_backend") == "hia-direct" and built.get("linker_used") is True
            and all(built.get(key) is False for key in (
                "llvm_codegen_used", "external_assembler_used", "native_execution_observed", "adopted")),
            "ordinary scalar emission changed its direct producer or claimed premature execution")
    machine_args = session.arguments(candidate=candidate, base_program=None,
        validation_profile=session.profiles["validation_scalar_calls"], claims=["lowering_refinement"],
        subject={"kind": "native_artifact", "backend_profile": session.backend,
                 "native_artifact": built["native_artifact"], "build_receipt": built["build_receipt"]})
    machine = client.result("hia_verify", machine_args)
    require(len(machine.get("checks", [])) == 1 and machine["checks"][0].get("status") == "proved"
            and machine["checks"][0].get("checker", {}).get("installation") == pins,
            "actual scalar-call proof did not complete on the selected installation")
    receipts = [core_proof["verification_receipt"], machine["verification_receipt"]]
    evaluated = session.evaluate(built, built, receipts=receipts)
    require(evaluated.get("planned_workload_complete") is True and evaluated.get("outcome") == "unchanged"
            and evaluated.get("report_complete") is True and evaluated.get("termination_confirmed") is True
            and evaluated.get(FIELD) == PROFILE and evaluated.get("adopted") is False,
            "ordinary MCP evaluation did not complete its original frozen workload")
    slot = "scalar-mcp-" + fixture["name"]
    adopted = client.result("hia_adopt", session.arguments(target_slot=slot,
        expected_current={"generation": "0", "epoch": "0"}, candidate_artifact=built["native_artifact"],
        evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
    require(adopted.get("current") == {"generation": "1", "epoch": "1"}
            and adopted.get("active_artifact") == built["native_artifact"] and adopted.get(FIELD) == PROFILE,
            "ordinary MCP adoption did not retain the expected generation and scalar profile")
    calls = [row for row in client.records[first:] if "request_key" in row["arguments"]]
    require(calls and len({row["arguments"]["request_key"] for row in calls}) == len(calls)
            and all(row.get("response", {}).get("status") == "completed" for row in calls),
            "business mutations require unique original completed requests")
    return {"source": source, "context_result": context, "admitted": admitted, "candidate": candidate,
        "core_proof": core_proof, "built": built, "machine_proof": machine, "evaluated": evaluated,
        "adopted": adopted, "slot": slot, "receipts": receipts, "original_calls": calls,
        "core_equivalence": equivalence}


def retain_queries(readback, records, names, label):
    require(type(records) is list and [row.get("name") for row in records] == list(names),
            "original query inventory changed order or omitted a proof obligation")
    retained = []
    for index, row in enumerate(records):
        require(type(row) is dict and set(row) == {"name", "sha256", "artifact"},
                "original query record has an unsupported shape")
        raw = readback.read(row["artifact"], label + "-query-%02d" % index)
        require(digest(raw) == row["sha256"], "original SMT bytes differ from the declared query")
        retained.append({"name": row["name"], "sha256": row["sha256"], "data": raw})
    return retained


def retain_execution(readback, outcome, inputs, program, object_bytes, final_bytes, cases, label):
    from hepta import hia_agent_scalar_call_execution as execution
    require(type(outcome) is dict and outcome.get("status") == "returned"
            and outcome.get("started") is True and outcome.get("termination_confirmed") is True
            and type(outcome.get("returncode")) is int and outcome["returncode"] == 0
            and outcome.get(FIELD) == PROFILE and outcome.get("execution_subject") == inputs["subject_ref"]
            and type(outcome.get("wall_ns")) is str and outcome["wall_ns"].isdigit()
            and 0 < int(outcome["wall_ns"]) <= NATIVE_WALL_MS * 1000000,
            "owned native child did not terminate within its unchanged scalar-call budget")
    original = outcome["execution_process_output"]
    require(set(original) == {"stdout", "stderr"}, "native child original streams are incomplete")
    stdout = readback.read(original["stdout"], label + "-stdout")
    stderr = readback.read(original["stderr"], label + "-stderr")
    require(stderr == b"" and digest(stdout) == outcome["stdout_sha256"]
            and digest(stderr) == outcome["stderr_sha256"] and decode_json(stdout) == outcome["report"],
            "native report differs from the actual complete child stdout or stderr")
    queries = retain_queries(readback, outcome["execution_queries"], execution.query_names(), label)
    # This consumes original facts; it runs neither a solver nor a native loader.
    execution.check_report(outcome["report"], inputs, object_bytes, final_bytes, program, cases,
                           queries, deadline_met=True)
    report = outcome["report"]
    binding = report["loaded_before"]["loaded_binding"]
    return {"pid": report["worker_pid"], "wall_ns": outcome["wall_ns"],
        "original_queries": len(queries), "loaded_executable_bytes": binding["loaded_executable_bytes"],
        "loaded_executable_sha256": binding["loaded_executable_sha256"],
        "same_complete_RX_mapping_before_after": binding == report["loaded_after"]["loaded_binding"],
        "measured_calls": report["measured_calls"], "abi_probe_calls": report["abi_probe_calls"],
        "retained_receipt_authorizes_execution": False}


def retain_proof(readback, result, claim, scene, session, pins, label):
    from hepta.hia_proof_contract import proof_result, assumptions_document
    checks = result["checks"]
    require(type(checks) is list and len(checks) == 1
            and checks[0].get("claim") == claim and checks[0].get("status") == "proved",
            "proof changed its exact requested claim")
    check = checks[0]
    receipt = readback.json(result["verification_receipt"], label + "-receipt")
    require(receipt.get("schema") == "hepta.hia.agent.verification.v1"
            and receipt.get("installation") == pins and receipt.get("context") == session.context
            and receipt.get("candidate") == scene["candidate"]
            and receipt.get("candidate_core_sha256") == scene["candidate"]["sha256"]
            and receipt.get("base_program") is None and receipt.get("subject") == result["subject"]
            and receipt.get("checks") == checks, "proof receipt changed its original inputs or conclusions")
    evidence = readback.json(check["evidence_artifact"], label + "-evidence")
    assumptions = readback.json(check["assumptions_artifact"], label + "-assumptions")
    expected = proof_result(claim=claim, status="proved", domain=check["domain"], subject=check["subject"],
                            profile=check["profile"], installation=pins, evidence=evidence)
    require({key: value for key, value in check.items()
             if key not in {"evidence_artifact", "assumptions_artifact"}} == expected
            and evidence.get("proof_binding") == expected and assumptions == assumptions_document(expected),
            "retained proof scope, checker identity or unproved obligations changed")
    return evidence


def validate_core_equivalence_binding(result, receipt, *, baseline, candidate, context,
                                      profile, target_profile, pins):
    """Bind the observed result to both actual imported Core artifacts."""
    checks = result.get("checks")
    require(type(checks) is list and len(checks) == 1 and type(checks[0]) is dict
            and checks[0].get("claim") == "behavior_equivalence"
            and checks[0].get("status") == "proved", "Core equivalence changed its single proved claim")
    check = checks[0]
    subject = {"kind": "core", "candidate": candidate, "candidate_core_sha256": candidate["sha256"],
        "base_program": baseline, "base_core_sha256": baseline["sha256"],
        "context": context, "target_profile": target_profile}
    require(baseline["sha256"] != candidate["sha256"]
            and result.get("candidate") == candidate and result.get("subject") == {"kind": "core"}
            and result.get("adopted") is False
            and receipt.get("schema") == "hepta.hia.agent.verification.v1"
            and receipt.get("installation") == pins and receipt.get("context") == context
            and receipt.get("candidate") == candidate
            and receipt.get("candidate_core_sha256") == candidate["sha256"]
            and receipt.get("base_program") == baseline
            and receipt.get("base_core_sha256") == baseline["sha256"]
            and receipt.get("validation_profile") == profile
            and receipt.get("subject") == result["subject"] and receipt.get("checks") == checks
            and check.get("subject") == subject and check.get("profile") == profile
            and check.get("validator") == profile and check.get("property", {}).get("id") == "behavior_equivalence"
            and check.get("checker", {}).get("method") == CORE_EQ_METHOD
            and check["checker"].get("name") == CORE_EQ_CHECKER
            and check["checker"].get("installation") == pins
            and check.get("global_safety_proved") is False
            and check.get("execution_authority_granted") is False,
            "Core equivalence changed its exact baseline, candidate, context, profile or installation")
    return check


def core_equivalence_query_bytes(evidence):
    """Validate the original inline SMT text; no query is regenerated or solved."""
    rows = evidence.get("queries")
    require(type(rows) is list and len(rows) == len(CORE_EQ_OBLIGATIONS)
            and all(type(row) is dict for row in rows)
            and [(row.get("name"), row.get("expected")) for row in rows] == list(CORE_EQ_OBLIGATIONS),
            "Core equivalence original query inventory changed order or omitted an obligation")
    retained, total = [], 0
    for index, row in enumerate(rows):
        require(type(row.get("smt2")) is str, "Core equivalence original SMT text is missing")
        raw = row["smt2"].encode("utf-8")
        total += len(raw)
        require(row.get("query_file") == f"{index:02d}-{row['name']}.smt2"
                and type(row.get("query_bytes")) is int and row["query_bytes"] == len(raw)
                and row.get("query_sha256") == digest(raw) and row.get("result") == row["expected"]
                and total <= 2 * 1024 * 1024,
                "Core equivalence original SMT bytes, conclusion or retention bound differ")
        retained.append((row["query_file"], raw))
    return retained


def retain_core_equivalence_queries(evidence, output):
    queries = core_equivalence_query_bytes(evidence)
    directory = Path(output) / "core-equivalence-queries"
    directory.mkdir(mode=0o700)
    retained = []
    for name, raw in queries:
        retain_bytes(directory / name, raw)
        retained.append({"path": "core-equivalence-queries/" + name,
                         "bytes": len(raw), "sha256": digest(raw)})
    return retained


def retain_core_equivalence(readback, fixture, scene, session, pins):
    from hepta import hia_scalar_call_equivalence as equivalence
    from hepta.hia_program import verify_program
    from hepta.hia_proof_contract import proof_result, assumptions_document
    comparison = scene["core_equivalence"]
    require(type(comparison) is dict and comparison.get("baseline") == scene["candidate"]
            and comparison.get("changed_Core_execution_or_adoption_qualified") is False,
            "repeated scene omitted its original Core comparison")
    require(readback.read(comparison["source"], "core-equivalence-source")
            == encoded(equivalent_repeated_document(fixture)),
            "Core equivalence changed its selected commutative helper source")
    before = verify_program(decode_json(readback.read(comparison["baseline"], "core-equivalence-baseline")))
    after = verify_program(decode_json(readback.read(comparison["candidate"], "core-equivalence-candidate")))
    require(before.sha256 == fixture["core_sha256"] == comparison["baseline"]["sha256"]
            and after.sha256 == comparison["candidate"]["sha256"]
            and before.canonical_bytes != after.canonical_bytes,
            "Core equivalence actual canonical baseline or candidate differs")
    readback.json(comparison["admitted"]["diagnostics"], "core-equivalence-diagnostics")
    result = comparison["proof"]
    receipt = readback.json(result["verification_receipt"], "core-equivalence-receipt")
    check = validate_core_equivalence_binding(result, receipt, baseline=comparison["baseline"],
        candidate=comparison["candidate"], context=session.context, profile=session.profiles["validation"],
        target_profile=session.profiles["target"], pins=pins)
    evidence = readback.json(check["evidence_artifact"], "core-equivalence-evidence")
    assumptions = readback.json(check["assumptions_artifact"], "core-equivalence-assumptions")
    # These original consumers rebind actual Core and identified solver/source
    # facts. They do not rerun validate_equivalence or replace the worker's SMT.
    equivalence.rebind_programs(evidence, before, after)
    require(equivalence.consume("proved", check["subject"], evidence) == CORE_EQ_METHOD
            and check["domain"] == equivalence.DOMAIN,
            "original Core equivalence consumer or domain differs")
    expected = proof_result(claim="behavior_equivalence", status="proved", domain=check["domain"],
        subject=check["subject"], profile=check["profile"], installation=pins, evidence=evidence)
    require({key: value for key, value in check.items()
             if key not in {"evidence_artifact", "assumptions_artifact"}} == expected
            and evidence.get("proof_binding") == expected and assumptions == assumptions_document(expected),
            "Core equivalence retained proof binding, assumptions or unproved obligations differ")
    queries = retain_core_equivalence_queries(evidence, readback.output)
    return {"method": CORE_EQ_METHOD, "baseline": comparison["baseline"],
        "candidate": comparison["candidate"], "verification_receipt": result["verification_receipt"],
        "evidence_artifact": check["evidence_artifact"], "original_proof_queries": len(queries),
        "queries": queries, "solver_reexecuted": False, "native_code_executed": False,
        "changed_Core_execution_or_adoption_qualified": False}


def retain_case_evidence(session, readback, fixture, scene, pins, invoked, held):
    """Retain actual MCP artifacts and consume the unchanged finite checker facts."""
    from hepta import hia_agent_scalar_call_execution as execution
    from hepta.hia_program import verify_program
    canonical = readback.read(scene["candidate"], "canonical-core")
    require(readback.read(scene["source"], "original-core") == encoded(fixture["document"]),
            "original Core input changed")
    program = verify_program(decode_json(canonical))
    require(program.sha256 == fixture["core_sha256"] == scene["candidate"]["sha256"],
            "actual accepted candidate differs from the genuine frozen fixture")
    context = readback.json(scene["context_result"]["manifest"], "context")
    require(context.get("installation") == pins and context.get("baseline_program") is None
            and context.get("foreign_buffer_exports", []) == []
            and context["budget"]["max_total_wall_ms"] == CONTEXT_WALL_MS
            and context["budget"]["max_native_wall_ms"] == NATIVE_WALL_MS
            and context["budget"]["max_memory_bytes"] == str(CHILD_MEMORY_BYTES),
            "context changed the existing execution budgets, installation or foreign-memory scope")
    workload = readback.json(context["workload"], "workload")
    require(workload == fixture["workload"], "actual frozen workload differs from the exported scalar entry")
    objective = readback.json(context["objective"], "objective")
    require(objective["required_claims"] == ["core_admission", "lowering_refinement"]
            and objective["metric"] == "artifact_bytes" and objective["allow_unchanged"] is True,
            "frozen acceptance objective changed")
    readback.json(context["budget"]["cost_policy"], "cost-policy")
    readback.json(scene["admitted"]["diagnostics"], "candidate-diagnostics")
    build = readback.json(scene["built"]["build_receipt"], "build-receipt")
    require(build.get("schema") == "hepta.hia.agent.build.v1"
            and build.get("installation") == pins and build.get("context") == session.context
            and build.get("candidate") == scene["candidate"] and build.get("core_sha256") == program.sha256
            and build.get("native_artifact") == scene["built"]["native_artifact"]
            and build.get("backend_profile") == session.backend and build.get("execution_profile") == PROFILE
            and build.get("verification_receipts") == [scene["core_proof"]["verification_receipt"]],
            "actual build receipt changed the source, profile or exact native inputs")
    object_bytes = readback.read(build["object_artifact"], "object")
    final_bytes = readback.read(build["native_artifact"], "final-image")
    subject = readback.json(build["execution_subject"], "execution-subject")
    require(set(subject) == execution.SUBJECT_KEYS
            and all(subject[key] == build[key] for key in execution.SUBJECT_KEYS
                    - {"schema", "input_sha256", "final_image_sha256", "native_build"})
            and subject["native_build"] == build["native_build"],
            "immutable execution subject differs from the actual build metadata")
    inputs = {"schema": execution.INPUT_SCHEMA, "execution_profile": PROFILE,
        "subject_ref": build["execution_subject"], "subject": subject, "core": program.as_dict(),
        "object_bytes_hex": object_bytes.hex(), "source_identity": execution.source_identity()}
    admitted_program, admitted_object = execution.admit_inputs(inputs, final_bytes, build["signatures"])
    require(admitted_program.sha256 == program.sha256 and admitted_object == object_bytes,
            "original execution-input consumer changed the retained native subject")
    retain_proof(readback, scene["core_proof"], "core_admission", scene, session, pins, "core-proof")
    evidence = retain_proof(readback, scene["machine_proof"], "lowering_refinement",
                            scene, session, pins, "machine-proof")
    execution.check_validation(evidence["validation"], program, object_bytes, final_bytes)
    binding = evidence["artifact_binding"]
    require(binding["object_artifact"] == build["object_artifact"]
            and binding["object_sha256"] == digest(object_bytes)
            and binding["native_artifact"] == build["native_artifact"]
            and binding["build_receipt"] == scene["built"]["build_receipt"]
            and binding["function_symbols"] == evidence["validation"]["scalar_call_profile"]["functions"],
            "independent original proof did not bind the supplied complete object and final image")
    queries = retain_queries(readback, evidence["queries"],
        [row["query_file"] for row in evidence["validation"]["obligations"]], "machine-proof")
    require(all(query["sha256"] == row["query_sha256"]
                for query, row in zip(queries, evidence["validation"]["obligations"])),
            "proof original queries differ from the actual five model obligations")
    evaluated = scene["evaluated"]
    receipt = readback.json(evaluated["evaluation_receipt"], "evaluation-receipt")
    require(receipt.get("installation") == pins and receipt.get("context") == session.context
            and receipt.get("build_receipt") == scene["built"]["build_receipt"]
            and receipt.get("verification_receipts") == scene["receipts"]
            and receipt.get("execution_subjects") == {key: build["execution_subject"] for key in ("baseline", "candidate")}
            and all(receipt.get(key) == evaluated[key] for key in (
                "baseline_artifact", "candidate_artifact", "measurements", "full_cost_ledger",
                "report_complete", "planned_workload_complete", "termination_confirmed", "outcome", FIELD)),
            "evaluation receipt lost its original subjects, proof or completion binding")
    measurements = readback.json(evaluated["measurements"], "measurements")
    require(measurements.get("context") == session.context
            and measurements.get("workload") == context["workload"]
            and measurements.get("objective") == context["objective"]
            and measurements.get("planned_workload_complete") is True
            and measurements.get("planned_cases") == len(fixture["cases"])
            and measurements.get(FIELD) == PROFILE
            and measurements.get("execution_subjects") == receipt["execution_subjects"]
            and measurements.get("universal_equivalence_or_native_refinement_proved") is False,
            "actual measurements changed the frozen workload or overstated their scope")
    children = []
    for name in ("baseline", "candidate"):
        require(measurements["native_runs"][name].get("traps") == [],
                "selected nontrapping profile produced a trapping run")
        children.append(retain_execution(readback, measurements["native_runs"][name]["normal"], inputs,
            program, object_bytes, final_bytes, fixture["cases"], "evaluation-" + name))
    ledger = readback.json(evaluated["full_cost_ledger"], "cost-ledger")
    native_ns = sum(int(row["wall_ns"]) for row in children)
    require(0 < native_ns <= NATIVE_WALL_MS * 1000000
            and ledger.get("native_child_wall_ns") == str(native_ns)
            and ledger.get("full_search_cost_complete") is False
            and ledger.get("net_optimization_benefit_proved") is False,
            "evaluation exceeded its original aggregate child cap or invented complete economic costs")
    adoption = readback.json(scene["adopted"]["adoption_receipt"], "adoption-receipt")
    require(adoption.get("context") == session.context and adoption.get("target_slot") == scene["slot"]
            and adoption.get("current") == scene["adopted"]["current"]
            and adoption.get("active_artifact") == build["native_artifact"]
            and adoption.get("evaluation_receipt") == evaluated["evaluation_receipt"]
            and adoption.get("verification_receipts") == scene["receipts"]
            and adoption.get("future_calls_only") is True and adoption.get(FIELD) == PROFILE
            and adoption.get("execution_subjects") == receipt["execution_subjects"],
            "adoption receipt lost its retained future-call binding")
    lease = readback.json(invoked["execution_receipt"], "lease-execution")
    require(lease.get("schema") == "hepta.hia.agent.lease-execution.v1" and lease.get("lease") == held
            and lease.get("function") == fixture["entry"] and lease.get("arguments") == [35]
            and lease.get("budget_scope") ==
                "one future invocation; proof, load, ABI probes and call share the existing native call cap",
            "later lease receipt changed the original invocation or native budget scope")
    children.append(retain_execution(readback, lease["outcome"], inputs, program, object_bytes, final_bytes,
                                     [fixture["cases"][1]], "lease"))
    require(len({row["pid"] for row in children}) == 3,
            "evaluation and future lease did not use three distinct fresh children")
    equivalence = (retain_core_equivalence(readback, fixture, scene, session, pins)
                   if fixture["name"] == "repeated" else None)
    return {"source": fixture["source"], "source_sha256": fixture["source_sha256"],
        "core_sha256": program.sha256, "entry": fixture["entry"], "original_proof_queries": len(queries),
        "fresh_execution_queries": sum(row["original_queries"] for row in children),
        "children": children, "original_native_budget_ms": NATIVE_WALL_MS,
        "original_memory_cap_bytes": CHILD_MEMORY_BYTES, "readback": readback.rows,
        "core_equivalence": equivalence,
        "arbitrary_program_or_whole_checker_soundness_proved": False}


def checked_release_business_scene(session, fixture, pins):
    """Execute an additional three-claim release; keep the two original scenes intact."""
    client, first = session.client, len(session.client.records)
    candidate_document = equivalent_repeated_document(fixture)
    baseline_source = session.artifact(encoded(fixture["document"]).decode("utf-8"))
    candidate_source = session.artifact(encoded(candidate_document).decode("utf-8"))
    example = session.read_json(session.manifest["resources"]["examples"])
    context_arguments = session.arguments(context=False,
        compiler_profile=session.profiles["compiler"], target_profile=session.profiles["target"],
        baseline_program=baseline_source, workload=session.artifact(fixture["workload"]),
        objective=session.manifest["resources"]["checked_release_objective"], budget={
            "max_candidates": 128, "max_model_tokens": 0, "max_total_wall_ms": CONTEXT_WALL_MS,
            "max_native_wall_ms": NATIVE_WALL_MS, "max_memory_bytes": str(CHILD_MEMORY_BYTES),
            "cost_policy": session.artifact(example["cost_policy"])})
    context = client.result("hia_context", context_arguments)
    session.context = context["context"]
    admitted = {}
    for side, source in (("baseline", baseline_source), ("candidate", candidate_source)):
        admitted[side] = client.result("hia_candidate", session.arguments(change={
            "kind": "import", "format": "core-json", "source": source}))
        require(admitted[side].get("core_admitted") is True
                and admitted[side].get("behavior_equivalence_proved") is False,
                "release import cannot supply its missing behavioral proof")
    baseline, candidate = (admitted[side]["candidate"] for side in ("baseline", "candidate"))
    require(baseline["sha256"] != candidate["sha256"],
            "checked release requires different actual baseline and candidate Core")
    baseline_core, core = session.verify(baseline), session.verify(candidate)
    behavior = session.verify(candidate, base=baseline, claims=["behavior_equivalence"])
    require(len(behavior.get("checks", [])) == 1
            and behavior["checks"][0].get("status") == "proved"
            and behavior["checks"][0].get("checker", {}).get("method") == CORE_EQ_METHOD,
            "checked release requires the actual changed-Core all-input relation")
    baseline_build = session.emit(baseline, receipts=[baseline_core["verification_receipt"]])
    build = session.emit(candidate, receipts=[core["verification_receipt"]])
    machine = client.result("hia_verify", session.arguments(candidate=candidate, base_program=None,
        validation_profile=session.profiles["validation_scalar_calls"], claims=["lowering_refinement"],
        subject={"kind": "native_artifact", "backend_profile": session.backend,
                 "native_artifact": build["native_artifact"], "build_receipt": build["build_receipt"]}))
    relations = (("core_admission", core), ("behavior_equivalence", behavior),
                 ("lowering_refinement", machine))
    for claim, result in relations:
        checks = result.get("checks", [])
        require(len(checks) == 1 and checks[0].get("claim") == claim
                and checks[0].get("status") == "proved"
                and checks[0].get("checker", {}).get("installation") == pins,
                "checked release did not establish each original required relation")
    receipts = [result["verification_receipt"] for _, result in relations]
    evaluated = session.evaluate(baseline_build, build, receipts=receipts)
    require(evaluated.get("planned_workload_complete") is True and evaluated.get("report_complete") is True
            and evaluated.get("termination_confirmed") is True and evaluated.get("adopted") is False
            and evaluated.get("outcome") in {"improved", "unchanged"} and evaluated.get(FIELD) == PROFILE,
            "checked release evaluation did not complete both original loaded subjects")
    refusals = []
    for index, (claim, _) in enumerate(relations):
        partial = receipts[:index] + receipts[index + 1:]
        controls = (
            ("hia_evaluate", session.arguments(baseline_artifact=baseline_build["native_artifact"],
                candidate_artifact=build["native_artifact"], build_receipt=build["build_receipt"],
                verification_receipts=partial)),
            ("hia_adopt", session.arguments(target_slot="scalar-checked-release-missing-" + claim,
                expected_current={"generation": "0", "epoch": "0"},
                candidate_artifact=build["native_artifact"], evaluation_receipt=evaluated["evaluation_receipt"],
                verification_receipts=partial)),
        )
        for tool, arguments in controls:
            response = client.call(tool, arguments, expected_status="rejected")
            require(response.get("error", {}).get("code") == "E_HIA_CLAIM_REQUIRED"
                    and claim in response["error"].get("message", ""),
                    "omitting a required release proof did not reject at its original claim boundary")
            refusals.append({"claim": claim, "tool": tool, "arguments": arguments, "response": response})
    slot = "scalar-checked-release-complete"
    adopted = client.result("hia_adopt", session.arguments(target_slot=slot,
        expected_current={"generation": "0", "epoch": "0"}, candidate_artifact=build["native_artifact"],
        evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
    require(adopted.get("current") == {"generation": "1", "epoch": "1"}
            and adopted.get("active_artifact") == build["native_artifact"] and adopted.get(FIELD) == PROFILE,
            "checked release adoption lost its exact proven candidate")
    calls = [row for row in client.records[first:] if "request_key" in row["arguments"]]
    rejected_keys = {row["arguments"]["request_key"] for row in refusals}
    require(calls and len(rejected_keys) == 6
            and len({row["arguments"]["request_key"] for row in calls}) == len(calls)
            and all(row.get("response", {}).get("status") ==
                    ("rejected" if row["arguments"]["request_key"] in rejected_keys else "completed")
                    for row in calls), "release requests lost their original completed or refused identities")
    return {"baseline_source": baseline_source, "candidate_source": candidate_source,
        "candidate_document": candidate_document, "context_arguments": context_arguments,
        "context_result": context, "baseline_admitted": admitted["baseline"],
        "admitted": admitted["candidate"], "baseline": baseline, "candidate": candidate,
        "baseline_core_proof": baseline_core, "core_proof": core, "behavior_proof": behavior,
        "baseline_build": baseline_build, "built": build, "machine_proof": machine,
        "evaluated": evaluated, "adopted": adopted, "slot": slot, "receipts": receipts,
        "required_claim_refusals": refusals, "original_calls": calls}


def validate_checked_release_omissions(scene):
    """Require each actual proof omission at both original business boundaries."""
    claims = ("core_admission", "behavior_equivalence", "lowering_refinement")
    rows = scene.get("required_claim_refusals")
    require(type(rows) is list and [(row.get("claim"), row.get("tool")) for row in rows]
            == [(claim, tool) for claim in claims for tool in ("hia_evaluate", "hia_adopt")],
            "release omission observations lost a required claim or business boundary")
    keys = []
    for row in rows:
        index = claims.index(row["claim"])
        arguments, response = row["arguments"], row["response"]
        require(arguments.get("verification_receipts") == scene["receipts"][:index] + scene["receipts"][index + 1:]
                and arguments.get("candidate_artifact") == scene["built"]["native_artifact"]
                and response.get("status") == "rejected"
                and response.get("error", {}).get("code") == "E_HIA_CLAIM_REQUIRED"
                and row["claim"] in response["error"].get("message", ""),
                "release omission changed the actual candidate, proof subset or refusal")
        if row["tool"] == "hia_evaluate":
            require(arguments.get("baseline_artifact") == scene["baseline_build"]["native_artifact"]
                    and arguments.get("build_receipt") == scene["built"]["build_receipt"],
                    "release omission evaluated a different baseline or build")
        else:
            require(arguments.get("evaluation_receipt") == scene["evaluated"]["evaluation_receipt"]
                    and arguments.get("expected_current") == {"generation": "0", "epoch": "0"}
                    and arguments.get("target_slot") == "scalar-checked-release-missing-" + row["claim"],
                    "release omission changed its original adoption boundary")
        keys.append(arguments.get("request_key"))
    require(all(type(key) is str and key for key in keys) and len(set(keys)) == 6,
            "release omissions do not retain six distinct original requests")


def retain_checked_release_execution(session, readback, fixture, scene, pins):
    """Consume original relations, two different native subjects and adoption facts."""
    from hepta import hia_agent_scalar_call_execution as execution
    from hepta.hia_program import verify_program
    context = readback.json(scene["context_result"]["manifest"], "release-context")
    resources = session.manifest["resources"]
    description = readback.json(resources["checked_release"], "release-profile")
    objective = readback.json(resources["checked_release_objective"], "release-objective")
    validate_checked_release_binding(session.manifest, description, objective, context,
        scene["context_result"], scene["context_arguments"], pins)
    workload = readback.json(context["workload"], "release-workload")
    require(context.get("baseline_program") == scene["baseline_source"] and workload == fixture["workload"]
            and context["budget"]["max_total_wall_ms"] == CONTEXT_WALL_MS
            and context["budget"]["max_native_wall_ms"] == NATIVE_WALL_MS
            and context["budget"]["max_memory_bytes"] == str(CHILD_MEMORY_BYTES)
            and context.get("foreign_buffer_exports", []) == [],
            "checked release changed its original baseline, workload or execution budget")
    readback.json(context["budget"]["cost_policy"], "release-cost-policy")
    subjects, facts = {}, {}
    for side, document, core_result, emitted, admitted in (
        ("baseline", fixture["document"], scene["baseline_core_proof"],
         scene["baseline_build"], scene["baseline_admitted"]),
        ("candidate", scene["candidate_document"], scene["core_proof"], scene["built"], scene["admitted"]),
    ):
        require(readback.read(scene[side + "_source"], side + "-source") == encoded(document),
                "release source artifact changed after context selection")
        program = verify_program(decode_json(readback.read(scene[side], side + "-canonical-core")))
        require(program.sha256 == scene[side]["sha256"]
                and program.canonical_bytes == verify_program(document).canonical_bytes,
                "release canonical Core differs from its original selected program")
        readback.json(admitted["diagnostics"], side + "-diagnostics")
        build = readback.json(emitted["build_receipt"], side + "-build-receipt")
        require(build.get("schema") == "hepta.hia.agent.build.v1"
                and build.get("installation") == pins and build.get("context") == session.context
                and build.get("candidate") == scene[side] and build.get("core_sha256") == program.sha256
                and build.get("native_artifact") == emitted["native_artifact"]
                and build.get("backend_profile") == session.backend and build.get("execution_profile") == PROFILE
                and build.get("verification_receipts") == [core_result["verification_receipt"]],
                "release build lost its exact Core, object, final image or admission")
        object_bytes = readback.read(build["object_artifact"], side + "-object")
        final_bytes = readback.read(build["native_artifact"], side + "-final-image")
        subject = readback.json(build["execution_subject"], side + "-execution-subject")
        require(set(subject) == execution.SUBJECT_KEYS
                and all(subject[key] == build[key] for key in execution.SUBJECT_KEYS
                        - {"schema", "input_sha256", "final_image_sha256", "native_build"})
                and subject["native_build"] == build["native_build"],
                "release native subject differs from the original build")
        inputs = {"schema": execution.INPUT_SCHEMA, "execution_profile": PROFILE,
            "subject_ref": build["execution_subject"], "subject": subject, "core": program.as_dict(),
            "object_bytes_hex": object_bytes.hex(), "source_identity": execution.source_identity()}
        admitted_program, admitted_object = execution.admit_inputs(inputs, final_bytes, build["signatures"])
        require(admitted_program.sha256 == program.sha256 and admitted_object == object_bytes,
                "release original input consumer changed its selected subject")
        retain_proof(readback, core_result, "core_admission", {"candidate": scene[side]},
                     session, pins, side + "-core-proof")
        subjects[side] = build["execution_subject"]
        facts[side] = {"program": program, "object": object_bytes, "image": final_bytes,
                       "inputs": inputs, "build": build}
    require(facts["baseline"]["program"].canonical_bytes != facts["candidate"]["program"].canonical_bytes,
            "release evidence replaced the changed candidate with its baseline")
    # The original proof-only consumer receives these same actual before/after
    # artifacts. Execution is observed separately in the two owned runs below.
    proof_view = {"candidate": scene["baseline"], "core_equivalence": {
        "baseline": scene["baseline"], "candidate": scene["candidate"], "source": scene["candidate_source"],
        "admitted": scene["admitted"], "proof": scene["behavior_proof"],
        "changed_Core_execution_or_adoption_qualified": False}}
    equivalence = retain_core_equivalence(readback, fixture, proof_view, session, pins)
    candidate = facts["candidate"]
    evidence = retain_proof(readback, scene["machine_proof"], "lowering_refinement",
                            scene, session, pins, "release-machine-proof")
    execution.check_validation(evidence["validation"], candidate["program"], candidate["object"], candidate["image"])
    binding, build = evidence["artifact_binding"], candidate["build"]
    require(binding["object_artifact"] == build["object_artifact"]
            and binding["object_sha256"] == digest(candidate["object"])
            and binding["native_artifact"] == build["native_artifact"]
            and binding["build_receipt"] == scene["built"]["build_receipt"],
            "release independent proof belongs to different object or final bytes")
    queries = retain_queries(readback, evidence["queries"],
        [row["query_file"] for row in evidence["validation"]["obligations"]], "release-machine-proof")
    require(len(queries) == 5 and all(query["sha256"] == row["query_sha256"]
                for query, row in zip(queries, evidence["validation"]["obligations"])),
            "release original machine queries differ from their five actual obligations")
    evaluated = scene["evaluated"]
    receipt = readback.json(evaluated["evaluation_receipt"], "release-evaluation-receipt")
    require(receipt.get("installation") == pins and receipt.get("context") == session.context
            and receipt.get("build_receipt") == scene["built"]["build_receipt"]
            and receipt.get("verification_receipts") == scene["receipts"]
            and receipt.get("execution_subjects") == subjects
            and receipt.get("baseline_artifact") == scene["baseline_build"]["native_artifact"]
            and receipt.get("candidate_artifact") == scene["built"]["native_artifact"]
            and all(receipt.get(key) == evaluated[key] for key in (
                "baseline_artifact", "candidate_artifact", "measurements", "full_cost_ledger",
                "report_complete", "planned_workload_complete", "termination_confirmed", "outcome", FIELD)),
            "release evaluation lost the baseline, candidate or original three proofs")
    measurements = readback.json(evaluated["measurements"], "release-measurements")
    require(measurements.get("context") == session.context and measurements.get("workload") == context["workload"]
            and measurements.get("objective") == context["objective"]
            and measurements.get("planned_workload_complete") is True
            and measurements.get("planned_cases") == len(fixture["cases"])
            and measurements.get(FIELD) == PROFILE and measurements.get("execution_subjects") == subjects
            and measurements.get("universal_equivalence_or_native_refinement_proved") is False,
            "release measurements changed their original subjects or claimed to replace proof")
    children = []
    for side in ("baseline", "candidate"):
        actual = facts[side]
        require(measurements["native_runs"][side].get("traps") == [],
                "nontrapping checked release produced an unexpected native trap")
        children.append(retain_execution(readback, measurements["native_runs"][side]["normal"],
            actual["inputs"], actual["program"], actual["object"], actual["image"],
            fixture["cases"], "release-loaded-" + side))
    require(len({row["pid"] for row in children}) == 2,
            "checked release requires two separately owned loaded-image observations")
    ledger = readback.json(evaluated["full_cost_ledger"], "release-cost-ledger")
    native_ns = sum(int(row["wall_ns"]) for row in children)
    require(0 < native_ns <= NATIVE_WALL_MS * 1000000 and ledger.get("native_child_wall_ns") == str(native_ns)
            and ledger.get("full_search_cost_complete") is False and ledger.get("net_optimization_benefit_proved") is False,
            "release changed its original aggregate native cap or claimed unmeasured economic benefit")
    validate_checked_release_omissions(scene)
    adoption = readback.json(scene["adopted"]["adoption_receipt"], "release-adoption-receipt")
    require(adoption.get("context") == session.context and adoption.get("target_slot") == scene["slot"]
            and adoption.get("current") == scene["adopted"]["current"]
            and adoption.get("active_artifact") == scene["built"]["native_artifact"]
            and adoption.get("evaluation_receipt") == evaluated["evaluation_receipt"]
            and adoption.get("verification_receipts") == scene["receipts"]
            and adoption.get("future_calls_only") is True and adoption.get(FIELD) == PROFILE
            and adoption.get("execution_subjects") == subjects,
            "checked release adoption lost its original relation, load or future-call binding")
    return {"baseline": scene["baseline"], "candidate": scene["candidate"],
        "acceptance_profile": context["acceptance_profile"], "required_claims": objective["required_claims"],
        "original_equivalence_queries": equivalence["original_proof_queries"],
        "original_machine_queries": len(queries), "fresh_execution_queries": sum(row["original_queries"] for row in children),
        "core_equivalence": equivalence, "children": children, "required_claim_refusals": 6,
        "original_native_budget_ms": NATIVE_WALL_MS, "original_memory_cap_bytes": CHILD_MEMORY_BYTES,
        "readback": readback.rows, "changed_Core_execution_or_adoption_qualified": True,
        "lease_invocation_in_this_scene": False, "whole_language_soundness_proved": False}


class SourceBoundTransport:
    """Retain original transport behavior and check selected source around each RPC."""
    def __init__(self, transport, check_sources):
        self.transport, self.check_sources = transport, check_sources

    def __getattr__(self, name):
        return getattr(self.transport, name)

    def _call(self, method, *args):
        self.check_sources()
        result = getattr(self.transport, method)(*args)
        self.check_sources()
        return result

    def rpc(self, method, arguments):
        return self._call("rpc", method, arguments)

    def call(self, tool, arguments):
        return self._call("call", tool, arguments)

    def list_tools(self):
        return self._call("list_tools")


def consumer_request(fixture, scene, pins, action, lease=None):
    require(action in CONSUMER_ACTIONS and (lease is None) == (action == "acquire"),
            "lease action requires its original acquired lease")
    return {"schema": CONSUMER_REQUEST_SCHEMA, "execution_profile": PROFILE,
        "case": fixture["name"], "action": action, "installation": pins,
        "context": scene["context_result"]["context"], "slot": scene["slot"],
        "current": {"generation": "1", "epoch": "1"}, "artifact": scene["built"]["native_artifact"],
        "core_sha256": fixture["core_sha256"], "function": fixture["entry"],
        "arguments": [35], "expected_values": fixture["cases"][1]["expected"]["values"], "lease": lease}


def validate_consumer_request(request, fixture):
    require(type(request) is dict and set(request) == {
        "schema", "execution_profile", "case", "action", "installation", "context", "slot",
        "current", "artifact", "core_sha256", "function", "arguments", "expected_values", "lease"},
        "consumer requires the exact fixed request schema")
    require(request["schema"] == CONSUMER_REQUEST_SCHEMA and request["execution_profile"] == PROFILE
            and request["case"] == fixture["name"] and request["action"] in CONSUMER_ACTIONS
            and request["slot"] == "scalar-mcp-" + fixture["name"]
            and request["current"] == {"generation": "1", "epoch": "1"}
            and request["core_sha256"] == fixture["core_sha256"] and request["function"] == fixture["entry"]
            and request["arguments"] == [35] and request["expected_values"] == fixture["cases"][1]["expected"]["values"],
            "consumer request differs from its fixed actual exported invocation")
    require((request["lease"] is None) == (request["action"] == "acquire"),
            "consumer cannot substitute acquisition for a retained lease action")
    if request["lease"] is not None:
        held = request["lease"]
        require(type(held) is dict and set(held) == {"id", "slot", "generation", "artifact"}
                and held["slot"] == request["slot"] and held["generation"] == request["current"]["generation"]
                and held["artifact"] == request["artifact"],
                "consumer lease does not name the adopted original generation")


def validate_snapshot(snapshot, request, expected_count):
    require(type(snapshot) is dict and snapshot.get("target_slot") == request["slot"]
            and snapshot.get("current") == request["current"]
            and snapshot.get("active_artifact") == request["artifact"]
            and snapshot.get("context") == request["context"]["id"]
            and type(snapshot.get("in_flight_leases")) is int
            and snapshot["in_flight_leases"] == expected_count
            and snapshot.get("snapshot_is_adoption_authority") is False,
            "actual durable slot snapshot differs from its expected generation, context or lease count")


def validate_consumer_result(result, request):
    action = request["action"]
    if action == "acquire":
        require(type(result) is dict and set(result) == {"id", "slot", "generation", "artifact"}
                and type(result["id"]) is str and re.fullmatch("lease-[0-9a-f]{32}", result["id"])
                and result["slot"] == request["slot"] and result["generation"] == request["current"]["generation"]
                and result["artifact"] == request["artifact"], "consumer acquired a different slot generation")
    elif action == "invoke":
        require(type(result) is dict and result.get("status") == "returned"
                and result.get("values") == request["expected_values"] and result.get("termination_confirmed") is True
                and result.get("generation") == request["current"]["generation"] and result.get("artifact") == request["artifact"]
                and result.get(FIELD) == PROFILE and type(result.get("execution_receipt")) is dict,
                "consumer did not execute the exact retained scalar invocation")
    elif action == "release":
        require(result == {"released": True, "generation": request["current"]["generation"], "artifact_retained": True},
                "consumer failed to release the original lease without dropping its artifact")
    else:
        require(result == {"rejected": "E_HIA_LEASE", "phase": "admission",
                           "message": "lease is released, unknown or modified"},
                "released lease was not refused by the original lease admission rule")


def consumer_main(argv):
    """Fixed reviewed future-call API, run only as an actual Runtime process owner."""
    parser = argparse.ArgumentParser(description="Fixed ordinary Runtime scalar-call lease consumer")
    for name in ("runtime-source", "hepta", "state-root", "artifact-root", "import-cache"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "consumer requires Python -I -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 consumer required")
    owner = os.environ.get("HEPTA_RUNTIME_JOB_ID")
    require(type(owner) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", owner),
            "consumer requires its original Runtime process owner")
    runtime_source, hepta = args.runtime_source.resolve(), args.hepta.resolve()
    for path in (args.runtime_source, args.hepta, args.state_root, args.artifact_root):
        require(path.is_absolute() and path.resolve(strict=True) == path,
                "consumer source and state paths must be original canonical paths")
    require_source_pair(runtime_source, args.expected_hepta_source)
    support, common, sources, pair = load_reviewed_support(runtime_source, args.expected_runtime_source,
        expected_hepta_source=args.expected_hepta_source)
    common.preserved_environment(os.environ)
    before = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
              "hepta": support.source_identity(hepta, args.expected_hepta_source)}
    imports = support.prepare_source_imports([hepta, runtime_source], args.import_cache)
    sys.path.insert(0, str(hepta))
    raw = sys.stdin.buffer.read(65537)
    require(0 < len(raw) <= 65536, "consumer request exceeds its fixed byte bound")
    request = decode_json(raw)
    require(raw == encoded(request) + b"\n", "consumer input must be the exact canonical request")
    fixture = source_case(hepta, request.get("case"))
    validate_consumer_request(request, fixture)
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import AgentRejected
    from hepta.hia_scalar_call_execution_scope import scalar_call_execution_scope
    with scalar_call_execution_scope(PROFILE):
        pins = installation_manifest()
        validate_pins(pins, hepta, runtime_source, pair)
        require(pins == request["installation"], "consumer installation differs from the actual MCP worker")
        service = HIAAgentService(args.state_root, artifact_roots=(args.artifact_root,))
        try:
            require(service.identities == pins, "consumer service opened a different installation")
            action = request["action"]
            count_before = 0 if action in {"acquire", "released-invoke"} else 1
            snapshot_before = service.inspect_slot(request["slot"])
            validate_snapshot(snapshot_before, request, count_before)
            if action == "acquire":
                result = service.acquire_slot(request["slot"])
            elif action == "invoke":
                result = service.invoke_lease(request["lease"], request["function"], request["arguments"])
            elif action == "release":
                result = service.release_slot(request["lease"])
            else:
                try:
                    service.invoke_lease(request["lease"], request["function"], request["arguments"])
                except AgentRejected as error:
                    result = {"rejected": error.code, "phase": error.phase, "message": str(error)}
                else:
                    raise RuntimeError("released lease remained callable")
            validate_consumer_result(result, request)
            snapshot_after = service.inspect_slot(request["slot"])
            validate_snapshot(snapshot_after, request, 1 if action in {"acquire", "invoke"} else 0)
            require(installation_manifest() == pins, "consumer installation changed during its action")
        finally:
            service.close()
    after = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
             "hepta": support.source_identity(hepta, args.expected_hepta_source)}
    imports_after = [support.source_import_inventory(root) for root in (hepta, runtime_source)]
    require(before == after and imports == imports_after, "consumer source changed during its action")
    report = {"schema": CONSUMER_SCHEMA, "complete": True, "process_job_id": owner,
        "request_sha256": digest(encoded(request)), "execution_profile": PROFILE, "action": request["action"],
        "installation": pins, "sources": before, "sources_after": after, "qualification_sources": sources,
        "python_source_imports": imports, "python_source_imports_after": imports_after,
        "snapshot_before": snapshot_before, "snapshot_after": snapshot_after, "result": result,
        "native_worker_release_claimed": False, "retained_receipt_authorizes_execution": False}
    sys.stdout.buffer.write(encoded(report) + b"\n")
    sys.stdout.buffer.flush()
    return 0


def consumer_start_arguments(request, *, config, runtime_source, hepta, sources, private):
    action, case = request["action"], request["case"]
    require(action in CONSUMER_ACTIONS and case in CASES, "unknown fixed consumer action")
    # Same key and body after an uncertain acknowledgement: never invent a retry.
    return {"host": "loopback", "executable": sys.executable,
        "args": ["-I", "-B", str(runtime_source / DRIVER), "--consumer",
            "--runtime-source", str(runtime_source), "--hepta", str(hepta),
            "--expected-runtime-source", sources["runtime"]["commit"],
            "--expected-hepta-source", sources["hepta"]["commit"],
            "--state-root", config["hia_worker"]["state_root"],
            "--artifact-root", config["hia_worker"]["artifact_roots"][0],
            "--import-cache", str(private / ("consumer-import-cache-" + case + "-" + action))],
        "cwd": str(hepta), "env": {}, "stdin": (encoded(request) + b"\n").decode("utf-8"),
        "idempotency_key": "scalar-mcp/" + case + "/lease-" + action,
        "timeout_seconds": WORKER_WALL_SECONDS, "memory_max_bytes": WORKER_MEMORY_BYTES,
        "cpu_quota_percent": 100, "nice": 0}


def request_digest(arguments):
    # Exact Runtime RequestBinding fields; all optional fields are explicit.
    keys = {"args", "cpu_quota_percent", "cwd", "env", "executable", "host",
            "memory_max_bytes", "nice", "stdin", "timeout_seconds"}
    require(set(arguments) == keys | {"idempotency_key"}, "consumer process request fields changed")
    return digest(encoded({key: arguments[key] for key in keys}))


def validate_consumer_owner(owner, arguments):
    require(type(owner) is dict and type(owner.get("id")) is str
            and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", owner["id"])
            and owner.get("host") == arguments["host"]
            and owner.get("execution_mode") == "operator"
            and owner.get("idempotency_key") == arguments["idempotency_key"]
            and owner.get("request_digest") == request_digest(arguments)
            and owner.get("executable") == arguments["executable"] and owner.get("args") == arguments["args"]
            and owner.get("cwd") == arguments["cwd"] and owner.get("env_keys") == [],
            "consumer owner lost its exact command, stdin, limits or operation key")


def validate_terminal(status, owner):
    require(status.get("job_id") == owner and status.get("state") == "succeeded"
            and type(status.get("exit_code")) is int and status["exit_code"] == 0
            and status.get("terminal_publication_confirmed") is True,
            "original consumer lacks its confirmed successful terminal observation")


def retain_consumer(support, transport, arguments, request, *, config, pins, sources,
                    source_hashes, imports, output, journal, label, replay=None):
    before = support.job_ids(transport, journal)
    started = time.monotonic_ns()
    launch = support.generic_call(transport, "process_start", arguments, journal)
    owner = launch.get("job", {})
    validate_consumer_owner(owner, arguments)
    if replay is None:
        require(launch.get("reused") is False and owner["id"] not in before,
                "new consumer did not receive one distinct original owner")
    else:
        require(launch.get("reused") is True and launch.get("retried_launch") is False
                and owner["id"] == replay["owner"]["id"], "terminal consumer replay relaunched or changed owner")
    status = support.generic_call(transport, "process_status", {"host": "loopback", "job_id": owner["id"]}, journal)
    while status.get("terminal_publication_confirmed") is not True:
        require(time.monotonic_ns() - started < WORKER_WALL_SECONDS * 1000000000,
                "original consumer did not reach a confirmed terminal within its observation budget")
        status = support.generic_call(transport, "process_wait",
            {"host": "loopback", "job_id": owner["id"], "timeout_seconds": 30}, journal)
    require(time.monotonic_ns() - started <= WORKER_WALL_SECONDS * 1000000000,
            "original consumer terminal was observed beyond the unchanged outer budget")
    validate_terminal(status, owner["id"])
    after = support.job_ids(transport, journal)
    require(after == before if replay is not None else set(after) == set(before) | {owner["id"]},
            "consumer execution or replay created an unexpected owner")
    directory = output / label
    directory.mkdir(mode=0o700)
    owner_path = Path(config["state_dir"]) / "jobs" / (owner["id"] + ".json")
    require(not owner_path.is_symlink(), "original consumer owner record cannot be a symlink")
    owner_raw = owner_path.read_bytes()
    durable_owner = decode_json(owner_raw)
    validate_consumer_owner(durable_owner, arguments)
    require(durable_owner["id"] == owner["id"], "durable consumer record changed its original identity")
    with (directory / "owner-record.json").open("xb") as stream:
        stream.write(owner_raw)
        stream.flush()
        os.fsync(stream.fileno())
    captured = support.retain_failed_worker_output(transport, owner["id"], output, journal, directory_name=label)
    require(captured["status"] == "COMPLETE" and captured["streams"]["stderr"]["retained_bytes"] == 0,
            "consumer requires complete stdout and empty stderr")
    raw = (output / label / captured["streams"]["stdout"]["path"]).read_bytes()
    report = decode_json(raw)
    require(report.get("schema") == CONSUMER_SCHEMA and report.get("complete") is True
            and report.get("process_job_id") == owner["id"]
            and report.get("request_sha256") == digest(encoded(request))
            and report.get("execution_profile") == PROFILE and report.get("action") == request["action"]
            and report.get("installation") == pins and report.get("sources") == sources
            and report.get("sources_after") == sources and report.get("qualification_sources") == source_hashes
            and report.get("python_source_imports") == imports and report.get("python_source_imports_after") == imports
            and report.get("native_worker_release_claimed") is False
            and report.get("retained_receipt_authorizes_execution") is False,
            "consumer terminal report lost original request, source, installation or scope binding")
    validate_snapshot(report["snapshot_before"], request, 0 if request["action"] in {"acquire", "released-invoke"} else 1)
    validate_snapshot(report["snapshot_after"], request, 1 if request["action"] in {"acquire", "invoke"} else 0)
    validate_consumer_result(report["result"], request)
    if replay is not None:
        require(report == replay["report"] and captured["streams"]["stdout"]["sha256"]
                == replay["capture"]["streams"]["stdout"]["sha256"], "consumer replay changed its retained original output")
    return {"arguments": arguments, "request": request, "launch": launch, "owner": owner,
            "durable_owner": durable_owner, "durable_owner_sha256": digest(owner_raw),
            "status": status, "capture": captured, "report": report}


def validate_business_owner_bytes(raw, expected, original, *, expected_sha256=None):
    owner = decode_json(raw)
    key = "hia-agent-" + digest(encoded({"tool": original["tool"],
                                       "key": original["arguments"]["request_key"]}))
    require(type(owner) is dict and owner == expected and owner.get("host") == "loopback"
            and owner.get("idempotency_key") == key,
            "original business owner changed its retained identity or request key")
    require(expected_sha256 is None or digest(raw) == expected_sha256,
            "original business owner bytes changed across replay")
    return digest(raw)


def read_business_owner(config, original, captured, *, expected_sha256=None):
    identity = captured["owner"]["id"]
    require(type(identity) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", identity),
            "original business owner has an invalid job identity")
    path = Path(config["state_dir"]) / "jobs" / (identity + ".json")
    require(path.is_file() and not path.is_symlink(), "original business owner is not an ordinary file")
    raw = path.read_bytes()
    validate_business_owner_bytes(raw, captured["owner"], original, expected_sha256=expected_sha256)
    return raw


def capture_business_owners(support, transport, config, calls, pins, output, journal, phase):
    captures = []
    for index, original in enumerate(calls):
        directory = "%s-%02d-%s" % (phase, index, original["tool"])
        captured = support.retain_selected_worker_report(transport, config, original, pins, output, journal,
                                                        directory_name=directory)
        raw = read_business_owner(config, original, captured)
        retain_bytes(output / directory / "owner-record.json", raw)
        captured["durable_owner_original"] = {"path": directory + "/owner-record.json",
                                             "bytes": len(raw), "sha256": digest(raw)}
        captures.append(captured)
    require(len({row["owner"]["id"] for row in captures}) == len(captures),
            "distinct original business requests lost their separate owner identities")
    return captures


def replay_business(support, transport, client, calls, captures, journal, *, config):
    require(calls and len(calls) == len(captures), "business replay omitted an original owner")
    before = support.job_ids(transport, journal)
    statuses, owners = [], []
    for original, captured in zip(calls, captures):
        original_sha256 = captured["durable_owner_original"]["sha256"]
        read_business_owner(config, original, captured, expected_sha256=original_sha256)
        require(client.call(original["tool"], original["arguments"],
                expected_status=original["response"]["status"]) == original["response"],
                "completed MCP replay changed its original result")
        owner = captured["owner"]["id"]
        status = support.generic_call(transport, "process_status", {"host": "loopback", "job_id": owner}, journal)
        validate_terminal(status, owner)
        read_business_owner(config, original, captured, expected_sha256=original_sha256)
        statuses.append(status)
        owners.append({"job_id": owner, "sha256": original_sha256})
    require(support.job_ids(transport, journal) == before, "completed MCP replay launched another owner")
    return {"jobs_before": before, "jobs_after": before, "original_terminals": statuses,
            "original_owner_bytes": owners}


def retained_owner_ids(report):
    result = set()
    for section in ("checked_release_context", "checked_release_execution"):
        for capture in report.get(section, {}).get("original_workers", []):
            if capture.get("capture", {}).get("status") == "COMPLETE":
                result.add(capture["owner"]["id"])
    for case in report["cases"]:
        captures = [*case.get("original_workers", []), *case.get("consumers", {}).values()]
        for capture in captures:
            if capture.get("capture", {}).get("status") == "COMPLETE":
                result.add(capture["owner"]["id"])
    return result


def refused_object(session, scene):
    """Normal documented unsupported output request, with its actual refusal owner."""
    args = session.arguments(candidate=scene["candidate"], backend_profile=session.backend,
        output_kind="object", codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
        verification_receipts=[scene["core_proof"]["verification_receipt"]])
    response = session.client.call("hia_emit", args, expected_status="rejected")
    require(response.get("error", {}).get("code") == "E_HIA_EXECUTION_PROFILE"
            and response["error"].get("phase") == "codegen"
            and response["error"].get("message") ==
                "scalar-call execution requires canonical nontrapping shared scalar output"
            and "result" not in response,
            "unsupported object output did not preserve the original scoped refusal")
    return {"tool": "hia_emit", "arguments": args, "response": response}


def environment_workspace(args, environment, support, common):
    """Keep the two original routes and select a separately owned private fixture."""
    if args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
        return support.private_local_workspace(args, environment)
    require(not args.allow_private_local_sshd and args.private_local_root is None,
            "private local fields require their explicit environment profile")
    return common.environment_workspace(args, environment)


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "runtime-source", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--ancestry-evidence", type=Path,
                        help="explicit tracked raw-commit parent witness for a normal shallow checkout")
    parser.add_argument("--expected-runtime-binary-sha256", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    parser.add_argument("--environment-profile", choices=(GITHUB_ENVIRONMENT, EXISTING_DEV_ENVIRONMENT,
                        PRIVATE_LOCAL_ENVIRONMENT),
                        default=GITHUB_ENVIRONMENT)
    parser.add_argument("--existing-dev-ssh-target")
    parser.add_argument("--existing-dev-root", type=Path)
    parser.add_argument("--allow-private-local-sshd", action="store_true")
    parser.add_argument("--private-local-root", type=Path)
    return parser


def main(argv=None):
    args = argument_parser().parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "qualification requires Python -I -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 host required")
    require_source_pair(args.runtime_source, args.expected_hepta_source)
    require(re.fullmatch("[0-9a-f]{64}", args.expected_runtime_binary_sha256) is not None,
            "the operator must freeze the actual Runtime binary SHA256")
    runtime, runtime_source, hepta = args.runtime.resolve(), args.runtime_source.resolve(), args.hepta.resolve()
    support, common, source_hashes, pair = load_reviewed_support(runtime_source, args.expected_runtime_source,
        expected_hepta_source=args.expected_hepta_source)
    ancestry_raw = ancestry_custody = None
    if args.ancestry_evidence is None:
        ancestry = require_product_ancestry(runtime_source, args.expected_runtime_source)
    else:
        ancestry, ancestry_raw, ancestry_custody = recorded_product_ancestry(
            runtime_source, args.expected_runtime_source, args.ancestry_evidence)
    workspace = environment_workspace(args, os.environ, support, common)
    environment = common.preserved_environment(os.environ)
    os.umask(0o077)
    output = args.output.resolve()
    require(output.is_relative_to(workspace), "output must be in the explicitly selected qualification workspace")
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    inputs = output / "inputs"
    inputs.mkdir(mode=0o700)
    ssh = transport = client = journal = None
    report = {"schema": "hepta.runtime.scalar-call-mcp-qualification.v1",
        "status": "STARTED", "runtime_mcp_qualified": False, "checks": {}, "cases": [],
        "environment_profile": args.environment_profile,
        "environment_observation": {"GITHUB_ACTIONS": os.environ.get("GITHUB_ACTIONS"),
                                    "RUNNER_ENVIRONMENT": os.environ.get("RUNNER_ENVIRONMENT")},
        "transport_sessions": [], "qualification_sources": {**source_hashes,
            **({PRODUCT_ANCESTRY_PATH: digest(ancestry_raw)} if ancestry_raw is not None else {})},
        "product_ancestry": ancestry,
        "scope": {"execution_profile": PROFILE, "transport": "actual_Rust_stdio_MCP_and_configured_SSH",
            "lease_consumer": "fixed_hosted_API_under_actual_Runtime_process_owner",
            "native_worker_release_qualified": False, "production_deployed": False,
            "whole_language_soundness_proved": False, "loop_or_resource_execution_proved": False,
            "net_optimization_benefit_proved": False, "retained_receipt_authorizes_execution": False,
            "changed_Core_execution_or_adoption_qualified": False}}
    started = time.monotonic_ns()
    cleanup_errors = []
    active_leases = {}

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        report["active_leases"] = active_leases
        if client is not None:
            report["calls"] = client.records
        write_json(output / "report.json", report)

    def close_transport():
        nonlocal transport
        if transport is not None:
            active, transport = transport, None
            report["transport_sessions"].append({"initialize": active.initialized,
                "protocol": active.protocol_records, "stderr": active.stderr()})
            active.close()
            save()

    def check_sources():
        if ancestry_custody is not None:
            current = read_product_ancestry(args.ancestry_evidence, time.monotonic() + 10)
            require(current == (ancestry_raw, ancestry_custody),
                    "original product ancestry evidence changed during qualification")
        observed = [support.source_import_inventory(root) for root in (hepta, runtime_source)]
        require(observed == report["python_source_imports"], "importable source changed during MCP qualification")
        require(digest(runtime.read_bytes()) == report["runtime_binary_sha256"],
                "Runtime executable changed during qualification")
        for name, sha in report["selected_inputs"].items():
            root, relative = name.split(":", 1)
            require(digest((hepta if root == "hepta" else runtime_source).joinpath(relative).read_bytes()) == sha,
                    "selected non-Python input changed during qualification")
        if args.environment_profile in (EXISTING_DEV_ENVIRONMENT, PRIVATE_LOCAL_ENVIRONMENT) and ssh is not None:
            ssh.check_selection()

    def checked_call(tool, arguments):
        return transport.call(tool, arguments)

    try:
        if ancestry_raw is not None:
            retain_bytes(output / "product-ancestry.json", ancestry_raw)
        save()
        journal = (output / "calls.jsonl").open("xb")
        report["sources"] = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
                             "hepta": support.source_identity(hepta, args.expected_hepta_source)}
        report["runtime_binary_sha256"] = digest(runtime.read_bytes())
        require(report["runtime_binary_sha256"] == args.expected_runtime_binary_sha256,
                "actual Runtime executable differs from its operator-pinned binary")
        report["python"] = {"executable": sys.executable, "version": sys.version}
        report["selected_inputs"] = {
            "hepta:" + name: digest((hepta / name).read_bytes()) for name in (
                "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                "examples/hia_safe_core/scalar_calls_repeated.core.hepta",
                "examples/hia_safe_core/scalar_calls_depth4.core.hepta")}
        report["selected_inputs"].update({
            "runtime:" + name: digest((runtime_source / name).read_bytes()) for name in (
                "src/mcp/hia_tool_catalog.json", "deploy/contracts/hepta-hia-agent-native-v1.json")})
        if ancestry_raw is not None:
            report["selected_inputs"]["runtime:" + PRODUCT_ANCESTRY_PATH] = digest(ancestry_raw)
        report["python_source_imports"] = support.prepare_source_imports(
            [hepta, runtime_source], private / "qualification-import-cache")
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_qualification import ToolClient, Session
        from tools.hia_agent_native_transport import MCPStdio
        from hepta.hia_agent_contract import installation_manifest
        from hepta.hia_scalar_call_execution_scope import scalar_call_execution_scope
        installed = support.retained_selfhost_command(installation_command(sys.executable),
            directory=output, label="installation", environment=environment, timeout=30,
            stdout_limit=131072, working_directory=hepta)
        require(installed.returncode == 0 and installed.stderr == b"", "actual selected Worker installation failed")
        pins = decode_json(installed.stdout)
        validate_pins(pins, hepta, runtime_source, pair)
        report["installation"] = pins
        report["checks"]["exact_pair_and_actual_worker_installation"] = True
        if args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
            ssh = support.private_local_ssh_fixture(runtime_source, args.expected_runtime_source,
                                                    private, output, environment)
            report["private_local_ssh_fixture_sha256"] = ssh.source_sha256
        elif args.environment_profile == EXISTING_DEV_ENVIRONMENT:
            ssh = support.ExistingDevSSH(private, output, environment, target=args.existing_dev_ssh_target)
        else:
            ssh = support.DisposableSSH(private, output, environment)
        ssh.start()
        report["checks"]["actual_authorized_SSH_and_user_resource_properties"] = True
        save()
        config = runtime_configuration(hepta=hepta, runtime_source=runtime_source, output=output,
            private=private, inputs=inputs, target=ssh.target, pins=pins, python=sys.executable)
        if args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
            config["hosts"]["loopback"]["ssh_config_file"] = str(ssh.ssh_config_file)
        config_path = output / "runtime-config.json"
        write_json(config_path, config)


        def open_transport():
            check_sources()
            actual = MCPStdio([str(runtime), "mcp", "--path", str(output), "--runtime-config", str(config_path)],
                              cwd=runtime_source, env=ssh.env, timeout=180)
            try:
                check_sources()
            except BaseException:
                actual.close()
                raise
            return SourceBoundTransport(actual, check_sources)

        def run_consumer(case_output, fixture, scene, action, *, held=None, replay=None):
            request = consumer_request(fixture, scene, pins, action, held)
            arguments = consumer_start_arguments(request, config=config, runtime_source=runtime_source,
                hepta=hepta, sources=report["sources"], private=private)
            return retain_consumer(support, transport, arguments, request, config=config,
                pins=pins, sources=report["sources"], source_hashes=source_hashes,
                imports=report["python_source_imports"], output=case_output, journal=journal,
                label="consumer-" + action + ("-restart-replay" if replay is not None else ""),
                replay=replay)

        transport = open_transport()
        listing = transport.list_tools()
        sys.path.insert(0, str(runtime_source / "deploy"))
        from hia_mcp_catalog import freeze, verify_native
        verify_native(listing)
        require(decode_json((runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes()) == freeze(),
                "actual registered HIA tool family differs from the frozen deployment contract")
        report["tools_list"] = listing
        report["checks"]["actual_twelve_tool_family_and_original_schemas"] = True
        client = ToolClient(checked_call, catalog_path=hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                           journal=lambda event: support.record(journal, event))
        with scalar_call_execution_scope(PROFILE):
            require(installation_manifest() == pins, "source consumer and actual Worker installation differ")
            release_output = output / "checked-release-context"
            release_output.mkdir(mode=0o700)
            release_session = Session(client, prefix="scalar-mcp-checked-release-context")
            release_readback = common.ToolReadback(release_session, release_output)
            release_scene = checked_release_context_scene(release_session, release_readback, pins)
            report["checked_release_context"] = release_scene
            save()
            release_scene["original_workers"] = capture_business_owners(
                support, transport, config, release_scene["original_calls"], pins,
                release_output, journal, "release-context-worker-original")
            write_json(release_output / "report.json", release_scene)
            report["checks"]["actual_MCP_checked_release_issued_objective_context_binding"] = True
            save()
            for name in CASES:
                case_output = output / name
                case_output.mkdir(mode=0o700)
                fixture = source_case(hepta, name)
                write_json(case_output / "fixture.json", fixture)
                session = Session(client, prefix="scalar-mcp-" + name)
                readback = common.ToolReadback(session, case_output)
                discovery = validate_discovery(session, readback, pins)
                case_report = {"case": name, "entry": fixture["entry"], "complete": False,
                               "discovery": discovery, "consumers": {}}
                report["cases"].append(case_report)
                save()
                scene = business_scene(session, fixture, pins)
                case_report["scene"] = scene
                refusal = refused_object(session, scene)
                original_calls = [*scene["original_calls"], refusal]
                captures = capture_business_owners(support, transport, config, original_calls, pins,
                                                   case_output, journal, "worker-original")
                case_report["original_workers"] = captures
                acquire = run_consumer(case_output, fixture, scene, "acquire")
                held = acquire["report"]["result"]
                active_leases[name] = held
                case_report["consumers"]["acquire"] = acquire
                save()
                case_report["same_key_replay"] = replay_business(
                    support, transport, client, original_calls, captures, journal, config=config)
                close_transport()
                transport = open_transport()
                require(transport.list_tools() == listing, "Runtime restart changed its complete tool catalog")
                case_report["restart_replay"] = replay_business(
                    support, transport, client, original_calls, captures, journal, config=config)
                case_report["consumers"]["acquire_restart_replay"] = run_consumer(
                    case_output, fixture, scene, "acquire", replay=acquire)
                invoke = run_consumer(case_output, fixture, scene, "invoke", held=held)
                case_report["consumers"]["invoke"] = invoke
                release = run_consumer(case_output, fixture, scene, "release", held=held)
                case_report["consumers"]["release"] = release
                del active_leases[name]
                case_report["consumers"]["released_invoke"] = run_consumer(
                    case_output, fixture, scene, "released-invoke", held=held)
                save()
                # No bulk evidence reads precede the context-bound business path.
                case_report["evidence"] = retain_case_evidence(
                    session, readback, fixture, scene, pins, invoke["report"]["result"], held)
                case_report["complete"] = True
                write_json(case_output / "report.json", case_report)
                save()
            release_output = output / "checked-release-execution"
            release_output.mkdir(mode=0o700)
            release_session = Session(client, prefix="scalar-mcp-checked-release-execution")
            release_readback = common.ToolReadback(release_session, release_output)
            release_fixture = source_case(hepta, "repeated")
            release_report = {"complete": False, "fixture": release_fixture}
            report["checked_release_execution"] = release_report
            save()
            release_scene = checked_release_business_scene(release_session, release_fixture, pins)
            release_report["scene"] = release_scene
            release_report["original_workers"] = capture_business_owners(
                support, transport, config, release_scene["original_calls"], pins,
                release_output, journal, "release-execution-worker-original")
            save()
            release_report["same_key_replay"] = replay_business(support, transport, client,
                release_scene["original_calls"], release_report["original_workers"], journal, config=config)
            close_transport()
            transport = open_transport()
            require(transport.list_tools() == listing, "checked release restart changed the original catalog")
            release_report["restart_replay"] = replay_business(support, transport, client,
                release_scene["original_calls"], release_report["original_workers"], journal, config=config)
            release_report["evidence"] = retain_checked_release_execution(
                release_session, release_readback, release_fixture, release_scene, pins)
            release_report["complete"] = True
            write_json(release_output / "report.json", release_report)
            save()
            require(installation_manifest() == pins, "source installation changed during qualification")
        report["sources_after"] = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
                                   "hepta": support.source_identity(hepta, args.expected_hepta_source)}
        check_sources()
        require(report["sources_after"] == report["sources"] and not active_leases,
                "qualification changed source identity or left an acquired lease")
        require([case["case"] for case in report["cases"]] == list(CASES)
                and all(case["complete"] is True for case in report["cases"]),
                "both genuine scalar-call cases are required")
        require(report["cases"][0]["evidence"]["core_equivalence"]["original_proof_queries"] == 3,
                "repeated case omitted its actual three-obligation Core equivalence proof")
        release = report["checked_release_execution"]
        require(release.get("complete") is True
                and release["evidence"]["changed_Core_execution_or_adoption_qualified"] is True
                and release["evidence"]["original_equivalence_queries"] == 3
                and release["evidence"]["original_machine_queries"] == 5
                and release["evidence"]["fresh_execution_queries"] == 30,
                "checked release omitted its original three relations or two owned loaded subjects")
        report["checks"].update(
            actual_MCP_checked_release_three_claims_distinct_subjects_loads_adoption_and_refusals=True,
            two_actual_MCP_build_proof_evaluate_adopt_chains=True,
            actual_changed_Core_equivalence_original_three_queries_and_owner_replay=True,
            complete_original_owner_streams_and_terminals=True,
            same_key_and_Runtime_restart_keep_original_jobs_and_results=True,
            actual_later_lease_calls_fresh_checks_and_original_released_refusal=True,
            original_5_plus_45_queries_per_case_and_complete_RX_before_after=True,
            exact_sources_binary_and_original_budgets_preserved=True)
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if report["status"] != "PASS" and transport is not None:
            try:
                ids = support.job_ids(transport, journal)
                report["cleanup_original_job_ids"] = ids
                report["reconciled_owner_outputs"] = []
                retained = retained_owner_ids(report)
                # Controller and host state directories are fresh and private to
                # this run. Reconcile those owners only; never launch a retry.
                for job_id in ids:
                    status = support.generic_call(transport, "process_status",
                        {"host": "loopback", "job_id": job_id}, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        support.generic_call(transport, "process_cancel", {"host": "loopback", "job_id": job_id}, journal)
                        status = support.generic_call(transport, "process_wait",
                            {"host": "loopback", "job_id": job_id, "timeout_seconds": 30}, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        cleanup_errors.append("original owner termination unconfirmed: " + job_id)
                    # A succeeded process can still have an unknown/lost RPC
                    # result. Its original streams are evidence, not a retry.
                    if job_id not in retained or status.get("state") != "succeeded":
                        report["reconciled_owner_outputs"].append(support.retain_failed_worker_output(
                            transport, job_id, output, journal, directory_name="reconciled-" + job_id))
            except Exception as exc:
                cleanup_errors.append("original owner reconciliation: " + str(exc))
        try:
            close_transport()
        except Exception as exc:
            cleanup_errors.append("MCP: " + str(exc))
        if ssh is not None:
            try:
                cleanup_errors.extend(ssh.close())
            except Exception as exc:
                cleanup_errors.append("SSH: " + str(exc))
        if active_leases:
            cleanup_errors.append("original acquired leases retained for owner reconciliation; no replacement consumer launched")
        if ancestry_custody is not None:
            try:
                current = read_product_ancestry(args.ancestry_evidence, time.monotonic() + 10)
                require(current == (ancestry_raw, ancestry_custody),
                        "original product ancestry evidence changed before final report")
            except Exception as exc:
                cleanup_errors.append("product ancestry source: " + str(exc))
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        report["runtime_mcp_qualified"] = report["status"] == "PASS"
        report["scope"]["changed_Core_execution_or_adoption_qualified"] = (
            report["runtime_mcp_qualified"] and report.get("checked_release_execution", {}).get("complete") is True)
        save()
        if journal is not None:
            journal.close()
    print(json.dumps({"status": report["status"], "runtime_mcp_qualified": report["runtime_mcp_qualified"],
                      "output": str(output / "report.json"), "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--consumer"]:
        raise SystemExit(consumer_main(sys.argv[2:]))
    raise SystemExit(main())





