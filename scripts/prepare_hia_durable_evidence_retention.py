#!/usr/bin/env python3
"""Read-only preparation for complete retention of 97 durable HIA evidence files.

The selected originals and every source ref/index remain unchanged. Only an
external output directory and its private, unreferenced Git object database are
written. The existing custody readers execute unchanged against real candidate
commits in that private database. A completed audit is not permission to retire
a path: all reported references still require review.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import time
import traceback

SOURCE = "895cd48dd29e610e9d38ae7c5334576d3e209d79"
SOURCE_TREE = "05fd0b540df8f14eadce982de09200081660e60e"
SOURCE_SUBTREE = "51f1ba13e92b7fe9e9d70e6a0f06cd2abe293e8f"
CORROBORATING_SOURCE = "9ebe0f5281eb44559b3ec30b0bfdf184df71ef4d"
CORROBORATING_TREE = "c1b75771df509bdcfe650849e6c75ebb649e9fdd"
PROFILE_SHA256 = "158b957b869eaa306fd46bc68c23306be3412fd032f0fed815f700075353c15d"
INVENTORY = "archives/repository-history/hia-durable-evidence-20261130.json"
REFERENCE_STDOUT_LIMIT = 1024 * 1024
GIT_PREFIX = ["git", "--no-replace-objects", "-c", "protocol.allow=never",
              "-c", "core.hooksPath=/dev/null"]


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def oid(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def environment():
    value = {key: item for key, item in os.environ.items()
             if not key.startswith("GIT_")}
    value.update(GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
                 GIT_OPTIONAL_LOCKS="0", GIT_CONFIG_NOSYSTEM="1",
                 GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_GLOBAL=os.devnull,
                 PYTHONDONTWRITEBYTECODE="1")
    return value


def git(repo, *args, input_bytes=None, check=True, extra=None):
    env = environment()
    if extra:
        env.update(extra)
    result = subprocess.run(GIT_PREFIX + ["-C", str(repo), *args],
                            input=input_bytes, capture_output=True, env=env)
    if check and result.returncode:
        raise RuntimeError("Git read/private-object operation failed: " +
                           repr(args) + ": " +
                           result.stderr.decode("utf-8", "replace"))
    return result


def relative(name):
    require(isinstance(name, str) and name and "\\" not in name
            and "\0" not in name and not PurePosixPath(name).is_absolute()
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "Invalid repository path")
    return name


def file_identity(value):
    return {name: getattr(value, name) for name in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
             "st_size", "st_mtime_ns", "st_ctime_ns")}


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                 getattr(os, "O_CLOEXEC", 0))
    value = os.fstat(fd)
    if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1:
        os.close(fd)
        raise RuntimeError("Input is not a regular, singly linked file: " + str(path))
    return os.fdopen(fd, "rb"), file_identity(value)


def read_regular(path):
    stream, before = open_regular(path)
    with stream:
        raw = stream.read()
        require(file_identity(os.fstat(stream.fileno())) == before,
                "Input changed while reading: " + str(path))
    require(file_identity(path.stat(follow_symlinks=False)) == before,
            "Input pathname changed while reading: " + str(path))
    return raw, before



def complete_file_pin(path):
    stream, before = open_regular(path)
    digest = hashlib.sha256()
    count = 0
    with stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
            count += len(block)
        require(file_identity(os.fstat(stream.fileno())) == before,
                "Evidence file changed while hashing")
    require(count == before["st_size"]
            and file_identity(path.stat(follow_symlinks=False)) == before,
            "Evidence pathname or complete byte count changed")
    return {"path": str(path), "bytes": count, "sha256": digest.hexdigest(),
            "physical_identity": before}


def emit_reference_capture(report):
    references = report.get("references")
    if not references or "occurrence_archive" not in references:
        return
    binding = references["occurrence_archive"]
    references["stdout_capture_limit_bytes"] = REFERENCE_STDOUT_LIMIT
    if binding["bytes"] > REFERENCE_STDOUT_LIMIT:
        references["stdout_capture_status"] = "NOT_EMITTED_ARTIFACT_REQUIRED_OVER_LIMIT"
        print("RETENTION97_REFERENCES_NOT_EMITTED " + json.dumps({
            "bytes": binding["bytes"], "sha256": binding["sha256"],
            "limit_bytes": REFERENCE_STDOUT_LIMIT,
            "complete_artifact_retained": True, "truncated_stdout_is_not_complete": True,
        }, sort_keys=True), flush=True)
        return
    path = Path(binding["path"])
    stream, before = open_regular(path)
    require(before == binding["physical_identity"], "Reference archive identity changed")
    chunk_bytes = 12000
    count = (binding["bytes"] + chunk_bytes - 1) // chunk_bytes
    total = 0
    digest = hashlib.sha256()
    with stream:
        for index in range(count):
            block = stream.read(min(chunk_bytes, binding["bytes"] - total))
            require(block, "Reference archive truncated during capture")
            digest.update(block)
            print("RETENTION97_REFERENCES_CHUNK " + json.dumps({
                "index": index, "count": count, "offset": total,
                "bytes": len(block), "sha256": sha(block),
                "base64": base64.b64encode(block).decode(),
            }, sort_keys=True), flush=True)
            total += len(block)
        require(stream.read(1) == b""
                and file_identity(os.fstat(stream.fileno())) == before,
                "Reference archive changed during capture")
    require(total == binding["bytes"] and digest.hexdigest() == binding["sha256"]
            and file_identity(path.stat(follow_symlinks=False)) == before,
            "Complete reference capture differs from the closed archive")
    print("RETENTION97_REFERENCES_END " + json.dumps({
        "bytes": total, "sha256": digest.hexdigest(), "count": count,
        "complete": True, "limit_bytes": REFERENCE_STDOUT_LIMIT,
    }, sort_keys=True), flush=True)
    references["stdout_capture_status"] = "COMPLETE_WITH_MATCHING_END_MARKER"
    references["stdout_capture_chunks"] = count


def tree(repo, revision):
    result = {}
    raw = git(repo, "ls-tree", "-rzl", "--full-tree", revision).stdout
    for line in raw.split(b"\0"):
        if not line:
            continue
        meta, name = line.split(b"\t", 1)
        mode, kind, identity, size = meta.decode("ascii").split()
        name = relative(name.decode("utf-8"))
        require(kind == "blob" and size.isdigit(),
                "Source contains a non-blob tracked entry: " + name)
        require(name not in result, "Duplicate tree entry")
        result[name] = {"mode": mode, "git_blob": identity, "bytes": int(size)}
    return result


def selected_rows(entries, roots):
    return {name: value for name, value in entries.items()
            if any(name.startswith(root) for root in roots)}


def protected_pin(entries, name, expected):
    actual = entries.get(name)
    require(actual is not None and
            all(actual[key] == expected[key] for key in ("mode", "git_blob", "bytes")),
            "Original input differs: " + name)


def source_bookend(repo):
    index_name = git(repo, "rev-parse", "--git-path", "index").stdout.decode().strip()
    index = Path(index_name)
    if not index.is_absolute():
        index = repo / index
    index_raw, index_stat = read_regular(index)
    return {
        "head": git(repo, "rev-parse", "HEAD").stdout.decode().strip(),
        "tree": git(repo, "rev-parse", "HEAD^{tree}").stdout.decode().strip(),
        "refs": git(repo, "for-each-ref",
                    "--format=%(refname)%00%(objectname)").stdout.decode(),
        "symbolic_head": git(repo, "symbolic-ref", "-q", "HEAD",
                             check=False).stdout.decode().strip() or None,
        "index": {"bytes": len(index_raw), "sha256": sha(index_raw),
                  "physical_identity": index_stat},
        "tracked_status": git(repo, "status", "--porcelain=v1",
                               "--untracked-files=no").stdout.decode(),
    }


class BlobReader:
    def __init__(self, repo, errors):
        self.errors = errors.open("ab")
        self.child = subprocess.Popen(
            GIT_PREFIX + ["-C", str(repo), "cat-file", "--batch"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.errors, env=environment(), bufsize=0)

    def read(self, identity, expected_size, consume):
        self.child.stdin.write(identity.encode() + b"\n")
        self.child.stdin.flush()
        header = self.child.stdout.readline().decode("ascii").strip().split()
        require(header == [identity, "blob", str(expected_size)],
                "Complete retained blob is unavailable or differs: " + identity)
        digest = hashlib.sha1(b"blob " + str(expected_size).encode() + b"\0")
        strong = hashlib.sha256()
        remaining = expected_size
        while remaining:
            block = self.child.stdout.read(min(1024 * 1024, remaining))
            require(block, "Truncated blob stream: " + identity)
            remaining -= len(block)
            digest.update(block)
            strong.update(block)
            consume(block)
        require(self.child.stdout.read(1) == b"\n", "Invalid cat-file framing")
        require(digest.hexdigest() == identity, "Full blob bytes fail their Git identity")
        return strong.hexdigest()

    def close(self, abort=False):
        if abort and self.child.poll() is None:
            self.child.kill()
        self.child.stdin.close()
        return_code = self.child.wait()
        self.child.stdout.close()
        self.errors.close()
        if not abort:
            require(return_code == 0, "Git blob reader failed")


def verify_selected_bytes(repo, rows, output):
    reader = BlobReader(repo, output / "git-blob-errors.log")
    result = []
    try:
        for row in rows:
            name = row["path"]
            path = repo / name
            require(path.resolve(strict=True) == path,
                    "Selected source pathname is indirect: " + name)
            stream, before = open_regular(path)
            require(stat.S_IMODE(before["st_mode"]) ==
                    (0o755 if row["source_mode"] == "100755" else 0o644)
                    and before["st_size"] == row["bytes"],
                    "Selected physical source mode or size differs: " + name)
            with stream:
                def compare(block):
                    require(stream.read(len(block)) == block,
                            "Selected physical bytes differ from retained original: " + name)
                digest = reader.read(row["source_blob"], row["bytes"], compare)
                require(stream.read(1) == b"", "Selected physical source grew")
                require(file_identity(os.fstat(stream.fileno())) == before,
                        "Selected physical source changed while reading")
            require(file_identity(path.stat(follow_symlinks=False)) == before,
                    "Selected source pathname changed")
            result.append({**row, "sha256": digest, "physical_identity": before})
        return result
    finally:
        reader.close(abort=sys.exc_info()[0] is not None)


def scan_references(repo, entries, retired, roots, output):
    # Scan every other tracked blob's actual raw bytes, including binary blobs.
    # No suffix whitelist or text-only grep can hide a directly embedded path.
    by_blob = {}
    for name, row in entries.items():
        if name not in retired:
            group = by_blob.setdefault(row["git_blob"], {"bytes": row["bytes"], "paths": []})
            require(group["bytes"] == row["bytes"], "Conflicting shared blob sizes")
            group["paths"].append(name)
    needles = sorted({b"review-evidence", b"hia-durable"} |
                     {root.rstrip("/").split("/")[-1].encode() for root in roots})
    overlap = max(map(len, needles)) - 1
    summary = []
    total_bytes = 0
    occurrences = 0
    reader = BlobReader(repo, output / "git-reference-errors.log")
    try:
        with gzip.open(output / "reference-occurrences.jsonl.gz", "wt",
                       encoding="utf-8", newline="\n") as evidence:
            for identity, group in sorted(by_blob.items()):
                state = {"offset": 0, "lines": 0, "carry": b"", "count": 0, "tokens": set()}
                def consume(block):
                    nonlocal occurrences
                    data = state["carry"] + block
                    base = state["offset"] - len(state["carry"])
                    line_base = state["lines"] - state["carry"].count(b"\n")
                    for needle in needles:
                        at = 0
                        while True:
                            found = data.find(needle, at)
                            if found < 0:
                                break
                            at = found + 1
                            # Include crossing-boundary matches exactly once.
                            if base + found + len(needle) <= state["offset"]:
                                continue
                            before = max(0, found - 96)
                            after = min(len(data), found + len(needle) + 160)
                            record = {
                                "git_blob": identity, "paths": sorted(group["paths"]),
                                "needle": needle.decode(), "offset": base + found,
                                "line": line_base + data[:found].count(b"\n") + 1,
                                "context_start": base + before,
                                "context_base64": base64.b64encode(data[before:after]).decode(),
                            }
                            evidence.write(json.dumps(record, sort_keys=True) + "\n")
                            state["count"] += 1
                            state["tokens"].add(needle.decode())
                            occurrences += 1
                    state["offset"] += len(block)
                    state["lines"] += block.count(b"\n")
                    state["carry"] = data[-overlap:]
                digest = reader.read(identity, group["bytes"], consume)
                total_bytes += group["bytes"]
                if state["count"]:
                    summary.append({"git_blob": identity, "bytes": group["bytes"],
                                    "sha256": digest, "paths": sorted(group["paths"]),
                                    "occurrences": state["count"],
                                    "needles": sorted(state["tokens"])})
    finally:
        reader.close(abort=sys.exc_info()[0] is not None)
    return {"scope": "Complete raw-byte substring scan of every non-retired tracked blob; "
                     "this is not a proof about dynamically assembled paths",
            "tracked_paths": sum(len(row["paths"]) for row in by_blob.values()),
            "unique_blobs": len(by_blob), "unique_blob_bytes": total_bytes,
            "occurrences": occurrences, "matching_blobs": summary,
            "occurrence_archive": complete_file_pin(output / "reference-occurrences.jsonl.gz"),
            "stdout_capture_limit_bytes": REFERENCE_STDOUT_LIMIT,
            "stdout_capture_status": "NOT_YET_EMITTED",
            "all_occurrences_retained": True, "reference_review_complete": False}


def write_new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"bytes": len(raw), "sha256": sha(raw), "git_blob": oid(raw)}


def custody_reader(subject, repo, revision, output, label):
    command = [sys.executable, "-I", "-B",
               str(subject / "scripts/verify_hia_consolidation.py"),
               "--repo", str(repo), "--revision", revision]
    started = time.monotonic()
    result = subprocess.run(command, capture_output=True, env=environment())
    write_new(output / (label + ".stdout"), result.stdout)
    write_new(output / (label + ".stderr"), result.stderr)
    return {"argv": command, "returncode": result.returncode,
            "elapsed_seconds": time.monotonic() - started,
            "stdout_sha256": sha(result.stdout), "stderr_sha256": sha(result.stderr)}, result


def private_candidates(subject, revision, current_tree, inventory, selected, output):
    private = output / "private-review.git"
    git(output, "init", "--bare", "--quiet", str(private))
    objects = git(subject, "rev-parse", "--git-path", "objects").stdout.decode().strip()
    objects = Path(objects)
    if not objects.is_absolute():
        objects = subject / objects
    (private / "objects/info/alternates").write_text(str(objects.resolve()) + "\n")
    require(git(private, "show-ref", check=False).returncode == 1,
            "Private review repository unexpectedly has refs")
    manifest_blob = git(private, "hash-object", "-w", "--stdin",
                        input_bytes=inventory).stdout.decode().strip()
    require(manifest_blob == oid(inventory), "Private inventory object differs")
    env = {"GIT_INDEX_FILE": str(output / "private-review.index"),
           "GIT_AUTHOR_NAME": "HIA source custody observer",
           "GIT_AUTHOR_EMAIL": "source-custody@invalid.example",
           "GIT_COMMITTER_NAME": "HIA source custody observer",
           "GIT_COMMITTER_EMAIL": "source-custody@invalid.example",
           "GIT_AUTHOR_DATE": "2026-11-30T00:00:00+0000",
           "GIT_COMMITTER_DATE": "2026-11-30T00:00:00+0000"}
    git(private, "read-tree", revision, extra=env)
    git(private, "update-index", "--add", "-z", "--index-info",
        input_bytes=("100644 " + manifest_blob + "\t" + INVENTORY + "\0").encode(),
        extra=env)
    present_tree = git(private, "write-tree", extra=env).stdout.decode().strip()
    present = git(private, "commit-tree", present_tree, "-p", revision,
                  input_bytes=b"Private source-only presence-refusal candidate\n",
                  extra=env).stdout.decode().strip()
    present_result, process = custody_reader(subject, private, present, output,
                                             "original-reader-presence-refusal")
    refusal = b"Retired repository path is still materialized: "
    require(process.returncode != 0 and refusal in process.stderr
            and any(refusal + name.encode() in process.stderr for name in selected),
            "Original reader did not refuse the actual still-materialized selection")
    git(private, "update-index", "-z", "--index-info",
        input_bytes=b"".join(("0 " + "0" * 40 + "\t" + name + "\0").encode()
                             for name in sorted(selected)), extra=env)
    retired_tree = git(private, "write-tree", extra=env).stdout.decode().strip()
    retired = git(private, "commit-tree", retired_tree, "-p", revision,
                  input_bytes=b"Private source-only complete history-retention candidate\n",
                  extra=env).stdout.decode().strip()
    expected = {name: row for name, row in current_tree.items() if name not in selected}
    expected[INVENTORY] = {"mode": "100644", "git_blob": manifest_blob,
                           "bytes": len(inventory)}
    require(tree(private, retired) == expected,
            "Private candidate changed files outside the complete retirement inventory")
    retired_result, process = custody_reader(subject, private, retired, output,
                                             "original-reader-retention-candidate")
    require(process.returncode == 0, "Original custody reader rejected complete candidate")
    parsed = json.loads(process.stdout)
    require(parsed["status"] == "PASS"
            and parsed["whole_runtime_replaced"] is False
            and parsed["old_stack_removal_qualified"] is False,
            "Original custody reader scope differs")
    require(git(private, "show-ref", check=False).returncode == 1,
            "Private candidate accidentally created a ref")
    return {"private_present_commit": present, "private_present_tree": present_tree,
            "private_retired_commit": retired, "private_retired_tree": retired_tree,
            "source_parent": revision, "inventory_blob": manifest_blob,
            "exact_removed_paths": sorted(selected), "exact_added_path": INVENTORY,
            "original_presence_refusal": present_result,
            "original_candidate_reader": retired_result,
            "original_candidate_report": parsed,
            "objects_written_only_inside_external_private_repository": True,
            "published_or_source_refs_written": False,
            "physical_source_files_removed": False}


def audit(options, report):
    subject = options.repo.resolve(strict=True)
    output = options.output.resolve()
    require(subject.is_dir() and not output.exists(), "Source/output is not fresh")
    require(output != subject and subject not in output.parents,
            "Audit output must be outside the source checkout")
    profile_raw, profile_stat = read_regular(options.profile.resolve(strict=True))
    require(sha(profile_raw) == PROFILE_SHA256, "Preparation profile changed")
    profile = json.loads(profile_raw)
    require(profile["schema"] == "hepta.runtime.durable-evidence-retirement-preparation.v1"
            and profile["source_commit"] == SOURCE and profile["source_tree"] == SOURCE_TREE
            and profile["source_subtree"] == SOURCE_SUBTREE
            and profile["corroborating_source_commit"] == CORROBORATING_SOURCE
            and profile["corroborating_source_tree"] == CORROBORATING_TREE
            and profile["inventory_path"] == INVENTORY
            and profile["file_count"] == 97 and profile["byte_count"] == 1023459094
            and len(profile["retired_roots"]) == 12 and profile["retired_files"] == [],
            "Preparation selection differs")
    require(re.fullmatch("[0-9a-f]{40}", options.revision) is not None,
            "An exact reviewed commit is required")
    output.mkdir(parents=True, mode=0o700)
    report.update(output_created=True,
                  schema="hepta.runtime.durable-evidence-retirement-audit.v1",
                  audit_completed=False, retirement_qualified=False,
                  reference_review_complete=False, source_root=str(subject),
                  reviewed_commit=options.revision, profile_sha256=sha(profile_raw),
                  output=str(output), original_assertions_changed=False,
                  source_files_deleted=False, source_refs_written=False,
                  native_qualification_performed=False)
    before = source_bookend(subject)
    report["source_before"] = before
    require(before["head"] == options.revision and before["tracked_status"] == "",
            "Checkout identity or tracked source differs")
    require(git(subject, "rev-parse", "--is-shallow-repository").stdout.strip() == b"false",
            "Complete retained ancestry is required; fetch explicitly before this audit")
    git(subject, "merge-base", "--is-ancestor", SOURCE, options.revision)
    git(subject, "merge-base", "--is-ancestor", CORROBORATING_SOURCE, SOURCE)
    require(git(subject, "rev-parse", SOURCE + "^{tree}").stdout.decode().strip() == SOURCE_TREE
            and git(subject, "rev-parse", CORROBORATING_SOURCE + "^{tree}").stdout.decode().strip()
            == CORROBORATING_TREE
            and git(subject, "rev-parse", SOURCE + ":review-evidence").stdout.decode().strip()
            == SOURCE_SUBTREE, "Retained source tree identity differs")
    current = tree(subject, options.revision)
    original = tree(subject, SOURCE)
    corroborating = tree(subject, CORROBORATING_SOURCE)
    roots = profile["retired_roots"]
    selected = {row["path"]: {"mode": row["source_mode"], "git_blob": row["source_blob"],
                              "bytes": row["bytes"]} for row in profile["paths"]}
    require(len(selected) == 97
            and sum(row["bytes"] for row in selected.values()) == 1023459094
            and selected_rows(original, roots) == selected
            and selected_rows(current, roots) == selected
            and selected_rows(corroborating, roots) == selected,
            "Exact 97-file source selection differs or is incomplete")
    require(INVENTORY not in current, "New inventory path already exists")
    for name, expected in {**profile["original_inventory_pins"],
                           **profile["protected_file_pins"]}.items():
        protected_pin(current, name, expected)
        raw = git(subject, "show", options.revision + ":" + name).stdout
        require(len(raw) == expected["bytes"] and oid(raw) == expected["git_blob"]
                and ("sha256" not in expected or sha(raw) == expected["sha256"]),
                "Protected original bytes differ: " + name)
        physical, physical_stat = read_regular(subject / name)
        require(physical == raw
                and stat.S_IMODE(physical_stat["st_mode"]) ==
                (0o755 if expected["mode"] == "100755" else 0o644),
                "Physical original control differs: " + name)
    inventory_names = {name for name in current
                       if name.startswith("archives/repository-history/")
                       and name.count("/") == 2 and name.endswith(".json")}
    require(inventory_names == set(profile["original_inventory_pins"]),
            "Original seven inventory set changed")
    previous_paths = set()
    for name in sorted(inventory_names):
        previous_paths.update(row["path"] for row in json.loads(
            git(subject, "show", options.revision + ":" + name).stdout)["paths"])
    require(not previous_paths.intersection(selected),
            "Selected current evidence is already an original inventory row")
    binding_raw = git(subject, "show", options.revision + ":" +
                      profile["native_binding_path"]).stdout
    binding = json.loads(binding_raw)
    require(isinstance(binding.get("sources"), dict), "Actual native binding has no source map")
    require(not set(binding["sources"]).intersection(selected),
            "Retirement selection includes an actual native bound input")
    report["native_binding"] = {"path": profile["native_binding_path"],
                                "bytes": len(binding_raw), "sha256": sha(binding_raw),
                                "git_blob": oid(binding_raw),
                                "source_count": len(binding["sources"]),
                                "selected_source_intersection": []}
    report["original_inventory_pins"] = profile["original_inventory_pins"]
    report["protected_file_pins"] = profile["protected_file_pins"]
    report["original_subject_reader"], initial = custody_reader(
        subject, subject, options.revision, output, "original-reader-subject")
    require(initial.returncode == 0, "Original custody reader rejected source subject")
    report["retained_files"] = verify_selected_bytes(subject, profile["paths"], output)
    report["complete_selected_bytes_verified"] = sum(row["bytes"] for row in report["retained_files"])
    report["references"] = scan_references(subject, current, set(selected), roots, output)
    inventory = {
        "schema": "hepta.repository-history-retention.v2",
        "source_commit": SOURCE, "source_tree": SOURCE_TREE,
        "retention": "reachable_git_history",
        "scope": "Complete original 97-file durable HIA evidence from twelve November 28 "
                 "campaign directories. All original successes, failures, refusals, partial "
                 "attempts, publication records and archived original bytes remain unchanged "
                 "at the reachable source revision. This inventory confers no execution or "
                 "production qualification and makes no change to Cargo or request identity.",
        "retired_roots": roots, "retired_files": [],
        "file_count": 97, "byte_count": 1023459094,
        "paths": [{key: row[key] for key in ("path", "source_blob", "source_mode", "bytes")}
                  for row in sorted(profile["paths"], key=lambda item: item["path"])],
        "production_adopted_by_this_retirement": False,
        "original_qualification_transferred": False,
        "retained_source_url": "https://github.com/TrillionniumFoundation/hepta-runtime/tree/" +
                               SOURCE + "/review-evidence",
    }
    inventory_raw = encode(inventory)
    report["candidate_inventory"] = write_new(output / "candidate-inventory.json", inventory_raw)
    report["candidate_inventory"]["intended_repository_path"] = INVENTORY
    report["private_reader_checks"] = private_candidates(
        subject, options.revision, current, inventory_raw, set(selected), output)
    after = source_bookend(subject)
    report["source_after"] = after
    require(after == before, "Source refs, index, head or tracked state changed")
    for row in report["retained_files"]:
        require(file_identity((subject / row["path"]).stat(follow_symlinks=False))
                == row["physical_identity"], "Selected physical source changed after audit")
    require(read_regular(options.profile.resolve(strict=True)) == (profile_raw, profile_stat),
            "Preparation profile changed during audit")
    report["audit_completed"] = True
    report["status"] = "SOURCE_OBJECTS_AND_ORIGINAL_READERS_VERIFIED_REFERENCE_REVIEW_PENDING"
    report["source_ref_index_unchanged"] = True
    report["selected_physical_sources_unchanged"] = True
    report["reference_review_complete"] = False
    report["retirement_qualified"] = False
    report["cargo_package_check_executed"] = False
    report["required_next_action"] = "Review every complete reference record; preserve or normally "
    report["required_next_action"] += "adapt any live consumer, then perform the reviewed normal "
    report["required_next_action"] += "retirement commit and run the unchanged repository-hygiene gates."
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    options = parser.parse_args()
    output = options.output.resolve()
    if output.exists():
        parser.error("Output already exists; completed or partial audits are not replayed")
    driver_raw, driver_stat = read_regular(Path(__file__).resolve(strict=True))
    report = {"started_ns": time.time_ns(),
              "driver": {"bytes": len(driver_raw), "sha256": sha(driver_raw),
                         "git_blob": oid(driver_raw), "physical_identity": driver_stat}}
    return_code = 1
    try:
        output = audit(options, report)
        return_code = 0
    except Exception as error:
        report.update(audit_completed=False, retirement_qualified=False,
                      status="FAILED", error=repr(error), traceback=traceback.format_exc())
    if "source_before" in report and "source_after" not in report:
        try:
            report["source_after"] = source_bookend(options.repo.resolve(strict=True))
            report["source_ref_index_unchanged"] = report["source_after"] == report["source_before"]
        except Exception as error:
            report["source_after_error"] = repr(error)
    try:
        require(read_regular(Path(__file__).resolve(strict=True)) == (driver_raw, driver_stat),
                "Observer bytes or physical identity changed")
        report["driver_unchanged"] = True
    except Exception as error:
        report.update(audit_completed=False, retirement_qualified=False,
                      status="FAILED", driver_error=repr(error))
        return_code = 1
    try:
        emit_reference_capture(report)
    except Exception as error:
        report.update(audit_completed=False, retirement_qualified=False,
                      status="FAILED", reference_stdout_capture_error=repr(error))
        return_code = 1
    report["ended_ns"] = time.time_ns()
    if report.get("output_created") is True and output.is_dir():
        write_new(output / "report.json", encode(report))
    raw = encode(report)
    print("RETENTION97_AUDIT_SUMMARY " + json.dumps({
        "audit_completed": report.get("audit_completed", False),
        "retirement_qualified": False, "status": report.get("status"),
        "report_bytes": len(raw), "report_sha256": sha(raw),
        "selected_files": len(report.get("retained_files", [])),
        "selected_bytes_verified": report.get("complete_selected_bytes_verified"),
        "matching_reference_blobs": len(report.get("references", {}).get("matching_blobs", [])),
    }, sort_keys=True), flush=True)
    chunks = [raw[start:start + 12000] for start in range(0, len(raw), 12000)]
    for number, chunk in enumerate(chunks):
        print("RETENTION97_REPORT_CHUNK " + json.dumps({
            "index": number, "count": len(chunks),
            "sha256": sha(chunk), "base64": base64.b64encode(chunk).decode(),
        }, sort_keys=True), flush=True)
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
