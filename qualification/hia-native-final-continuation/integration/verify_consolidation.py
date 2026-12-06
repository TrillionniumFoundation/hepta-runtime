#!/usr/bin/env python3
"""Read-only exact-head ancestry and source-selection audit.

This program does not fetch, execute repository code, check out, merge, commit,
push, delete refs, or change the worktree/index.  All output is create-only in a
new directory outside the repository.  A structural result is not qualification.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

SCHEMA = "hepta.final-integration-selection.v263-r1"
SHA = re.compile(r"^[0-9a-f]{40}$")
HEX256 = re.compile(r"^[0-9a-f]{64}$")
CORE = ("src", "scripts", "authoring", "native", "asm", "runtime_support")
EXTRA = ("config", "deploy", "tools", "workers", "vendor", "crates")
READ_COMMANDS = {
    "rev-parse", "config", "for-each-ref", "cat-file", "rev-list", "ls-tree",
}

def require(ok, text):
    if not ok:
        raise ValueError(text)

def pin(data):
    return {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob_oid": hashlib.sha1(
            b"blob " + str(len(data)).encode("ascii") + b"\0" + data
        ).hexdigest(),
    }

def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")

def relative_path(value):
    require(isinstance(value, str) and value and "\0" not in value,
            "invalid source path")
    p = pathlib.PurePosixPath(value)
    require(bool(p.parts) and not p.is_absolute() and all(x not in ("", ".", "..") for x in p.parts),
            "nonrelative or traversing source path")
    require(str(p) == value, "noncanonical source path")
    return value

def oid(value):
    require(isinstance(value, str) and SHA.fullmatch(value), "invalid full commit/blob SHA")
    return value

def durable_new(path, body):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(body)
        while view:
            count = os.write(fd, view)
            require(count > 0, "short output write")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)

def reachable(graph, roots):
    seen = set()
    todo = list(roots)
    while todo:
        item = todo.pop()
        if item in seen:
            continue
        require(item in graph, "incomplete commit graph at " + item)
        seen.add(item)
        todo.extend(graph[item])
    return seen

def common_frontier(graph, head, selected_reachable):
    """Nearest common ancestors of head and the union of selected histories."""
    seen = set()
    candidates = set()
    todo = [head]
    while todo:
        item = todo.pop()
        if item in seen:
            continue
        seen.add(item)
        if item in selected_reachable:
            candidates.add(item)
        else:
            require(item in graph, "missing graph parent")
            todo.extend(graph[item])
    # A merge can reach an older common node on a second edge.  Keep only
    # common nodes that are not ancestors of another common candidate.
    older = set()
    for candidate in candidates:
        for parent in graph[candidate]:
            older.update(reachable(graph, [parent]))
    return sorted(candidates - older)

def maximal_heads(graph, topo, heads):
    """Deduplicated heads not ancestors of another head in this exact set."""
    remaining = set(heads)
    dominated = set()
    result = []
    for item in topo:
        if item not in remaining or item in dominated:
            continue
        result.append(item)
        dominated.update(reachable(graph, [item]))
    require(set(heads).issubset(dominated), "maximal-head graph coverage incomplete")
    return result

def source_deltas(head_files, base_files):
    """Do not compare old branches directly to a newer main tree."""
    require(base_files, "source delta needs a real common ancestor")
    paths = set(head_files)
    for files in base_files:
        paths.update(files)
    result = []
    for path in sorted(paths):
        after = head_files.get(path)
        before = [files.get(path) for files in base_files]
        if all(item == after for item in before):
            continue
        # Criss-cross bases with different source choices cannot be silently
        # reduced to one invented base.
        distinct = {json.dumps(x, sort_keys=True) for x in before}
        result.append({
            "path": path,
            "before_by_common_ancestor": before,
            "after": after,
            "ambiguous_common_ancestor_value": len(distinct) > 1,
            "change": "delete" if after is None else
                      ("add" if all(x is None for x in before) else "modify"),
        })
    return result

def delta_id(row):
    relevant = {
        "path": row["path"],
        "before_by_common_ancestor": row["before_by_common_ancestor"],
        "after": row["after"],
    }
    encoded = json.dumps(relevant, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

class ReadGit:
    def __init__(self, repository, out):
        self.repository = repository
        self.out = out
        self.pending_logs = []
        self.commands = []
        self.environment = dict(os.environ)
        for key in list(self.environment):
            if key.startswith("GIT_"):
                del self.environment[key]
        self.environment.update({
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_COUNT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        })

    def set_output(self, out):
        require(self.out is None, "output already bound")
        self.out = out
        for name, body in self.pending_logs:
            durable_new(self.out / name, body)
        self.pending_logs.clear()

    def call(self, args, data=None, accepted=(0,)):
        require(args and args[0] in READ_COMMANDS, "non-read-only git subcommand")
        argv = ["git", "--no-lazy-fetch", "--no-optional-locks", "--no-replace-objects",
                "-C", str(self.repository)] + list(args)
        done = subprocess.run(argv, input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=self.environment,
                              check=False)
        index = len(self.commands)
        stem = f"{index:05d}-{args[0]}"
        stdout_name = "commands/" + stem + ".stdout"
        stderr_name = "commands/" + stem + ".stderr"
        if self.out is None:
            self.pending_logs.extend(((stdout_name, done.stdout), (stderr_name, done.stderr)))
        else:
            durable_new(self.out / stdout_name, done.stdout)
            durable_new(self.out / stderr_name, done.stderr)
        self.commands.append({
            "argv": argv, "exit_code": done.returncode,
            "stdin": pin(data) if data is not None else None,
            "stdout": {"path": stdout_name, **pin(done.stdout)},
            "stderr": {"path": stderr_name, **pin(done.stderr)},
        })
        require(done.returncode in accepted,
                "read-only git command failed: " + args[0])
        return done

    def refs(self):
        raw = self.call(["for-each-ref",
                        "--format=%(refname) %(objectname) %(objecttype)",
                        "refs/heads"]).stdout
        result = {}
        for line in raw.decode("utf-8", "strict").splitlines():
            fields = line.split(" ")
            require(len(fields) == 3 and fields[2] == "commit",
                    "noncommit or malformed head")
            require(fields[0] not in result, "duplicate ref")
            result[fields[0]] = oid(fields[1])
        return result, raw

    def graph(self, roots):
        raw = self.call(["rev-list", "--parents", "--topo-order", "--stdin"],
                        ("\n".join(sorted(set(roots))) + "\n").encode("ascii")).stdout
        graph = {}
        topo = []
        for line in raw.decode("ascii", "strict").splitlines():
            fields = line.split(" ")
            require(fields and all(SHA.fullmatch(x) for x in fields),
                    "malformed complete commit graph")
            require(fields[0] not in graph, "duplicate graph commit")
            graph[fields[0]] = fields[1:]
            topo.append(fields[0])
        require(set(roots).issubset(graph), "graph did not include every exact input")
        require(all(p in graph for v in graph.values() for p in v),
                "graph contains missing or shallow parents")
        order = {value: index for index, value in enumerate(topo)}
        require(all(order[p] > order[c] for c, ps in graph.items() for p in ps),
                "graph is not child-before-parent")
        return graph, topo, pin(raw)

class Trees:
    def __init__(self, git):
        self.git = git
        self.commit_roots = {}
        self.trees = {}
        self.scoped = {}

    def root(self, commit):
        if commit in self.commit_roots:
            return self.commit_roots[commit]
        raw = self.git.call(["cat-file", "commit", oid(commit)]).stdout
        expected = hashlib.sha1(b"commit " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        require(expected == commit, "complete commit byte identity differs")
        first = raw.split(b"\n", 1)[0]
        require(first.startswith(b"tree "), "commit has no leading tree")
        tree = oid(first[5:].decode("ascii"))
        self.commit_roots[commit] = tree
        return tree

    def members(self, tree, recursive):
        key = (tree, recursive)
        if key in self.trees:
            return self.trees[key]
        args = ["ls-tree", "-z"]
        if recursive:
            args.append("-r")
        args.append(oid(tree))
        raw = self.git.call(args).stdout
        result = {}
        for record in raw.split(b"\0"):
            if not record:
                continue
            header, name = record.split(b"\t", 1)
            mode, kind, sha = header.decode("ascii").split(" ")
            path = name.decode("utf-8", "strict")
            relative_path(path)
            require(path not in result, "duplicate Git path")
            require(kind in ("blob", "tree", "commit"), "unexpected Git object kind")
            require(mode in ("100644", "100755", "120000", "040000", "160000"),
                    "unexpected Git mode")
            result[path] = {"mode": mode, "type": kind, "sha": oid(sha)}
        self.trees[key] = result
        return result

    def files(self, commit, roots, exact_paths=()):
        root = self.root(commit)
        key = (root, tuple(sorted(roots)), tuple(sorted(exact_paths)))
        if key in self.scoped:
            return self.scoped[key]
        top = self.members(root, False)
        result = {}
        for role in roots:
            entry = top.get(role)
            if not entry:
                continue
            if entry["type"] != "tree":
                result[role] = entry
                continue
            for path, item in self.members(entry["sha"], True).items():
                require(item["type"] != "tree", "recursive ls-tree unexpectedly emitted directory")
                result[role + "/" + path] = item
        for path in exact_paths:
            parts = pathlib.PurePosixPath(relative_path(path)).parts
            parent = top
            entry = None
            for i, part in enumerate(parts):
                entry = parent.get(part)
                if not entry:
                    break
                if i != len(parts) - 1:
                    if entry["type"] != "tree":
                        entry = None
                        break
                    parent = self.members(entry["sha"], False)
            if entry:
                require(entry["type"] != "tree", "exact source path is directory")
                result[path] = entry
        self.scoped[key] = result
        return result

def path_class(path, plan):
    if path in set(plan["current_consumer_paths"]):
        return "current_explicit_consumer"
    top = path.split("/", 1)[0]
    if top in ("src", "native", "authoring", "asm", "runtime_support"):
        return "production_or_hia_source_candidate"
    if top == "scripts":
        return "build_or_gate_source_consumer_selection_required"
    if path.startswith("tools/x230/"):
        return "historical_process_no_new_product_obligation"
    if top in EXTRA:
        return "infrastructure_source_consumer_selection_required"
    if path in plan["top_level_contract_paths"]:
        return "package_or_build_contract"
    return "separate_noncore_disposition"

def read_decisions(path):
    if path is None:
        return {}, None
    raw = path.read_bytes()
    value = json.loads(raw)
    require(value.get("schema") == "hepta.source-selection-decisions.v263-r1",
            "wrong selection decision schema")
    result = {}
    allowed = {
        "select_exact_source", "superseded_by_selected_unit",
        "retain_reachable_history_only", "reject_conflicting_contract",
    }
    for row in value.get("decisions", []):
        identity = row.get("delta_id")
        require(isinstance(identity, str) and HEX256.fullmatch(identity),
                "decision lacks exact delta id")
        require(identity not in result, "duplicate decision")
        require(row.get("action") in allowed, "unknown decision action")
        require(isinstance(row.get("reason"), str) and row["reason"].strip(),
                "decision must identify source/consumer reason")
        require(isinstance(row.get("evidence"), list) and row["evidence"],
                "decision must bind complete evidence")
        for item in row["evidence"]:
            require(isinstance(item, dict), "evidence must be an immutable pin")
            oid(item.get("git_blob_oid"))
            require(isinstance(item.get("bytes"), int) and item["bytes"] >= 0
                    and isinstance(item.get("sha256"), str)
                    and HEX256.fullmatch(item["sha256"]), "incomplete evidence pin")
        if row["action"] == "superseded_by_selected_unit":
            require(isinstance(row.get("selected_unit"), str) and row["selected_unit"],
                    "supersedence needs selected unit")
        result[identity] = row
    return result, pin(raw)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repository", type=pathlib.Path, required=True)
    ap.add_argument("--manifest", type=pathlib.Path, required=True)
    ap.add_argument("--manifest-sha256", required=True)
    ap.add_argument("--output", type=pathlib.Path, required=True)
    ap.add_argument("--revision", required=True, help="Full exact final candidate commit")
    ap.add_argument("--parent", action="append", default=[],
                    help="Exact proposed parent commit; repeated. No merge is performed.")
    ap.add_argument("--decisions", type=pathlib.Path)
    args = ap.parse_args()
    raw = args.manifest.read_bytes()
    require(HEX256.fullmatch(args.manifest_sha256)
            and hashlib.sha256(raw).hexdigest() == args.manifest_sha256,
            "manifest full SHA256 mismatch")
    plan = json.loads(raw)
    require(plan.get("schema") == SCHEMA, "wrong plan schema")
    revision = oid(args.revision)
    parents = list(dict.fromkeys(oid(x) for x in
                  (args.parent or plan["proposed_parent_commits"])))
    require(parents, "no proposed parent identity")
    repository = args.repository.resolve(strict=True)
    output = args.output.absolute()
    require(not output.exists() and not output.is_symlink(), "output must be fresh")
    output_parent = output.parent.resolve(strict=True)
    output = output_parent / output.name
    require(not output.is_relative_to(repository), "output must not mutate repository")
    git = ReadGit(repository, None)
    output_ready = False
    report = {
        "schema": "hepta.final-integration-ancestry-source-result.v263-r1",
        "status": "FAIL", "manifest": pin(raw), "revision": revision,
        "proposed_parent_commits": parents, "commands": git.commands,
        "repository_source_executed": False, "network_access": False,
        "worktree_or_index_mutation": False, "branch_ref_mutation": False,
        "physical_qualification": False, "delete_authorization": False,
        "errors": [],
    }
    before = None
    try:
        shallow = git.call(["rev-parse", "--is-shallow-repository"]).stdout.strip()
        require(shallow == b"false", "full graph required; shallow repository refused")
        partial = git.call(["config", "--local", "--get-regexp",
                            r"(^extensions\.partialclone$|^remote\..*\.(promisor|partialclonefilter)$)"],
                           accepted=(0, 1))
        report["partial_clone_configuration"] = {
            "entries": partial.stdout.decode("utf-8", "strict").splitlines(),
            "raw_pin": pin(partial.stdout),
            "allowed": True,
            "policy": "Full local commit/tree graph required; blob:none is allowed. Every Git call has --no-lazy-fetch. No blob content or ls-tree -l is requested.",
        }
        common_raw = git.call(["rev-parse", "--git-common-dir"]).stdout.strip().decode()
        common = pathlib.Path(common_raw)
        if not common.is_absolute():
            common = repository / common
        common = common.resolve(strict=True)
        require(not output.is_relative_to(common), "output is inside Git storage")
        output.mkdir(mode=0o700)
        (output / "commands").mkdir(mode=0o700)
        git.set_output(output)
        output_ready = True
        before, before_raw = git.refs()
        final_ref = plan["final_target"]["ref"]
        require(before.get(final_ref) == revision, "final ref is not the explicitly supplied revision")
        frozen = plan["frozen_heads"]
        require(len(frozen) == plan["counts"]["frozen_head_count"],
                "frozen head count mismatch")
        require(len({r["ref"] for r in frozen}) == len(frozen), "duplicate frozen head")
        for row in frozen:
            oid(row["head"])
            require(row["ref"].startswith("refs/heads/"), "invalid head namespace")
        roots = sorted({revision, *parents, *(r["head"] for r in frozen)})
        checked = git.call(["cat-file", "--batch-check=%(objectname) %(objecttype)"],
                           ("\n".join(roots) + "\n").encode("ascii")).stdout.decode("ascii").splitlines()
        require(len(checked) == len(roots), "object check length mismatch")
        missing = []
        for expected, line in zip(roots, checked):
            if line == expected + " missing":
                missing.append(expected)
            else:
                require(line == expected + " commit", "input is not exact commit")
        report["missing_local_commits"] = missing
        require(not missing, "missing local exact commit objects; no fetch performed")
        graph, topo, graph_pin = git.graph(roots)
        report["complete_local_graph"] = {
            "commits": len(graph), "raw_rev_list": graph_pin,
            "all_roots_included": True, "all_parent_edges_present": True,
        }
        parent_reach = {p: reachable(graph, [p]) for p in parents}
        selected_reach = set().union(*parent_reach.values())
        final_reach = reachable(graph, [revision])
        selected_reach.update(final_reach)
        trees = Trees(git)
        roots_scope = tuple(plan["source_scope_roots"])
        exact = tuple(plan["top_level_contract_paths"])
        parent_files = {p: trees.files(p, roots_scope, exact) for p in parents}
        final_files = trees.files(revision, roots_scope, exact)
        decision_map, decision_pin = read_decisions(args.decisions)
        report["decisions"] = decision_pin
        report["ref_snapshot_changes"] = [
            {"ref": r["ref"], "expected": r["head"], "current": before.get(r["ref"])}
            for r in frozen if before.get(r["ref"]) != r["head"]
        ]
        report["new_current_heads_outside_snapshot"] = [
            {"ref": name, "head": sha} for name, sha in sorted(before.items())
            if name not in {r["ref"] for r in frozen}
        ]
        branches = []
        all_deltas = {}
        semantic_queries = {}
        for row in frozen:
            head = row["head"]
            branch = {
                "ref": row["ref"], "expected_head": head,
                "head_still_exact": before.get(row["ref"]) == head,
                "ancestor_of_final": head in final_reach,
                "ancestor_of_proposed_parents": [p for p in parents if head in parent_reach[p]],
                "automatic_delete": False,
            }
            if head in final_reach or head in selected_reach:
                branch["status"] = ("ancestry_preserved_in_final" if head in final_reach
                                    else "ancestry_preserved_in_proposed_parent")
                branch["independent_old_core_reimplementation_required"] = False
                branch["unique_source_delta_ids"] = []
                branch["semantic_note"] = (
                    "Do not reinterpret historical differences as new features. "
                    "Selected parent source choices and gates remain separate.")
            else:
                if head not in semantic_queries:
                    frontier = common_frontier(graph, head, selected_reach)
                    if not frontier:
                        semantic_queries[head] = {
                            "frontier": [], "deltas": [], "status": "unrelated_history_requires_explicit_policy",
                        }
                    else:
                        files = trees.files(head, roots_scope, exact)
                        bases = [trees.files(c, roots_scope, exact) for c in frontier]
                        changes = source_deltas(files, bases)
                        rows = []
                        for change in changes:
                            identity = delta_id(change)
                            selected = ([p for p, ff in parent_files.items()
                                         if ff.get(change["path"]) == change["after"]]
                                        if change["after"] is not None else [])
                            final_same = final_files.get(change["path"]) == change["after"]
                            detail = {
                                "delta_id": identity, **change,
                                "path_class": path_class(change["path"], plan),
                                "exact_after_present_in_proposed_parents": selected,
                                "exact_after_present_in_final": final_same,
                                "source_selection": decision_map.get(identity),
                                "qualification_inferred": False,
                            }
                            detail["status"] = (
                                "already_exact_in_final" if final_same else
                                "already_exact_in_proposed_parent" if selected else
                                "explicit_source_selection_recorded" if identity in decision_map else
                                "unique_source_selection_required")
                            rows.append(detail)
                            entry = all_deltas.setdefault(identity, {**detail, "head_commits": []})
                            if head not in entry["head_commits"]:
                                entry["head_commits"].append(head)
                        semantic_queries[head] = {
                            "frontier": frontier, "deltas": rows,
                            "status": ("has_unselected_unique_source" if any(
                                r["status"] == "unique_source_selection_required" for r in rows)
                                else "no_unselected_unique_source_in_audited_scope"),
                        }
                query = semantic_queries[head]
                branch.update({
                    "status": query["status"],
                    "real_common_ancestor_frontier": query["frontier"],
                    "unique_source_delta_ids": [x["delta_id"] for x in query["deltas"]
                                               if x["status"] == "unique_source_selection_required"],
                    "already_present_delta_ids": [x["delta_id"] for x in query["deltas"]
                                                  if x["status"].startswith("already_exact")],
                    "selected_delta_ids": [x["delta_id"] for x in query["deltas"]
                                          if x["status"] == "explicit_source_selection_recorded"],
                })
            branch["remaining_retirement_conditions"] = [
                "exact final ancestry (not only a proposed parent)",
                "root-approved disposition of unique noncore/current consumer value",
                "selected production closure passes its unchanged original gates",
                "all original failures and source history remain reachable",
                "ref still equals the frozen expected head at root deletion",
            ]
            branches.append(branch)
        report["branch_dispositions"] = branches
        report["deduplicated_source_deltas"] = list(all_deltas.values())
        report["maximal_frozen_heads_not_already_in_final_or_proposed_parents"] = maximal_heads(
            graph, topo, {r["head"] for r in frozen if r["head"] not in selected_reach})
        report["history_source_exclusions"] = []
        for row in plan["exact_history_exclusions"]:
            path = relative_path(row["path"])
            # These are exact old versions, not a wildcard prohibition against a
            # future legitimately selected file at the same pathname.
            actual = trees.files(revision, (), (path,)).get(path)
            excluded = actual is not None and actual["sha"] == row["sha"] and actual["mode"] == row["mode"]
            report["history_source_exclusions"].append({
                **row, "same_retired_body_present_in_final": excluded,
            })
        report["summary"] = {
            "frozen_heads": len(branches),
            "ancestor_of_final": sum(x["ancestor_of_final"] for x in branches),
            "ancestor_of_any_proposed_parent": sum(bool(x["ancestor_of_proposed_parents"]) for x in branches),
            "nonancestor_unique_head_queries": len(semantic_queries),
            "deduplicated_source_delta_count": len(all_deltas),
            "unselected_unique_delta_count": sum(x["status"] == "unique_source_selection_required"
                                                for x in all_deltas.values()),
            "same_retired_body_materialized": sum(x["same_retired_body_present_in_final"]
                                                  for x in report["history_source_exclusions"]),
            "branches_automatically_deleted_or_merge_qualified": 0,
        }
        report["status"] = "READ_ONLY_CLASSIFICATION_COMPLETE"
    except Exception as exc:
        report["errors"].append(type(exc).__name__ + ": " + str(exc))
    finally:
        if before is not None:
            try:
                after, after_raw = git.refs()
                report["refs_bookends_equal"] = before == after
                report["refs_before"] = pin(before_raw)
                report["refs_after"] = pin(after_raw)
                if before != after:
                    report["errors"].append("Concurrent refs changed; result is not a stable snapshot")
                    report["status"] = "FAIL"
            except Exception as exc:
                report["errors"].append("Final refs bookend: " + type(exc).__name__ + ": " + str(exc))
                report["status"] = "FAIL"
        report["read_only_command_allowlist"] = sorted(READ_COMMANDS)
        report["commands"] = git.commands
        report["output_created"] = output_ready
        if output_ready:
            durable_new(output / "RESULT.json", json_bytes(report))
    print(json.dumps({"status": report["status"], "errors": report["errors"],
                      "output": str(output / "RESULT.json"),
                      "summary": report.get("summary")}, sort_keys=True))
    return 0 if report["status"] == "READ_ONLY_CLASSIFICATION_COMPLETE" else 1

if __name__ == "__main__":
    sys.exit(main())

