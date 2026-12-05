"""Bind migration coverage to a production target, retaining old comparison pins.

This source reader does not execute native code or qualify production behavior.
An independently supplied target checkout must match the complete source tree.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = "native/migration_target.json"
SCHEMA = "hepta.runtime.hia-migration-target.v1"
CURRENT_SNAPSHOT = "native/migration_current_target.json"
CURRENT_EPOCH = "native/migration_current_epoch.json"
EPOCH_SCHEMA = "hepta.runtime.hia-current-production-source-epoch.v1"
GIT_ID = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
TOOL = re.compile(r"#\[tool\(.*?\)\]\s*async fn (\w+)", re.S)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field: " + key)
        result[key] = value
    return result


def _json(raw):
    value = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def _regular(root, name):
    path = root / name
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.resolve() != path:
        raise ValueError("source must be a regular unsymlinked file: " + name)
    raw = path.read_bytes()
    after = path.lstat()
    identity = lambda item: (item.st_dev, item.st_ino, item.st_size,
                             item.st_mtime_ns, item.st_ctime_ns, item.st_mode)
    if identity(before) != identity(after) or len(raw) != after.st_size:
        raise ValueError("source changed during read: " + name)
    return raw, "100755" if after.st_mode & 0o111 else "100644"


def source_tree(files):
    """Reconstruct Git's complete src tree, including file modes and subtrees."""
    tree = {}
    for name, row in files.items():
        if not name.startswith("src/"):
            continue
        pieces = name.split("/")[1:]
        parent = tree
        for piece in pieces[:-1]:
            parent = parent.setdefault(piece, {})
            if not isinstance(parent, dict):
                raise ValueError("file/directory collision in target tree")
        if pieces[-1] in parent:
            raise ValueError("duplicate target tree entry")
        parent[pieces[-1]] = (row["mode"], row["git_blob"])

    def emit(node):
        records = []
        for name, item in node.items():
            encoded = name.encode()
            if isinstance(item, dict):
                mode, digest, order = "40000", emit(item), encoded + b"/"
            else:
                mode, digest = item
                order = encoded
            records.append((order, mode.encode() + b" " + encoded + b"\0"
                            + bytes.fromhex(digest)))
        raw = b"".join(row[1] for row in sorted(records))
        return hashlib.sha1(b"tree " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    return emit(tree)


def read_snapshot(root, inventory):
    binding = inventory.get("migration_target")
    if not isinstance(binding, dict) or binding.get("path") != SNAPSHOT:
        raise ValueError("missing migration target binding")
    return _read_snapshot_file(root, inventory, binding)


def _read_snapshot_file(root, inventory, binding):
    raw, mode = _regular(root, binding["path"])
    if mode != "100644" or hashlib.sha256(raw).hexdigest() != binding.get("sha256"):
        raise ValueError("migration target snapshot differs from inventory binding")
    snapshot = _json(raw)
    if (snapshot.get("schema") != SCHEMA
            or snapshot.get("repository") != "TrillionniumFoundation/hepta-runtime"):
        raise ValueError("unknown migration target")
    for key in ("target_commit", "target_tree", "target_src_tree", "historical_comparison_base"):
        if not isinstance(snapshot.get(key), str) or not GIT_ID.fullmatch(snapshot[key]):
            raise ValueError("missing complete target identity: " + key)
    if snapshot["historical_comparison_base"] != inventory.get("runtime_base_commit"):
        raise ValueError("target uses a different historical comparison baseline")
    names = snapshot.get("tools")
    if (not isinstance(names, list) or not names
            or any(not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", name)
                   for name in names) or len(set(names)) != len(names)):
        raise ValueError("invalid or duplicate target handler")
    rows = snapshot.get("source_files")
    if not isinstance(rows, list) or not rows:
        raise ValueError("missing complete target source tree")
    files = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"path", "mode", "git_blob", "bytes"}:
            raise ValueError("invalid target source entry")
        name = row["path"]
        if not isinstance(name, str) or "\0" in name or "\\" in name:
            raise ValueError("invalid target source path")
        path = PurePosixPath(name)
        if (path.is_absolute() or name != path.as_posix() or ".." in path.parts
                or name in files or not (name.startswith("src/")
                                         or name in ("Cargo.lock", "Cargo.toml"))):
            raise ValueError("invalid or duplicate target source path")
        if (row["mode"] not in ("100644", "100755")
                or not isinstance(row["git_blob"], str) or not GIT_ID.fullmatch(row["git_blob"])
                or type(row["bytes"]) is not int or row["bytes"] < 0):
            raise ValueError("invalid target source identity: " + name)
        files[name] = row
    if not {"src/mcp/server.rs", "Cargo.lock", "Cargo.toml"} <= files.keys():
        raise ValueError("missing target entry point or dependency declarations")
    if source_tree(files) != snapshot["target_src_tree"]:
        raise ValueError("target source entries do not reconstruct the declared Git tree")
    return snapshot, files


def read_current_epoch(root, inventory):
    """Bind a new source-only epoch without resealing historical behavior pins."""
    raw, mode = _regular(root, CURRENT_EPOCH)
    epoch = _json(raw)
    if (mode != "100644" or set(epoch) != {
            "schema", "epoch", "target_ref", "current_target", "frozen_target",
            "behavior_evidence_transfer"}
            or epoch.get("schema") != EPOCH_SCHEMA
            or type(epoch.get("epoch")) is not int or epoch["epoch"] < 1
            or epoch.get("target_ref") != "refs/heads/main"
            or epoch.get("behavior_evidence_transfer") is not False):
        raise ValueError("invalid current production source epoch")
    if epoch["frozen_target"] != inventory["migration_target"]:
        raise ValueError("current epoch does not retain the frozen target binding")
    binding = epoch["current_target"]
    if (not isinstance(binding, dict) or set(binding) != {"path", "sha256"}
            or binding.get("path") != CURRENT_SNAPSHOT
            or not isinstance(binding.get("sha256"), str)
            or not SHA256.fullmatch(binding["sha256"])):
        raise ValueError("invalid current production target binding")
    snapshot, files = _read_snapshot_file(root, inventory, binding)
    return epoch, hashlib.sha256(raw).hexdigest(), snapshot, files


def verify_current_git_source(root, snapshot, expected):
    """Require the independent current checkout's real Git identity and closure.

    Working bytes alone cannot authenticate a declared commit, nor can a valid
    HEAD authorize resealed, omitted, changed or untracked production sources.
    Git replacement objects are disabled for every identity read.
    """
    def git(*arguments):
        process = subprocess.run(
            ["git", "--no-replace-objects", "--literal-pathspecs", "-C", str(root),
             *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if process.returncode:
            raise ValueError("cannot read current production Git checkout: "
                             + process.stderr.decode("utf-8", "replace").strip())
        return process.stdout

    for ref, key, label in (("HEAD^{commit}", "target_commit", "commit"),
                            ("HEAD^{tree}", "target_tree", "tree"),
                            ("HEAD:src", "target_src_tree", "src tree")):
        if git("rev-parse", "--verify", ref).decode().strip() != snapshot[key]:
            raise ValueError("current production checkout " + label
                             + " differs from its source epoch")
    tracked = {}
    for record in git("ls-tree", "-r", "-l", "-z", "HEAD", "--",
                      "src", "Cargo.lock", "Cargo.toml").split(b"\0"):
        if not record:
            continue
        metadata, path = record.split(b"\t", 1)
        mode, kind, digest, size = metadata.decode().split()
        name = path.decode()
        if (mode not in ("100644", "100755") or kind != "blob"
                or not GIT_ID.fullmatch(digest) or name in tracked):
            raise ValueError("invalid current production Git source entry: " + name)
        tracked[name] = {"path": name, "mode": mode, "git_blob": digest,
                         "bytes": int(size)}
    if tracked != expected:
        raise ValueError("current production source epoch differs from its Git closure")


def actual_sources(root):
    source = root / "src"
    if not source.is_dir() or source.resolve() != source:
        raise ValueError("missing regular src directory")
    paths = []
    for path in source.rglob("*"):
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise ValueError("symlink in production source: " + path.relative_to(root).as_posix())
        if stat.S_ISREG(mode):
            paths.append(path.relative_to(root).as_posix())
        elif not stat.S_ISDIR(mode):
            raise ValueError("nonregular production source entry: "
                             + path.relative_to(root).as_posix())
    paths.extend(("Cargo.lock", "Cargo.toml"))
    files = {}
    for name in sorted(paths):
        raw, mode = _regular(root, name)
        files[name] = {"path": name, "git_blob": git_blob(raw), "bytes": len(raw), "mode": mode}
    return files


def historical_sources(root, inventory):
    """Read a separate exact historical checkout, including its working bytes.

    The candidate's src tree may advance by a normal production merge. It is
    neither the old comparison source nor evidence that an old handler was
    ported. Check both pinned Git identities and the complete materialized
    source closure; a correct HEAD alone does not authorize changed files.
    """
    root = root.resolve(strict=True)
    for key in ("runtime_base_commit", "runtime_base_tree"):
        value = inventory.get(key)
        if not isinstance(value, str) or not GIT_ID.fullmatch(value):
            raise ValueError("missing complete historical identity: " + key)

    def git(*arguments):
        process = subprocess.run(
            ["git", "--no-replace-objects", "--literal-pathspecs", "-C", str(root),
             *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if process.returncode:
            raise ValueError("cannot read historical Git checkout: "
                             + process.stderr.decode("utf-8", "replace").strip())
        return process.stdout

    if git("rev-parse", "--verify", "HEAD^{commit}").decode().strip() != inventory["runtime_base_commit"]:
        raise ValueError("historical checkout commit differs from pinned baseline")
    if git("rev-parse", "--verify", "HEAD^{tree}").decode().strip() != inventory["runtime_base_tree"]:
        raise ValueError("historical checkout tree differs from pinned baseline")
    expected = {}
    for record in git("ls-tree", "-r", "-l", "-z", "HEAD", "--",
                      "src", "Cargo.lock", "Cargo.toml").split(b"\0"):
        if not record:
            continue
        metadata, path = record.split(b"\t", 1)
        mode, kind, digest, size = metadata.decode().split()
        name = path.decode()
        if (mode not in ("100644", "100755") or kind != "blob"
                or not GIT_ID.fullmatch(digest) or name in expected):
            raise ValueError("invalid historical Git source entry: " + name)
        expected[name] = {"path": name, "mode": mode, "git_blob": digest,
                          "bytes": int(size)}
    if not {"src/mcp/server.rs", "Cargo.lock", "Cargo.toml"} <= expected.keys():
        raise ValueError("incomplete historical Git source closure")
    if source_tree(expected) != git("rev-parse", "--verify", "HEAD:src").decode().strip():
        raise ValueError("historical source entries do not reconstruct the pinned Git tree")
    actual = actual_sources(root)
    if actual != expected:
        changed = sorted(name for name in actual.keys() & expected.keys()
                         if actual[name] != expected[name])
        raise ValueError("historical source checkout differs from pinned tree: "
                         + json.dumps({"missing": sorted(expected.keys() - actual.keys()),
                                       "extra": sorted(actual.keys() - expected.keys()),
                                       "changed": changed}))
    return actual


def inspect_target(root, inventory=None, target_root=None, historical_root=None,
                   current_production=False):
    root = root.resolve(strict=True)
    if inventory is None:
        inventory = _json(_regular(root, "native/migration.json")[0])
    frozen_snapshot, frozen_files = read_snapshot(root, inventory)
    snapshot, expected = frozen_snapshot, frozen_files
    epoch = None
    if current_production:
        if target_root is None or historical_root is None:
            raise ValueError("current production requires independent target and historical checkouts")
        epoch, epoch_sha256, snapshot, expected = read_current_epoch(root, inventory)
    candidate = actual_sources(root)
    historical_checkout_verified = historical_root is not None
    if historical_checkout_verified:
        historical_root = historical_root.resolve(strict=True)
        baseline = historical_sources(historical_root, inventory)
    else:
        historical_root = root
        baseline = candidate
    registered = inventory.get("legacy_tool_handlers")
    if not isinstance(registered, list):
        raise ValueError("missing historical handler inventory")
    old_names = [row["name"] for row in registered]
    if old_names != TOOL.findall(_regular(historical_root, "src/mcp/server.rs")[0].decode()):
        raise ValueError("historical handler inventory differs from actual source")
    if (len(set(old_names)) != len(old_names)
            or any(row.get("status") != "not_ported" or row.get("native_owner") is not None
                   for row in registered)):
        raise ValueError("unqualified historical handler substitution")
    actual_target_verified = False
    if target_root is not None:
        target_root = target_root.resolve(strict=True)
        if current_production and target_root in (root, historical_root):
            raise ValueError("current production target must be an independent checkout")
        actual = actual_sources(target_root)
        if actual != expected:
            changed = sorted(name for name in actual.keys() & expected.keys()
                             if actual[name] != expected[name])
            raise ValueError("migration target checkout differs from pinned source: "
                             + json.dumps({"missing": sorted(expected.keys() - actual.keys()),
                                           "extra": sorted(actual.keys() - expected.keys()),
                                           "changed": changed}))
        if current_production:
            verify_current_git_source(target_root, snapshot, expected)
        names = TOOL.findall(_regular(target_root, "src/mcp/server.rs")[0].decode())
        if names != snapshot["tools"] or len(set(names)) != len(names):
            raise ValueError("target handler list differs from independently read server")
        actual_target_verified = True
    target_names = snapshot["tools"]
    old_set, target_set = set(old_names), set(target_names)
    family_by_name = {row["name"]: row["family"] for row in registered}
    for name in target_set - old_set:
        family_by_name[name] = ("weights" if name.startswith("weight_") else
                                "reverse_engineering" if name.startswith("rea_") else "unclassified")
    result = {
        "schema": "hepta.runtime.hia-target-coverage.v1",
        "target_commit": snapshot["target_commit"],
        "target_tree": snapshot["target_tree"],
        "target_src_tree": snapshot["target_src_tree"],
        "historical_comparison_base": snapshot["historical_comparison_base"],
        "target_checkout_verified": actual_target_verified,
        "historical_checkout_verified": historical_checkout_verified,
        "historical_handler_count": len(old_names),
        "target_handler_count": len(target_names),
        "native_production_handler_count": 0,
        "target_handlers_missing_from_historical_inventory": sorted(target_set - old_set),
        "historical_handlers_absent_from_target": sorted(old_set - target_set),
        "remaining_target_families": dict(sorted(Counter(family_by_name[name] for name in target_names).items())),
        "source_drift": {
            "target_only": sorted(expected.keys() - baseline.keys()),
            "historical_only": sorted(baseline.keys() - expected.keys()),
            "changed": sorted(name for name in expected.keys() & baseline.keys()
                              if expected[name] != baseline[name]),
        },
        "target_source_file_count": len(expected),
        "historical_source_file_count": len(baseline),
        "candidate_source_file_count": len(candidate),
        "candidate_source_drift": {
            "target_only": sorted(expected.keys() - candidate.keys()),
            "candidate_only": sorted(candidate.keys() - expected.keys()),
            "changed": sorted(name for name in expected.keys() & candidate.keys()
                              if expected[name] != candidate[name]),
        },
        "target_behavior_qualified": False,
        "whole_runtime_replaced": False,
        "old_stack_removal_qualified": False,
        "production_activated": False,
    }
    if epoch is not None:
        result.update(
            current_production_source_epoch=epoch["epoch"],
            current_production_epoch_sha256=epoch_sha256,
            current_production_snapshot=epoch["current_target"],
            current_production_ref=epoch["target_ref"],
            current_production_git_identity_verified=actual_target_verified,
            frozen_behavior_target={
                **inventory["migration_target"],
                "target_commit": frozen_snapshot["target_commit"],
                "target_tree": frozen_snapshot["target_tree"],
                "target_src_tree": frozen_snapshot["target_src_tree"],
                "source_file_count": len(frozen_files),
            },
            behavior_evidence_transferred=False,
        )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--target-root", type=Path,
                        help="independent checkout of the target production source")
    parser.add_argument("--historical-root", type=Path,
                        help="independent exact checkout of the pinned historical comparison source")
    parser.add_argument("--current-production", action="store_true",
                        help="require the explicit current-main source epoch while retaining frozen behavior pins")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()
    try:
        result = inspect_target(args.root, target_root=args.target_root,
                                historical_root=args.historical_root,
                                current_production=args.current_production)
        if args.require_complete:
            result["completion_check"] = "INCOMPLETE"
        raw = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(raw)
        print(raw, end="")
        return 2 if args.require_complete else 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as error:
        print(json.dumps({"target_inventory_valid": False, "error": str(error)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
