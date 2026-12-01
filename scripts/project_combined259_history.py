# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Restore the fixed public249 generation before unchanged historical readers run.

The complete current input universe and every displaced byte remain recoverable.
Fixed, current-only qualification archives have sibling physical preimages so
unchanged historical readers do not recursively copy evidence added later.
This source-only projection does not qualify the current executable or move
historical execution results to a different product generation.
"""
from pathlib import Path
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import stat
import sys
import types

BASE = "authoring/runtime_combined259_history_v1"
PROFILE = BASE + "/PROFILE.json"
PROFILE_PIN = {'bytes': 95834, 'sha256': 'dab260440cb58b39db29b356769b2be97257860cec97d4f023a3869100cbc3f9'}
SELF = "scripts/project_combined259_history.py"
BINDING = "native/runtime_mcp_sources.json"
SUPPORT = "scripts/public_filebytes_build.py"
JOINED = "tests/hia_native/historical_public58/joined_source_projection.py"
INODE = "tests/hia_native/historical_public58/inode_source_projection.py"
PREIMAGES = "tests/hia_native/historical_public58/combined259_source_preimages"
QUALIFICATION_MANIFEST = BASE + "/QUALIFICATION_PREIMAGES.json"
QUALIFICATION_SUFFIX = ".combined259-qualification-preimages"
LARGE_FILE = 1024 * 1024
LARGE_WORKERS = 4
FALSE_FLAGS = ("native_or_rust_executed", "historical_pass_relabelled",
               "whole_runtime_replaced", "production_activated", "old_path_removed")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def git_blob(raw):
    digest = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0")
    digest.update(raw)
    return digest.hexdigest()


def canonical(name):
    require(type(name) is str and name and not name.startswith("/")
            and all(p not in ("", ".", "..") for p in name.split("/")),
            "canonical relative source path required")
    return name


def regular(root, name):
    """Read one no-follow regular descriptor and check its complete identity."""
    path = root / canonical(name)
    require(path.resolve(strict=True) == path, "redirected source path: " + name)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "single-link regular source required: " + name)
        raw = stream.read()
        after = os.fstat(stream.fileno())
        now = path.stat(follow_symlinks=False)
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(len(raw) == after.st_size and all(getattr(before, k) == getattr(after, k)
                == getattr(now, k) for k in fields), "source changed during read: " + name)
    return raw, stat.S_IMODE(after.st_mode)


def identity(root, name):
    raw, mode = regular(root, name)
    return {**pin(raw), "mode": mode}


def independent_files(root, names, operation):
    """Schedule only large, independent files concurrently; keep all reads.

    The size observation only schedules work. Each operation still opens its
    own no-follow descriptor and validates the complete original byte/identity
    contract. Small source files remain serial, and results retain name order.
    A failing operation is propagated after every submitted reader is joined.
    """
    names = sorted(names)
    large = {name for name in names
             if (root / canonical(name)).stat(follow_symlinks=False).st_size >= LARGE_FILE}
    result = {name: operation(name) for name in names if name not in large}
    ordered = sorted(large)
    if len(ordered) < 2:
        result.update((name, operation(name)) for name in ordered)
    else:
        with ThreadPoolExecutor(max_workers=LARGE_WORKERS) as workers:
            result.update(zip(ordered, workers.map(operation, ordered)))
    return {name: result[name] for name in names}


def qualification_identity(root, name):
    raw, mode = regular(root, name)
    return {**pin(raw), "mode": mode, "git_blob": git_blob(raw)}


def load(root, name, expected):
    raw, mode = regular(root, name)
    require({**pin(raw), "mode": mode} == expected, "fixed reader changed: " + name)
    module = types.ModuleType("combined259_history_" + Path(name).stem)
    module.__file__ = str(root / name)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def qualification_tree(files):
    """Reconstruct the complete Git qualification tree, including entry modes."""
    tree = {}
    for name, row in sorted(files.items()):
        require(canonical(name).startswith("qualification/")
                and type(row["mode"]) is int and row["mode"] in (0o644, 0o755)
                and type(row["git_blob"]) is str and len(row["git_blob"]) == 40
                and all(c in "0123456789abcdef" for c in row["git_blob"]),
                "invalid fixed qualification tree entry")
        parts = name.split("/")[1:]
        node = tree
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            require(type(child) is dict, "qualification tree file/directory collision")
            node = child
        require(parts[-1] not in node and "\0" not in parts[-1],
                "duplicate qualification tree entry")
        node[parts[-1]] = (row["mode"], row["git_blob"])

    def digest(node):
        entries = []
        for name, value in node.items():
            if type(value) is dict:
                mode, oid, key = "40000", digest(value), (name + "/").encode()
            else:
                mode, oid = ("100755" if value[0] == 0o755 else "100644"), value[1]
                key = name.encode()
            entries.append((key, mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)))
        raw = b"".join(row for _, row in sorted(entries))
        return hashlib.sha1(b"tree " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

    return digest(tree)


def qualification_authority(root, profile, retained):
    spec = profile["qualification_preimages"]
    require(spec["path"] == QUALIFICATION_MANIFEST, "qualification authority path changed")
    raw, mode = regular(root, spec["path"])
    require({**pin(raw), "mode": mode} == {k: spec[k] for k in ("bytes", "sha256", "mode")},
            "fixed qualification preimage authority changed")
    proof = json.loads(raw)
    require(proof["schema"] == "hepta.runtime.combined259-qualification-preimages.v1"
            and proof["retained_commit"] == profile["retained_commit"]
            and proof["current_commit"] == profile["qualification_origin_commit"]
            and proof["retained_tree"] == "7ec3900b953ebf40d75066dc31190cebe2ac9628"
            and all(proof[k] is False for k in FALSE_FLAGS),
            "qualification source generations or execution claims changed")
    old, added = proof["retained_files"], proof["current_only_files"]
    require(not (set(old) & set(added)) and not (set(added) & set(retained["files"]))
            and len(old) == proof["retained_count"] and len(added) == proof["current_only_count"]
            and qualification_tree(old) == proof["retained_qualification_tree"]
            and qualification_tree({**old, **added}) == proof["current_qualification_tree"],
            "complete original qualification tree or current-only absence proof changed")
    for row in added.values():
        require(type(row["bytes"]) is int and row["bytes"] >= 0
                and type(row["sha256"]) is str and len(row["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in row["sha256"]),
                "invalid qualification byte authority")
    require(sum(row["bytes"] for row in added.values()) == proof["current_only_bytes"],
            "complete qualification byte count changed")
    return added


def qualification_rows(root, profile, retained, before):
    # Sparse control sources retain their existing admission rules. Only present,
    # exactly pinned files can move; unknown and untracked inputs stay in the view.
    declared = qualification_authority(root, profile, retained)
    selected = {name: declared[name] for name in sorted(set(declared) & set(before))}
    require(all(before[name] == {k: row[k] for k in ("bytes", "sha256", "mode")}
                for name, row in selected.items()),
            "current-only qualification bytes or modes changed")
    return selected


def authority(root):
    require(root.is_dir() and root.resolve(strict=True) == root, "physical source root required")
    raw, mode = regular(root, PROFILE)
    require(pin(raw) == PROFILE_PIN and mode == 0o644, "fixed combined259 history profile changed")
    profile = json.loads(raw)
    require(profile["schema"] == "hepta.runtime.combined259-history-source.v2"
            and profile["source_generation"] == "public271"
            and profile["current_parent_commit"] == "8b426d707634d76d622cb63f4c6ac319da6fcf0b"
            and profile["qualification_origin_commit"] == "20027cb6eb0ce1069dd3b5e38a65af5450dad7f8"
            and profile["retained_commit"] == "0bf0c48a19ddbf53f5784da008ef475d4c82b4bb",
            "source generation domain changed")
    require(all(profile[k] is False for k in FALSE_FLAGS), "source authority cannot qualify execution")
    binding_raw, binding_mode = regular(root, BINDING)
    require({**pin(binding_raw), "mode": binding_mode} == profile["current_binding"],
            "complete current product binding changed")
    binding = json.loads(binding_raw)
    modes = binding["configured_filebytes_composition"]["source_modes"]
    require(len(binding["sources"]) == 1865 and set(modes) == set(binding["sources"]),
            "complete current construction domain changed")
    for name, expected in binding["sources"].items():
        require(modes[name] in ("100644", "100755"), "unknown source mode")
        require(identity(root, name) == {**expected, "mode": int(modes[name][-3:], 8)},
                "current product source changed: " + name)
    support = load(root, SUPPORT, profile["readers"][SUPPORT])
    domains = support.profiles(root)
    retained = domains["domains"]["current"]
    require(retained["commit"] == profile["retained_commit"] and retained["source_count"] == 1539,
            "fixed original complete domain changed")
    support.inventory(root, retained)
    for name, expected in profile["readers"].items():
        require(identity(root, name) == expected, "original source reader changed: " + name)
    for name, row in profile["workflows"].items():
        require(identity(root, name) == row["current"], "current workflow changed: " + name)
        require(identity(root, row["fixture"]) == row["original"], "original workflow preimage changed")
    native = {p.relative_to(root).as_posix() for p in (root / "native").rglob("*.hepta")}
    require(native == set(profile["current_native_sources"]), "complete current native inventory changed")
    for name, expected in profile["current_native_sources"].items():
        require(identity(root, name) == expected, "current native source changed: " + name)
    qualification_authority(root, profile, retained)
    require(regular(root, SELF)[0] == Path(__file__).read_bytes(), "executing source projector differs")
    return profile, retained, support


def rows(root, profile, retained):
    result = {}
    for name, item in retained["files"].items():
        target = {"bytes": item["bytes"], "sha256": item["sha256"], "mode": int(item["mode"][-3:], 8)}
        before = identity(root, name)
        if before != target:
            result[name] = {"before": before, "after": target, "fixture": item["physical"]}
    for name, row in profile["workflows"].items():
        require(name not in result, "workflow overlaps product source")
        result[name] = {"before": row["current"], "after": row["original"], "fixture": row["fixture"]}
    for name in profile["relocated_native_sources"]:
        require(name not in result, "native relocation overlaps restored source")
        result[name] = {"before": profile["current_native_sources"][name], "after": None, "fixture": None}
    for name, expected in profile["relocated_inventory_sources"].items():
        require(name not in result and identity(root, name) == expected,
                "current-only original-inventory source changed")
        result[name] = {"before": expected, "after": None, "fixture": None}
    require(set(result) == set(profile["projected_paths"]), "complete source inverse domain changed")
    return result


def snapshot(root, profile):
    inode = load(root, INODE, profile["readers"][INODE])
    names = set(inode.file_names(root)) | set(profile["external_inputs"])
    return independent_files(root, names, lambda name: identity(root, name))


def output_paths(source, output):
    require(source.resolve(strict=True) == source and source.is_dir(), "physical source root required")
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and not output.exists() and not output.is_symlink()
            and not output.is_relative_to(source) and not source.is_relative_to(output),
            "fresh independent output required")
    receipt = output.with_name(output.name + ".combined259-source.json")
    require(not receipt.exists() and not receipt.is_symlink(), "source receipt already exists")
    preimages = qualification_root(output)
    require(not preimages.exists() and not preimages.is_symlink()
            and not preimages.is_relative_to(source) and not source.is_relative_to(preimages),
            "fresh independent qualification preimages required")
    return receipt, preimages


def qualification_root(output):
    return output.with_name(output.name + QUALIFICATION_SUFFIX)


def directory_identity(path):
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "physical qualification preimage directory required")
    current = path.stat(follow_symlinks=False)
    require(stat.S_ISDIR(current.st_mode), "qualification preimage directory changed")
    return {key: getattr(current, key) for key in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")}


def qualification_snapshot(root):
    directory_identity(root)
    require(stat.S_IMODE(root.stat(follow_symlinks=False).st_mode) == 0o700,
            "qualification preimage root permissions changed")
    pending, directories, names = [root], {}, set()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    while pending:
        directory = pending.pop()
        before = directory.stat(follow_symlinks=False)
        require(stat.S_ISDIR(before.st_mode) and directory.resolve(strict=True) == directory,
                "redirected qualification preimage directory")
        directories[directory] = tuple(getattr(before, key) for key in fields)
        with os.scandir(directory) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                path = Path(entry.path)
                current = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(current.st_mode):
                    pending.append(path)
                else:
                    require(stat.S_ISREG(current.st_mode), "nonregular qualification preimage")
                    name = path.relative_to(root).as_posix()
                    names.add(name)
    files = independent_files(root, names, lambda name: qualification_identity(root, name))
    expected_directories = {root}
    for name in files:
        path = (root / name).parent
        while path != root:
            expected_directories.add(path)
            path = path.parent
    require(set(directories) == expected_directories, "unexpected empty qualification preimage directory")
    for path, before in directories.items():
        current = path.stat(follow_symlinks=False)
        require(tuple(getattr(current, key) for key in fields) == before,
                "qualification preimage directory changed during read")
    return dict(sorted(files.items()))


def write(root, name, raw, mode):
    path = root / canonical(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        os.fchmod(stream.fileno(), mode)


def copy_qualification(source, output, name, expected):
    raw, mode = regular(source, name)
    require({**pin(raw), "mode": mode, "git_blob": git_blob(raw)} == expected,
            "qualification preimage differs from fixed current Git tree")
    write(output, name, raw, mode)


def equal_qualification(source, output, name):
    require(regular(output, name) == regular(source, name),
            "qualification preimage physical bytes or mode changed")


def project(source, output):
    source, output = Path(source).absolute(), Path(output).absolute()
    receipt_path, archive_root = output_paths(source, output)
    profile, retained, support = authority(source)
    changes = rows(source, profile, retained)
    before = snapshot(source, profile)
    archives = qualification_rows(source, profile, retained, before)
    require(not (set(changes) & set(archives)), "qualification preimage overlaps original source change")
    require(not any(name == PREIMAGES or name.startswith(PREIMAGES + "/") for name in before),
            "reserved physical preimage namespace already populated")
    expected = dict(before)
    for name in archives:
        expected.pop(name)
    for name, row in changes.items():
        require(before[name] == row["before"], "projection preimage changed")
        expected[PREIMAGES + "/" + name] = expected.pop(name)
        if row["after"] is not None:
            expected[name] = row["after"]
    output.mkdir(mode=0o700)
    archive_root.mkdir(mode=0o700)
    archive_identity = directory_identity(archive_root)
    independent_files(source, archives,
                      lambda name: copy_qualification(source, archive_root, name, archives[name]))
    for name, expected_before in sorted(before.items()):
        if name in archives:
            continue
        raw, mode = regular(source, name)
        require({**pin(raw), "mode": mode} == expected_before, "source changed before projection")
        if name in changes:
            write(output, PREIMAGES + "/" + name, raw, mode)
            row = changes[name]
            if row["after"] is None:
                continue
            raw, mode = regular(source, row["fixture"])
            require({**pin(raw), "mode": mode} == row["after"], "fixed inverse fixture changed")
        write(output, name, raw, mode)
    require(snapshot(source, profile) == before and snapshot(output, profile) == expected
            and qualification_snapshot(archive_root) == archives
            and directory_identity(archive_root) == archive_identity,
            "complete projection bytes or modes changed")
    support.verify_view(output, retained)
    original_check = support.original_source_check(output, retained)
    joined = load(output, JOINED, profile["readers"][JOINED])
    joined.admit_joined(output)
    receipt = {"schema": "hepta.runtime.combined259-history-physical-inverse.v1",
               "status": "COMPLETE_SOURCE_PROJECTED", "authority": PROFILE_PIN,
               "source": str(source), "output": str(output), "preimages": PREIMAGES,
               "input_files": before, "projected_files": expected,
               "qualification_preimages": {"root": str(archive_root), "root_identity": archive_identity,
                                           "authority": profile["qualification_preimages"], "files": archives},
               "changed_paths": sorted(changes), "original_source_check": original_check,
               **{key: False for key in FALSE_FLAGS}}
    with receipt_path.open("x") as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write("\n")
    verify(source, output)
    return {"status": receipt["status"], "source_root": str(output),
            "source_files": len(before), "projected_files": len(expected),
            "restored_sources": sum(row["after"] is not None for row in changes.values()),
            "relocated_native_sources": len(profile["relocated_native_sources"]),
            "relocated_qualification_files": len(archives),
            "relocated_qualification_bytes": sum(row["bytes"] for row in archives.values()),
            "original_source_check": original_check,
            "receipt": {"path": str(receipt_path), **pin(receipt_path.read_bytes())},
            **{key: False for key in FALSE_FLAGS}}


def verify(source, output):
    source, output = Path(source).absolute(), Path(output).absolute()
    profile, retained, support = authority(source)
    changes = rows(source, profile, retained)
    path = output.with_name(output.name + ".combined259-source.json")
    raw, _ = regular(path.parent, path.name)
    receipt = json.loads(raw)
    require(receipt["schema"] == "hepta.runtime.combined259-history-physical-inverse.v1"
            and receipt["status"] == "COMPLETE_SOURCE_PROJECTED"
            and receipt["authority"] == PROFILE_PIN and receipt["source"] == str(source)
            and receipt["output"] == str(output) and receipt["preimages"] == PREIMAGES
            and receipt["changed_paths"] == sorted(changes), "projection receipt identity changed")
    require(all(receipt[k] is False for k in FALSE_FLAGS), "source receipt falsely claims execution")
    before, actual = snapshot(source, profile), snapshot(output, profile)
    archives = qualification_rows(source, profile, retained, before)
    archive_root = qualification_root(output)
    archive_receipt = receipt["qualification_preimages"]
    archive_identity = directory_identity(archive_root)
    physical_archives = qualification_snapshot(archive_root)
    require(archive_receipt["root"] == str(archive_root)
            and archive_receipt["root_identity"] == archive_identity
            and archive_receipt["authority"] == profile["qualification_preimages"]
            and archive_receipt["files"] == physical_archives == archives,
            "complete qualification preimage receipt or physical domain changed")
    inverse = dict(actual)
    saved_names = {PREIMAGES + "/" + name for name in changes}
    require({name for name in actual if name.startswith(PREIMAGES + "/")} == saved_names,
            "complete physical preimage domain changed")
    for name, row in changes.items():
        saved = PREIMAGES + "/" + name
        require(actual[saved] == row["before"] and regular(output, saved) == regular(source, name),
                "complete physical preimage changed")
        if row["after"] is None:
            require(name not in actual and not (output / name).exists(), "relocated native source returned")
        else:
            require(actual.get(name) == row["after"], "restored historical source changed")
        inverse[name] = inverse.pop(saved)
    for name, row in archives.items():
        require(name not in actual and not (output / name).exists(),
                "qualification preimage returned to old view or changed")
        inverse[name] = {key: physical_archives[name][key] for key in ("bytes", "sha256", "mode")}
    independent_files(source, archives,
                      lambda name: equal_qualification(source, archive_root, name))
    require(inverse == before == receipt["input_files"] and actual == receipt["projected_files"],
            "complete source snapshot or inverse changed")
    support.verify_view(output, retained)
    joined = load(output, JOINED, profile["readers"][JOINED])
    joined.admit_joined(output)
    expected_check = {"binding_sha256": retained["binding"]["sha256"], "source_count": 1539,
                      "unchanged_original_source_check_executed": True, "native_executed": False}
    require(receipt["original_source_check"] == expected_check
            and support.original_source_check(output, retained) == expected_check,
            "original source check receipt or current execution changed")
    require(snapshot(source, profile) == before and snapshot(output, profile) == actual
            and qualification_snapshot(archive_root) == physical_archives
            and directory_identity(archive_root) == archive_identity
            and regular(path.parent, path.name)[0] == raw, "source or receipt changed during final read")
    return {"status": "COMPLETE_SOURCE_INVERSE_VERIFIED", "source_files": len(before),
            **{key: False for key in FALSE_FLAGS}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    require(sys.flags.isolated and not sys.flags.optimize and sys.dont_write_bytecode,
            "source projection requires -I -B and assertions")
    print(json.dumps((verify if args.verify else project)(args.source, args.output), sort_keys=True))


if __name__ == "__main__":
    main()
