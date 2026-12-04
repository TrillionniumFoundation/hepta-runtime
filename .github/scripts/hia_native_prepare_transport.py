"""Carry one invocation's complete materialized source without rebuilding it.

The original reader and all source controls execute in the producer. Consumers
admit the workflow-produced seal, every current input byte, and every transported
file and mode, then execute the unchanged materialized-source verifier. The
transport never grants a current-product or current-workflow qualification.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import types
import zipfile


SELF = ".github/scripts/hia_native_prepare_transport.py"
READER = "tests/hia_native/historical_public58/materialize.py"
PACK = "source-pack.json.gz"
OBJECTS = "source-objects.zip"
SEAL = "source-seal.json"
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def require(value, reason):
    if not value:
        raise ValueError(reason)


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def json_read(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate transport JSON field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def read_pack(path):
    return json_read(gzip.decompress(path.read_bytes()))


def relative(name):
    require(type(name) is str and name and "\\" not in name and "\x00" not in name
            and not PurePosixPath(name).is_absolute()
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "transport requires an ordinary relative path")
    return Path(name)


def ordinary_root(root, *, fresh=False):
    root = root.absolute()
    require(root.parent.resolve(strict=True) == root.parent and not root.is_symlink(),
            "transport root crosses a symbolic link")
    if fresh:
        require(not root.exists(), "fresh transport root required")
    else:
        require(root.resolve(strict=True) == root and root.is_dir(), "ordinary transport directory required")
    return root


def stat_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def identity(path, *, copy_to=None):
    require(path.resolve(strict=True) == path and not path.is_symlink(), "transport source crosses a symbolic link")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) <= 0o777,
            "transport requires an ordinary file and ordinary permission bits")
    sha = hashlib.sha256()
    blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
    count = 0
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        require(stat_identity(os.fstat(stream.fileno())) == stat_identity(before), "transport source was replaced")
        while block := stream.read(1024 * 1024):
            count += len(block)
            require(count <= before.st_size, "transport source grew during read")
            sha.update(block)
            blob.update(block)
            if copy_to is not None:
                copy_to.write(block)
        require(stat_identity(os.fstat(stream.fileno())) == stat_identity(before), "transport source changed during read")
    require(count == before.st_size and stat_identity(path.lstat()) == stat_identity(before),
            "transport source changed at terminal readback")
    return {"bytes": count, "sha256": sha.hexdigest(), "git_blob": blob.hexdigest(),
            "mode": stat.S_IMODE(before.st_mode)}


def tree_inventory(root):
    root = ordinary_root(root)
    files, directories = {}, {"": stat.S_IMODE(root.stat().st_mode)}
    require(directories[""] <= 0o777, "transport directory has special permission bits")
    for base, names, leaves in os.walk(root, followlinks=False):
        names.sort()
        for name in names:
            path = Path(base) / name
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and not path.is_symlink()
                    and stat.S_IMODE(info.st_mode) <= 0o777, "transport refuses directory aliases or special modes")
            directories[path.relative_to(root).as_posix()] = stat.S_IMODE(info.st_mode)
        for name in sorted(leaves):
            path = Path(base) / name
            files[path.relative_to(root).as_posix()] = identity(path)
    return {"files": files, "directories": directories}


def validate_inventory(inventory):
    require(type(inventory) is dict and set(inventory) == {"files", "directories"}
            and type(inventory["files"]) is dict and type(inventory["directories"]) is dict
            and inventory["files"] and "" in inventory["directories"], "complete source inventory is missing")
    for name, row in inventory["files"].items():
        relative(name)
        require(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob", "mode"}
                and type(row["bytes"]) is int and row["bytes"] >= 0
                and type(row["sha256"]) is str and SHA256.fullmatch(row["sha256"])
                and type(row["git_blob"]) is str and re.fullmatch(r"[0-9a-f]{40}", row["git_blob"])
                and type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
                "transport source identity differs")
        require(name not in inventory["directories"], "transport path is both a file and a directory")
        require(all(parent.as_posix() in inventory["directories"] for parent in relative(name).parents
                    if parent.as_posix() != "."), "transport source parent directory is missing")
    for name, mode in inventory["directories"].items():
        if name:
            relative(name)
        require(type(mode) is int and 0 <= mode <= 0o777, "transport directory mode differs")
        require(not name or all(parent.as_posix() in inventory["directories"] for parent in relative(name).parents
                                if parent.as_posix() != "."), "transport directory parent is missing")


def pack_tree(qualification, output):
    """Pack each distinct complete content once; all file paths remain in the map."""
    qualification, output = ordinary_root(qualification), ordinary_root(output, fresh=True)
    require(not output.is_relative_to(qualification) and not qualification.is_relative_to(output),
            "independent source transport root required")
    before = tree_inventory(qualification)
    validate_inventory(before)
    output.mkdir(mode=0o700)
    written = {}
    with zipfile.ZipFile(output / OBJECTS, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
        for name, expected in before["files"].items():
            key = expected["sha256"]
            if key in written:
                require({k: v for k, v in expected.items() if k != "mode"} == written[key],
                        "one source object has inconsistent complete identities")
                continue
            entry = zipfile.ZipInfo("objects/" + key, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (stat.S_IFREG | 0o600) << 16
            entry._compresslevel = 1
            with archive.open(entry, "w", force_zip64=True) as stream:
                require(identity(qualification / name, copy_to=stream) == expected,
                        "source changed before archive copy: " + name)
            written[key] = {k: v for k, v in expected.items() if k != "mode"}
    require(tree_inventory(qualification) == before, "complete source changed during transport packing")
    return before, identity(output / OBJECTS)


def unpack_tree(archive_path, inventory, output):
    """Write only manifest-declared regular files into a fresh independent root."""
    validate_inventory(inventory)
    output = ordinary_root(output, fresh=True)
    require(not archive_path.absolute().is_relative_to(output)
            and not output.is_relative_to(archive_path.absolute().parent), "independent received-source root required")
    object_rows = {}
    for row in inventory["files"].values():
        key = "objects/" + row["sha256"]
        content = {k: v for k, v in row.items() if k != "mode"}
        require(key not in object_rows or object_rows[key] == content, "conflicting transported object identities")
        object_rows[key] = content
    with zipfile.ZipFile(archive_path) as archive:
        infos = archive.infolist()
        require(len(infos) == len(object_rows) and {item.filename for item in infos} == set(object_rows),
                "complete source archive entry domain differs")
        for item in infos:
            require(item.file_size == object_rows[item.filename]["bytes"] and not item.flag_bits & 1
                    and item.compress_type == zipfile.ZIP_DEFLATED
                    and stat.S_ISREG(item.external_attr >> 16), "source archive entry is not an ordinary content object")
        output.mkdir(mode=0o700)
        for name in sorted(inventory["directories"], key=lambda item: (item.count("/"), item)):
            if name:
                (output / relative(name)).mkdir(mode=0o700)
        for name, row in inventory["files"].items():
            target = output / relative(name)
            sha = hashlib.sha256()
            blob = hashlib.sha1(b"blob " + str(row["bytes"]).encode() + b"\0")
            count = 0
            with archive.open("objects/" + row["sha256"]) as source, target.open("xb") as destination:
                while block := source.read(1024 * 1024):
                    count += len(block)
                    require(count <= row["bytes"], "source object exceeds its complete extent")
                    sha.update(block)
                    blob.update(block)
                    destination.write(block)
            require(count == row["bytes"] and sha.hexdigest() == row["sha256"] and blob.hexdigest() == row["git_blob"],
                    "transported source object differs: " + name)
            target.chmod(row["mode"])
        for name, mode in sorted(inventory["directories"].items(), key=lambda item: -item[0].count("/")):
            (output / name).chmod(mode)
    require(tree_inventory(output) == inventory, "complete received source bytes, modes or directories differ")


def _module_source(root, name):
    """Capture full module bytes and physical parents within the caller's root."""
    root = ordinary_root(root)
    relative_path = relative(name)
    path = root / relative_path
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    parents = (root, *(root / parent for parent in reversed(relative_path.parents)
                      if parent.as_posix() != "."))
    directories = []
    for parent in parents:
        before = parent.lstat()
        require(stat.S_ISDIR(before.st_mode) and parent.resolve(strict=True) == parent,
                "transport module parent is redirected")
        directories.append((parent, stamp(before), tuple(sorted(os.listdir(parent)))))
    before = stamp(path.lstat())
    captured = io.BytesIO()
    content = identity(path, copy_to=captured)
    require(stamp(path.lstat()) == before, "transport module changed during capture")
    for parent, original, names in directories:
        require(stamp(parent.lstat()) == original and tuple(sorted(os.listdir(parent))) == names,
                "transport module parent changed during capture")
    return captured.getvalue(), content, before, tuple(directories)


def load_prepare(source):
    # The checkout/transport is the existing bootstrap authority. Read both
    # copies completely before compiling captured bytes; never ask Python's
    # import machinery to choose a timestamp/size-valid cached implementation.
    local = Path(__file__).absolute().parents[2]
    name = ".github/scripts/hia_native_prepare.py"
    paths = ((source, name), (local, name), (source, SELF), (local, SELF))
    captured = [_module_source(root, relative_name) for root, relative_name in paths]
    require(captured[0][0] == captured[1][0],
            "executing preparation reader differs from current source")
    require(captured[2][0] == captured[3][0],
            "executing source transport differs from current source")
    module = types.ModuleType("hia_current_source_prepare")
    module.__file__ = str(source / name)
    exec(compile(captured[0][0], module.__file__, "exec"), module.__dict__)
    require([_module_source(root, relative_name) for root, relative_name in paths] == captured,
            "transport module source changed at terminal readback")
    return module


def pack(args):
    source, qualification, output = args.source.absolute(), args.qualification_source.absolute(), args.output.absolute()
    reader = load_prepare(source)
    historical_input, evidence = reader.mapped_paths(qualification)
    receipt = reader.verify_source_map(source, historical_input, evidence)
    current = json_read((evidence / "source-files.json").read_bytes())["current_files"]
    files, archive = pack_tree(qualification, output)
    require(reader.verify_source_map(source, historical_input, evidence) == receipt,
            "current input mapping changed during source packing")
    result = {"schema": "hepta.runtime.prepared-source-pack.v1", "status": "COMPLETE_SOURCE_BYTES_PACKED",
              "source": str(source), "qualification_source": str(qualification), "current_files": current,
              "qualification": files, "objects": archive, "mapping": reader.pin((evidence / "source-map.json").read_bytes()),
              "historical_admission_only": True, "current_workflow_qualified": False,
              "current_product_qualified": False, "historical_pass_relabelled": False, "native_or_rust_executed": False}
    with (output / PACK).open("xb") as stream:
        stream.write(gzip.compress(json_bytes(result), compresslevel=1, mtime=0))
    print(json.dumps({"status": result["status"], "source_files": len(files["files"]),
                      "objects_bytes": archive["bytes"]}, sort_keys=True))
    return 0


def source_only(value):
    require(value.get("historical_admission_only") is True
            and all(value.get(name) is False for name in ("current_workflow_qualified", "current_product_qualified",
                                                         "historical_pass_relabelled", "native_or_rust_executed")),
            "source transport cannot qualify runtime behavior")


def seal(args, reader, head):
    output = args.source_transport.absolute()
    require({path.name for path in output.iterdir()} == {PACK, OBJECTS}, "unsealed source transport artifact domain differs")
    packed = read_pack(output / PACK)
    source_only(packed)
    require(packed["schema"] == "hepta.runtime.prepared-source-pack.v1"
            and packed["status"] == "COMPLETE_SOURCE_BYTES_PACKED"
            and packed["source"] == str(args.source.absolute())
            and packed["qualification_source"] == str(args.qualification_source.absolute())
            and identity(output / OBJECTS) == packed["objects"], "source pack identity changed before sealing")
    _, evidence = reader.mapped_paths(args.qualification_source.absolute())
    require(packed["current_files"] == json_read((evidence / "source-files.json").read_bytes())["current_files"]
            and packed["mapping"] == reader.pin((evidence / "source-map.json").read_bytes())
            and tree_inventory(args.qualification_source.absolute()) == packed["qualification"],
            "source pack belongs to another complete input relation")
    result_path = args.evidence.absolute() / "preparation-result.json"
    result = json_read(result_path.read_bytes())
    original_path = evidence / "historical-reader-result.json"
    original = json_read(original_path.read_bytes())
    cold = reader.cold_owner_ready(args.output.absolute())
    require(result["status"] == "CURRENT_PREPARATION_PASS" and result["current_source_head"] == head
            and result["invocation"] == args.invocation and result["prepare_returncode"] == 0
            and result["cold_original_seconds"] == 180 and result["cold_original_cleanup_seconds"] == 3
            and [(row["name"], row["returncode"]) for row in result["guards"]] == [(name, 0) for name in reader.CONTROL_NAMES]
            and result["source_transport"]["returncode"] == 0 and result["cold_barrier"] is not None
            and cold is not None and all(cold[key] == result["cold_barrier"][key] for key in ("report", "owner"))
            and result["cleanup"]["complete"] and result["cleanup"]["observed_echild"]
            and not result["cleanup"]["errors"] and not result["cleanup"]["remaining_children"]
            and original["status"] == "PASS" and original["returncode"] == 0
            and original["current_workflow_qualified"] is False and original["historical_pass_relabelled"] is False
            and original["cleanup"]["complete"] and original["cleanup"]["observed_echild"],
            "complete fresh source preparation is required before transport admission")
    prepared = identity(args.output.absolute() / "native-build.json")
    value = {"schema": "hepta.runtime.prepared-source-seal.v1", "status": "FRESH_PREPARED_SOURCE_SEALED",
             "invocation": args.invocation, "current_source_head": head, "source": packed["source"],
             "qualification_source": packed["qualification_source"], "pack": identity(output / PACK),
             "prepared_sha256": prepared["sha256"], "preparation_result": identity(result_path),
             "historical_reader_result": identity(original_path), "cold_barrier": result["cold_barrier"],
             "historical_admission_only": True, "current_workflow_qualified": False, "current_product_qualified": False,
             "historical_pass_relabelled": False, "native_or_rust_executed": False}
    with (output / SEAL).open("xb") as stream:
        stream.write(json_bytes(value))
    digest = identity(output / SEAL)["sha256"]
    with args.github_output.open("a") as stream:
        stream.write("prepared_source_sha256=" + digest + "\n")
    return digest


def restore(args):
    source, output, artifact = args.source.absolute(), args.output.absolute(), ordinary_root(args.artifact)
    reader = load_prepare(source)
    require(type(args.expected_sha256) is str and SHA256.fullmatch(args.expected_sha256)
            and identity(artifact / SEAL)["sha256"] == args.expected_sha256, "source seal differs from workflow output")
    seal_value = json_read((artifact / SEAL).read_bytes())
    source_only(seal_value)
    require(seal_value["schema"] == "hepta.runtime.prepared-source-seal.v1"
            and seal_value["status"] == "FRESH_PREPARED_SOURCE_SEALED"
            and seal_value["invocation"] == args.invocation
            and seal_value["prepared_sha256"] == args.prepared_sha256
            and seal_value["source"] == str(source) and seal_value["qualification_source"] == str(output),
            "source transport belongs to another invocation or root")
    # GitHub ZIP transport normalizes outer file modes; byte identities stay exact.
    def same_bytes(actual, expected):
        return all(actual[key] == expected[key] for key in ("bytes", "sha256", "git_blob"))
    require(same_bytes(identity(artifact / PACK), seal_value["pack"]), "complete source pack differs")
    packed = read_pack(artifact / PACK)
    source_only(packed)
    require(packed["schema"] == "hepta.runtime.prepared-source-pack.v1"
            and packed["status"] == "COMPLETE_SOURCE_BYTES_PACKED"
            and packed["source"] == str(source) and packed["qualification_source"] == str(output)
            and same_bytes(identity(artifact / OBJECTS), packed["objects"])
            and {path.name for path in artifact.iterdir()} == {PACK, OBJECTS, SEAL},
            "complete source transport artifact domain differs")
    import subprocess
    head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                          stdout=subprocess.PIPE, text=True).stdout.strip()
    require(head == seal_value["current_source_head"] and reader.snapshot(source) == packed["current_files"],
            "current source HEAD, bytes or modes differ from the fresh producer")
    reader.historical_workflows(source)
    reader.historical_products(source)
    reader.historical_operator_cwd(source)
    reader.historical_main_composition(source)
    unpack_tree(artifact / OBJECTS, packed["qualification"], output)
    raw = (output / READER).read_bytes()
    require(reader.pin(raw) == {key: packed["qualification"]["files"][READER][key]
                              for key in ("bytes", "sha256", "git_blob")}, "unchanged original reader identity differs")
    module = types.ModuleType("unchanged_transported_materialized_source_reader")
    module.__file__ = str(output / READER)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    original = module.verify_materialized(output)
    require(tree_inventory(output) == packed["qualification"] and reader.snapshot(source) == packed["current_files"],
            "source changed during original received-source verification")
    terminal_head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                                   stdout=subprocess.PIPE, text=True).stdout.strip()
    require(terminal_head == head, "current source HEAD changed during transport verification")
    evidence = output.with_name(output.name + ".transport.json")
    with evidence.open("xb") as stream:
        stream.write(json_bytes({"schema": "hepta.runtime.prepared-source-received.v1", "status": "FRESH_SOURCE_TRANSPORT_VERIFIED",
            "invocation": args.invocation, "source_seal_sha256": args.expected_sha256, "current_source_head": head,
            "files": len(packed["qualification"]["files"]), "directories": len(packed["qualification"]["directories"]),
            "original_materialized_source_verification": original, "historical_admission_only": True,
            "current_workflow_qualified": False, "current_product_qualified": False, "historical_pass_relabelled": False,
            "native_or_rust_executed": False}))
    print(evidence.read_text(), end="")
    return 0


def main():
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "source transport requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    pack_parser = subparsers.add_parser("pack")
    for name in ("source", "qualification-source", "output"):
        pack_parser.add_argument("--" + name, type=Path, required=True)
    restore_parser = subparsers.add_parser("restore")
    for name in ("source", "output", "artifact"):
        restore_parser.add_argument("--" + name, type=Path, required=True)
    for name in ("invocation", "expected-sha256", "prepared-sha256"):
        restore_parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    return pack(args) if args.action == "pack" else restore(args)


if __name__ == "__main__":
    raise SystemExit(main())
