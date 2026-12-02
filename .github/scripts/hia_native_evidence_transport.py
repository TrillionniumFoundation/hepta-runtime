"""Transport the complete admitted native tree without changing its qualification.

The original native seal remains the authority for the subsequent original-recipe
gates. This adapter binds a separate workflow-produced transport digest to that
seal, the current runtime source and the invocation. Content objects are shared
only inside the carrier; restoration writes independent ordinary files and keeps
every logical path, byte, mode and empty directory. No native gate is skipped.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import types
import zipfile


SELF = ".github/scripts/hia_native_evidence_transport.py"
HELPER = ".github/scripts/hia_native_prepare_transport.py"
OWNER = ".github/scripts/hia_native_prepare.py"
WATCH = ".github/scripts/hia_native_transport_watch.py"
PACK = "native-pack.json.gz"
SEAL = "native-transport.json"
BULK = "native-bulk.json.gz"
NATIVE_SEAL = "original-native.json"
NATIVE_REPORT = "original-native-report.json"
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
INVOCATION = re.compile(r"[A-Za-z0-9_.-]{1,160}\Z")
SCOPE = {"scope": "complete-native-evidence-transport-only",
         "current_workflow_qualified": False, "current_product_qualified": False,
         "native_or_rust_executed": False, "historical_pass_relabelled": False}
_SELF_RAW = Path(__file__).read_bytes()
_HELPER_RAW = Path(__file__).with_name("hia_native_prepare_transport.py").read_bytes()
_OWNER_RAW = Path(__file__).with_name("hia_native_prepare.py").read_bytes()
_WATCH_RAW = Path(__file__).with_name("hia_native_transport_watch.py").read_bytes()
t = types.ModuleType("unchanged_native_evidence_tree_transport")
t.__file__ = str(Path(__file__).with_name("hia_native_prepare_transport.py"))
exec(compile(_HELPER_RAW, t.__file__, "exec"), t.__dict__)
OBJECTS = t.OBJECTS
watch_module = types.ModuleType("native_evidence_publication_observer")
watch_module.__file__ = str(Path(__file__).with_name("hia_native_transport_watch.py"))
exec(compile(_WATCH_RAW, watch_module.__file__, "exec"), watch_module.__dict__)
DEFERRED_FILES = watch_module.DEFERRED_FILES


def content(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}


def raw_identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read_bound(path, expected=None):
    stream = io.BytesIO()
    row = t.identity(path, copy_to=stream)
    t.require(expected is None or row == expected, "native transport input changed: " + path.name)
    return t.json_read(stream.getvalue()), row


def git(source, *args):
    return subprocess.run(["git", "--no-replace-objects", "-C", str(source), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def implementation(source, runtime_sha):
    source = t.ordinary_root(source)
    t.require(type(runtime_sha) is str and SHA40.fullmatch(runtime_sha)
              and git(source, "rev-parse", "HEAD").decode().strip() == runtime_sha,
              "native transport runtime HEAD differs from workflow input")
    rows = {}
    for name, executed in ((SELF, _SELF_RAW), (HELPER, _HELPER_RAW), (OWNER, _OWNER_RAW), (WATCH, _WATCH_RAW)):
        raw = git(source, "show", runtime_sha + ":" + name)
        expected = raw_identity(raw)
        entry = git(source, "ls-tree", runtime_sha, "--", name)
        t.require(entry == ("100644 blob " + expected["git_blob"] + "\t" + name + "\n").encode()
                  and raw == executed
                  and t.identity(source / name) == dict(expected, mode=0o644),
                  "executing native transport implementation differs from committed source: " + name)
        rows[name] = dict(expected, git_mode="100644")
    return rows


def source_binding(args):
    t.require(type(args.invocation) is str and INVOCATION.fullmatch(args.invocation),
              "native transport invocation is missing or malformed")
    return {"runtime_sha": args.runtime_sha, "invocation": args.invocation,
            "native_root": str((args.native if hasattr(args, "native") else args.output).absolute()),
            "implementation": implementation(args.source.absolute(), args.runtime_sha)}


def binding(args):
    t.require(type(args.native_sha256) is str and t.SHA256.fullmatch(args.native_sha256),
              "native transport requires the original workflow native SHA256")
    return dict(source_binding(args), native_sha256=args.native_sha256)


def scope_only(value):
    t.require(type(value) is dict and all(type(value.get(key)) is type(expected) and value.get(key) == expected
                  for key, expected in SCOPE.items()), "native transport cannot grant qualification")


def complete_native(root, inventory, native_sha256, invocation):
    """Bind already fully-read bytes to the unchanged original admission seal.

    This is a transport completeness comparison, not a replacement for
    admit_native, check_input_pins, process receipts or any original recipe.
    """
    t.validate_inventory(inventory)
    files, directories = inventory["files"], inventory["directories"]
    t.require({NATIVE_SEAL, NATIVE_REPORT, "result.json"} <= set(files),
              "complete original native seal and reports are required")
    for name in (NATIVE_SEAL, NATIVE_REPORT, "result.json"):
        info = (root / name).lstat()
        t.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1,
                  "original native authority must be an owned single-link file")
    seal, _ = read_bound(root / NATIVE_SEAL, files[NATIVE_SEAL])
    t.require(files[NATIVE_SEAL]["sha256"] == native_sha256
              and type(seal) is dict
              and set(seal) == {"schema", "context", "files", "directories", "groups"}
              and seal["schema"] == "hepta.runtime.original-native.v1"
              and type(seal["context"]) is dict
              and seal["context"].get("invocation") == invocation
              and seal["context"].get("output") == str(root)
              and type(seal["groups"]) is dict and seal["groups"],
              "original native admission seal differs from workflow output or invocation")
    expected = {name: {key: row[key] for key in ("bytes", "sha256", "mode")}
                for name, row in files.items() if name not in (NATIVE_SEAL, "result.json")}
    t.require(type(seal["files"]) is dict and t.json_bytes(seal["files"]) == t.json_bytes(expected),
              "complete native bytes, modes or file domain differ from original admission")
    names = seal["directories"]
    t.require(type(names) is list and all(type(name) is str for name in names)
              and len(names) == len(set(names)) and set(names) == set(directories) - {""},
              "complete native directory domain differs from original admission")
    original, _ = read_bound(root / NATIVE_REPORT, files[NATIVE_REPORT])
    mutable, _ = read_bound(root / "result.json", files["result.json"])
    t.require(t.json_bytes(mutable) == t.json_bytes(original),
              "native mutable report differs from the completed original snapshot")


def atomic_ready(path, value):
    temporary = path.with_name(path.name + ".pending")
    with temporary.open("xb") as stream:
        stream.write(t.json_bytes(value))
    os.link(temporary, path, follow_symlinks=False)
    temporary.unlink()


def capture_ready(path):
    # link() publishes create-only, but unlinking the temporary link changes
    # the same inode's ctime. Do not start original admission, or begin an
    # identity read, until the writer has completed that publication sequence.
    if not os.path.lexists(path) or os.path.lexists(path.with_name(path.name + ".pending")):
        return None
    info = path.lstat()
    t.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1,
              "native bulk ready must be an owned ordinary single-link publication")
    return read_bound(path)


def bulk(args):
    """Read immutable inputs twice while the original admission reads them too."""
    root, output = t.ordinary_root(args.native), t.ordinary_root(args.output, fresh=True)
    bound = source_binding(args)
    t.require(all(not os.path.lexists(root / name) for name in DEFERRED_FILES),
              "original native publication must start absent")
    witness = watch_module.metadata_witness(root, t)
    ready = {"schema": "hepta.runtime.native-evidence-bulk-ready.v1", **SCOPE,
             "binding": bound, "witness_sha256": hashlib.sha256(t.json_bytes(witness)).hexdigest()}
    atomic_ready(args.ready.absolute(), ready)
    inventory, objects = t.pack_tree(root, output, exclude_files=DEFERRED_FILES)
    t.require(watch_module.metadata_witness(root, t) == witness,
              "native input path, mode or version changed across complete packing")
    t.require(source_binding(args) == bound, "native transport source changed during bulk packing")
    packed = {"schema": "hepta.runtime.native-evidence-bulk.v1", **SCOPE, "binding": bound,
              "deferred_files": list(DEFERRED_FILES), "inventory": inventory, "objects": content(objects),
              "witness": witness, "ready": content(t.identity(args.ready.absolute()))}
    with (output / BULK).open("xb") as stream:
        stream.write(gzip.compress(t.json_bytes(packed), compresslevel=1, mtime=0))
    t.require(t.read_pack(output / BULK) == packed, "complete native bulk metadata readback differs")
    print(json.dumps({"status": "NATIVE_BYTES_PACKED_AWAITING_ORIGINAL_ADMISSION", **SCOPE,
                      "files": len(inventory["files"]), "objects_bytes": objects["bytes"]}, sort_keys=True))
    return packed


def finalize_bulk(args, ready, ready_pin, observer):
    root, output = t.ordinary_root(args.native), t.ordinary_root(args.output)
    bound = binding(args)
    t.require({path.name for path in output.iterdir()} == {BULK, OBJECTS},
              "complete preliminary native artifact domain differs")
    preliminary = t.read_pack(output / BULK)
    scope_only(preliminary)
    t.require(set(preliminary) == {"schema", "binding", "deferred_files", "inventory", "objects", "witness", "ready", *SCOPE}
              and preliminary["schema"] == "hepta.runtime.native-evidence-bulk.v1"
              and preliminary["binding"] == source_binding(args)
              and preliminary["deferred_files"] == list(DEFERRED_FILES)
              and preliminary["ready"] == content(ready_pin)
              and hashlib.sha256(t.json_bytes(preliminary["witness"])).hexdigest() == ready["witness_sha256"]
              and preliminary["witness"] == observer.complete(),
              "native bulk source, initial witness or completed publication differs")
    t.require(content(t.identity(output / OBJECTS)) == preliminary["objects"],
              "native bulk object bytes changed before original admission")
    inventory = preliminary["inventory"]
    t.validate_inventory(inventory)
    t.require(not (set(DEFERRED_FILES) & (set(inventory["files"]) | set(inventory["directories"]))),
              "native bulk cannot predeclare original admission outputs")
    for name in (NATIVE_REPORT, NATIVE_SEAL):
        inventory["files"][name] = t.identity(root / name)
    complete_native(root, inventory, args.native_sha256, args.invocation)
    expected_objects = {}
    for name, row in inventory["files"].items():
        key = "objects/" + row["sha256"]
        t.require(key not in expected_objects or expected_objects[key] == content(row),
                  "native final object has conflicting complete identities")
        expected_objects[key] = content(row)
    initial_keys = {"objects/" + row["sha256"] for name, row in inventory["files"].items()
                    if name not in (NATIVE_REPORT, NATIVE_SEAL)}
    with zipfile.ZipFile(output / OBJECTS, "a") as archive:
        infos = archive.infolist()
        t.require(len(infos) == len(initial_keys) and {row.filename for row in infos} == initial_keys,
                  "native preliminary object domain differs")
        for info in infos:
            t.require(info.file_size == expected_objects[info.filename]["bytes"] and not info.flag_bits & 1
                      and info.compress_type == zipfile.ZIP_DEFLATED and stat.S_ISREG(info.external_attr >> 16),
                      "native preliminary archive has non-ordinary content metadata")
        for name in (NATIVE_REPORT, NATIVE_SEAL):
            row = inventory["files"][name]
            key = "objects/" + row["sha256"]
            if key in initial_keys:
                continue
            info = zipfile.ZipInfo(key, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            info._compresslevel = 1
            with archive.open(info, "w", force_zip64=True) as stream:
                t.require(t.identity(root / name, copy_to=stream) == row,
                          "actual original native authority changed while copying")
            initial_keys.add(key)
        t.require(initial_keys == set(expected_objects), "complete final native object domain differs")
    archive = t.identity(output / OBJECTS)
    observer.complete()
    t.require(binding(args) == bound, "native transport source changed during original admission")
    # Retain the entire preliminary witness as current ownership evidence. It
    # never becomes part of, or replaces, the historical native qualification.
    retained = args.evidence.absolute() / BULK
    t.require(not retained.exists(), "native bulk witness retention must be create-only")
    (output / BULK).rename(retained)
    packed = {"schema": "hepta.runtime.native-evidence-pack.v1", **SCOPE,
              "binding": bound, "inventory": inventory, "objects": content(archive)}
    with (output / PACK).open("xb") as stream:
        stream.write(gzip.compress(t.json_bytes(packed), compresslevel=1, mtime=0))
    t.require(t.read_pack(output / PACK) == packed, "complete native pack readback differs")
    seal = {"schema": "hepta.runtime.native-evidence-transport.v1", **SCOPE,
            "binding": bound, "pack": content(t.identity(output / PACK))}
    observer.complete()
    with (output / SEAL).open("xb") as stream:
        stream.write(t.json_bytes(seal))
    t.require({path.name for path in output.iterdir()} == {PACK, OBJECTS, SEAL},
              "complete sealed native artifact domain differs")
    return {"status": "COMPLETE_NATIVE_EVIDENCE_PACKED", **SCOPE,
            "native_sha256": args.native_sha256,
            "native_transport_sha256": t.identity(output / SEAL)["sha256"],
            "files": len(inventory["files"]), "directories": len(inventory["directories"]),
            "objects_bytes": archive["bytes"]}


def overlap(args):
    """Own both real children; publish no workflow output before their cleanup."""
    root = t.ordinary_root(args.native)
    bound = source_binding(args)
    evidence = t.ordinary_root(args.evidence, fresh=True)
    evidence.mkdir(mode=0o700)
    ready_path, original_output = evidence / "bulk-ready.json", evidence / "original.outputs"
    owner_module = types.ModuleType("native_transport_process_owner")
    owner_module.__file__ = str(Path(__file__).with_name("hia_native_prepare.py"))
    exec(compile(_OWNER_RAW, owner_module.__file__, "exec"), owner_module.__dict__)
    bulk_command = [sys.executable, "-I", "-B", str(Path(__file__).absolute()), "bulk",
        "--source", str(args.source.absolute()), "--runtime-sha", args.runtime_sha,
        "--native", str(root), "--output", str(args.output.absolute()), "--invocation", args.invocation,
        "--ready", str(ready_path)]
    original_command = [sys.executable, "-I", "-B",
        str(args.qualification_source.absolute() / "scripts/hia_native_rust_pipeline.py"), "prepare",
        "--hepta", str(args.hepta.absolute()), "--output", str(root), "--invocation", args.invocation,
        "--github-output", str(original_output)]
    report = {"schema": "hepta.runtime.native-evidence-overlap-owner.v1", **SCOPE,
              "binding": bound, "bulk_command": bulk_command, "original_command": list(original_command),
              "status": "INCOMPLETE", "original_returncode": None, "bulk_returncode": None,
              "original_admission_executed": False, "cleanup": None, "error": None,
              "job_deadline_seconds": 900, "timed_out": False, "interrupted": None,
              "observation": None, "events": [], "started_at_ns": time.monotonic_ns()}
    owner, observer, bulk_child, original_child, ready, ready_pin = None, None, None, None, None, None
    result = None
    try:
        observer = watch_module.NativeSnapshotWatch(root, t)
        owner = owner_module.Owner()
        bulk_child = owner.launch("bulk", bulk_command, evidence)
        while True:
            owner.tick()
            observer.tick()
            if owner.interrupted:
                raise InterruptedError("native evidence overlap was cancelled")
            if time.monotonic_ns() - report["started_at_ns"] >= 900_000_000_000:
                report["timed_out"] = True
                raise TimeoutError("native evidence overlap exhausted the unchanged 15-minute job bound")
            ready_capture = capture_ready(ready_path) if original_child is None else None
            if ready_capture is not None:
                ready, ready_pin = ready_capture
                scope_only(ready)
                t.require(set(ready) == {"schema", "binding", "witness_sha256", *SCOPE}
                          and ready["schema"] == "hepta.runtime.native-evidence-bulk-ready.v1"
                          and ready["binding"] == bound
                          and ready["witness_sha256"] == hashlib.sha256(t.json_bytes(observer.initial)).hexdigest(),
                          "native bulk handshake differs from observed immutable inputs")
                observer.begin_original()
                original_child = owner.launch("original", original_command, evidence)
                report["original_admission_executed"] = True
                report["ready"] = ready
                report["ready_identity"] = ready_pin
            t.require(bulk_child.returncode in (None, 0), "complete native bulk packing failed")
            if original_child is not None:
                t.require(original_child.returncode in (None, 0), "original full native admission failed")
            if bulk_child.returncode is not None and original_child is None:
                raise ValueError("native bulk ended without its required admission handshake")
            if bulk_child.returncode == 0 and original_child is not None and original_child.returncode == 0:
                t.require(owner.observed_echild, "successful native children left unreaped descendants")
                observer.complete()
                report["quiescent_before_cleanup"] = True
                break
            time.sleep(0.02)
    except BaseException as error:
        report["error"] = type(error).__name__ + ": " + str(error)
    finally:
        if owner is not None:
            try:
                report["cleanup"] = owner.cleanup()
                report["interrupted"] = owner.interrupted
                report["events"] = owner.events
            except BaseException as error:
                report["cleanup"] = {"complete": False, "error": type(error).__name__ + ": " + str(error)}
            finally:
                owner.close()
        report["bulk_returncode"] = None if bulk_child is None else bulk_child.returncode
        report["original_returncode"] = None if original_child is None else original_child.returncode
    try:
        t.require(report["error"] is None and not report["timed_out"] and report["interrupted"] is None
                  and report["quiescent_before_cleanup"] is True
                  and report["bulk_returncode"] == report["original_returncode"] == 0
                  and report["cleanup"]["complete"] and report["cleanup"]["observed_echild"]
                  and report["cleanup"]["remaining_children"] == [] and report["cleanup"]["errors"] == [],
                  "both native transport owners must actually succeed and be reaped")
        info = original_output.lstat()
        t.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1,
                  "original native workflow output must be an owned single-link file")
        original_stream = io.BytesIO()
        report["original_workflow_output"] = t.identity(original_output, copy_to=original_stream)
        raw = original_stream.getvalue().decode()
        t.require(re.fullmatch(r"native_sha256=[0-9a-f]{64}\n", raw),
                  "original native admission did not publish exactly its native SHA256")
        args.native_sha256 = raw.split("=", 1)[1].strip()
        result = finalize_bulk(args, ready, ready_pin, observer)
        report["status"] = "COMPLETE"
        report["result"] = result
    except BaseException as error:
        if report["error"] is None:
            report["error"] = type(error).__name__ + ": " + str(error)
    finally:
        if observer is not None:
            report["observation"] = {"events": observer.events, "states": observer.states,
                                     "error": observer.error, "directories": len(observer.watches),
                                     "ancestor_identities": observer.initial_ancestors}
            observer.close()
        report["finished_at_ns"] = time.monotonic_ns()
        with (evidence / "overlap-owner.json").open("xb") as stream:
            stream.write(t.json_bytes(report))
    t.require(report["status"] == "COMPLETE", "native evidence overlap failed: " + str(report["error"]))
    if args.github_output is not None:
        with args.github_output.open("a") as stream:
            stream.write("native_sha256=" + result["native_sha256"] + "\n")
            stream.write("native_transport_sha256=" + result["native_transport_sha256"] + "\n")
    print(json.dumps(result, sort_keys=True))
    return result


def pack(args):
    root = t.ordinary_root(args.native)
    output = t.ordinary_root(args.output, fresh=True)
    bound = binding(args)
    witness = watch_module.metadata_witness(root, t)
    # Refuse a missing or changed original authority before creating a carrier.
    t.require(t.identity(root / NATIVE_SEAL)["sha256"] == args.native_sha256,
              "original native seal differs from workflow output")
    inventory, archive = t.pack_tree(root, output)
    complete_native(root, inventory, args.native_sha256, args.invocation)
    t.require(watch_module.metadata_witness(root, t) == witness,
              "native input path, mode or version changed across complete packing")
    t.require(binding(args) == bound, "native transport source changed during packing")
    packed = {"schema": "hepta.runtime.native-evidence-pack.v1", **SCOPE,
              "binding": bound, "inventory": inventory, "objects": content(archive)}
    with (output / PACK).open("xb") as stream:
        stream.write(gzip.compress(t.json_bytes(packed), compresslevel=1, mtime=0))
    pack_row = t.identity(output / PACK)
    t.require(t.read_pack(output / PACK) == packed
              and {path.name for path in output.iterdir()} == {PACK, OBJECTS},
              "native transport pack readback or complete carrier domain differs")
    seal = {"schema": "hepta.runtime.native-evidence-transport.v1", **SCOPE,
            "binding": bound, "pack": content(pack_row)}
    with (output / SEAL).open("xb") as stream:
        stream.write(t.json_bytes(seal))
    digest = t.identity(output / SEAL)["sha256"]
    if args.github_output is not None:
        with args.github_output.open("a") as stream:
            stream.write("native_transport_sha256=" + digest + "\n")
    result = {"status": "COMPLETE_NATIVE_EVIDENCE_PACKED", **SCOPE,
              "native_transport_sha256": digest, "native_sha256": args.native_sha256,
              "files": len(inventory["files"]), "directories": len(inventory["directories"]),
              "logical_bytes": sum(row["bytes"] for row in inventory["files"].values()),
              "object_bytes": archive["bytes"], "pack_bytes": pack_row["bytes"]}
    print(json.dumps(result, sort_keys=True))
    return result


def restore(args):
    artifact = t.ordinary_root(args.artifact)
    output = t.ordinary_root(args.output, fresh=True)
    bound = binding(args)
    t.require(type(args.expected_sha256) is str and t.SHA256.fullmatch(args.expected_sha256),
              "native transport requires a workflow-produced transport SHA256")
    t.require({path.name for path in artifact.iterdir()} == {PACK, OBJECTS, SEAL},
              "complete native transport artifact domain differs")
    seal, seal_row = read_bound(artifact / SEAL)
    t.require(seal_row["sha256"] == args.expected_sha256,
              "native transport seal differs from workflow output")
    scope_only(seal)
    t.require(set(seal) == {"schema", "binding", "pack", *SCOPE}
              and seal["schema"] == "hepta.runtime.native-evidence-transport.v1"
              and seal["binding"] == bound,
              "native transport belongs to another source, invocation or original native seal")
    t.require(content(t.identity(artifact / PACK)) == seal["pack"], "complete native pack differs")
    packed = t.read_pack(artifact / PACK)
    scope_only(packed)
    t.require(set(packed) == {"schema", "binding", "inventory", "objects", *SCOPE}
              and packed["schema"] == "hepta.runtime.native-evidence-pack.v1"
              and packed["binding"] == bound
              and content(t.identity(artifact / OBJECTS)) == packed["objects"],
              "complete native content objects or source binding differ")
    t.unpack_tree(artifact / OBJECTS, packed["inventory"], output)
    complete_native(output, packed["inventory"], args.native_sha256, args.invocation)
    t.require(binding(args) == bound, "native transport source changed during restoration")
    result = {"status": "COMPLETE_NATIVE_EVIDENCE_RESTORED", **SCOPE,
              "native_transport_sha256": args.expected_sha256,
              "native_sha256": args.native_sha256, "files": len(packed["inventory"]["files"]),
              "directories": len(packed["inventory"]["directories"])}
    print(json.dumps(result, sort_keys=True))
    return result


def main():
    t.require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
              "native evidence transport requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("pack", "restore", "bulk", "overlap"):
        action = actions.add_parser(name)
        for key in ("source", "output", "artifact" if name == "restore" else "native"):
            action.add_argument("--" + key, type=Path, required=True)
        for key in ("runtime-sha", "invocation"):
            action.add_argument("--" + key, required=True)
        if name in ("pack", "restore"):
            action.add_argument("--native-sha256", required=True)
        if name in ("pack", "overlap"):
            action.add_argument("--github-output", type=Path)
        if name == "restore":
            action.add_argument("--expected-sha256", required=True)
        if name == "bulk":
            action.add_argument("--ready", type=Path, required=True)
        if name == "overlap":
            for key in ("qualification-source", "hepta", "evidence"):
                action.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    {"pack": pack, "restore": restore, "bulk": bulk, "overlap": overlap}[args.action](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
