"""Transport the complete admitted native tree through the existing Unix archive.

The canonical writer and its 120 second owner/readback remain unchanged. This
wrapper binds its complete compressed bytes to the original native seal. Every
consumer checks all archived paths, file bytes and modes before extraction, then
runs the unchanged historical native admission and original recipe readers.
No source, corpus, archive member or original comparison is excluded.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_archive as archive_owner

SELF = Path(__file__).absolute()
ARCHIVE = "failure-evidence.tar.zst"
TRANSPORT = "native-transport.json"
NATIVE = "original-native.json"
BASELINE = "original-native-report.json"
RESULT = "result.json"
SCHEMA = "hepta.runtime.complete-native-transport.v1"
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
RESTORE_SECONDS = archive_owner.ARCHIVE_SECONDS


def require(value, reason):
    if not value:
        raise ValueError(reason)


def json_read(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, "duplicate transport JSON field")
            result[key] = value
        return result
    def constant(value):
        raise ValueError("non-JSON numeric token: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def root(path, *, fresh=False):
    path = Path(path).absolute()
    require(path.parent.resolve(strict=True) == path.parent and not path.is_symlink(),
            "transport root crosses a symbolic link")
    if fresh:
        require(not path.exists(), "transport output must be fresh")
    else:
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid(),
                "transport requires an owned ordinary directory")
    return path


def pin(path, *, retain=False):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "transport file crosses a symbolic link")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid(),
            "transport requires an owned regular file")
    digest, count, chunks = hashlib.sha256(), 0, []
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        require(identity(os.fstat(stream.fileno())) == identity(before), "transport input changed at open")
        while block := stream.read(1 << 20):
            count += len(block)
            digest.update(block)
            if retain:
                chunks.append(block)
        require(identity(os.fstat(stream.fileno())) == identity(before), "transport input changed during read")
    require(count == before.st_size and identity(path.lstat()) == identity(before),
            "transport input changed at terminal readback")
    result = {"bytes": count, "sha256": digest.hexdigest()}
    return (result, b"".join(chunks)) if retain else result


def relative(name, *, tar=False, directory=False):
    require(type(name) is str and name and "\x00" not in name and "\\" not in name,
            "ordinary native member path required")
    if tar:
        if name.startswith("./"):
            name = name[2:]
        if directory:
            name = name.rstrip("/")
        if name in ("", "."):
            require(directory, "only a directory may name the archive root")
            return ""
    require(not PurePosixPath(name).is_absolute()
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "native archive member escapes its root")
    return name


def validate_native(raw, expected, invocation, output):
    require(type(expected) is str and SHA256.fullmatch(expected), "exact native SHA256 required")
    require(hashlib.sha256(raw).hexdigest() == expected, "original native seal differs")
    value = json_read(raw)
    require(type(value) is dict
            and set(value) == {"schema", "context", "files", "directories", "groups"}
            and value["schema"] == "hepta.runtime.original-native.v1"
            and type(value["context"]) is dict
            and value["context"].get("invocation") == invocation
            and value["context"].get("output") == str(output),
            "original native invocation or location differs")
    files, directories = value["files"], value["directories"]
    require(type(files) is dict and files and BASELINE in files
            and NATIVE not in files and RESULT not in files
            and type(directories) is list and len(set(directories)) == len(directories),
            "original native member inventory differs")
    directory_set = set()
    for name in directories:
        directory_set.add(relative(name))
    for name, row in files.items():
        relative(name)
        require(name not in directory_set and type(row) is dict
                and set(row) == {"bytes", "sha256", "mode"}
                and type(row["bytes"]) is int and row["bytes"] >= 0
                and type(row["sha256"]) is str and SHA256.fullmatch(row["sha256"])
                and type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
                "original native file identity differs")
    for name in [*files, *directories]:
        require(all(parent.as_posix() in directory_set for parent in PurePosixPath(name).parents
                    if parent.as_posix() != "."), "original native parent directory missing")
    return value


def inspect_archive(path, expected, invocation, output):
    """Read the entire frame and bind each tar payload to the original seal."""
    initial = pin(path)
    process = subprocess.Popen(
        [str(archive_owner.ZSTD), "--decompress", "--stdout", "--quiet", "--", str(path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=sys.stderr,
        env=archive_owner.ENVIRONMENT)
    files, directories, retained, seen = {}, {}, {}, set()
    try:
        with process.stdout as stream:
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                for member in archive:
                    name = relative(member.name, tar=True, directory=member.isdir())
                    require(name not in seen, "duplicate native archive member")
                    seen.add(name)
                    require(0 <= member.mode <= 0o7777, "native archive permission bits differ")
                    if member.isdir():
                        directories[name] = member.mode
                    elif member.isfile():
                        require(member.mode <= 0o777, "native file has special permission bits")
                        digest, size, chunks = hashlib.sha256(), 0, []
                        body = archive.extractfile(member)
                        require(body is not None, "native regular member has no payload")
                        with body:
                            while block := body.read(1 << 20):
                                size += len(block)
                                digest.update(block)
                                if name in (NATIVE, BASELINE, RESULT):
                                    chunks.append(block)
                        require(size == member.size, "native archive payload is truncated")
                        files[name] = {"bytes": size, "sha256": digest.hexdigest(), "mode": member.mode}
                        if name in (NATIVE, BASELINE, RESULT):
                            retained[name] = b"".join(chunks)
                    elif member.islnk():
                        target = relative(member.linkname, tar=True)
                        require(target in files and name not in (NATIVE, BASELINE, RESULT)
                                and member.size == 0 and member.mode == files[target]["mode"],
                                "native hardlink target or permission bits differ")
                        files[name] = dict(files[target])
                    else:
                        raise ValueError("native admission transport refuses a non-regular evidence member")
            # Complete frame checksum and trailing decoded bytes must be consumed.
            while stream.read(1 << 20):
                pass
        require(process.wait() == 0, "complete native archive decoder failed")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
    require(pin(path) == initial, "compressed archive changed during complete inspection")
    require(set(retained) == {NATIVE, BASELINE, RESULT}, "original native admission files missing")
    native = validate_native(retained[NATIVE], expected, invocation, output)
    require(set(files) == set(native["files"]) | {NATIVE, RESULT}
            and set(directories) == set(native["directories"]) | {""},
            "complete native archive path domain differs")
    require(all(files[name] == row for name, row in native["files"].items()),
            "complete native archive file bytes or modes differ")
    require(retained[RESULT] == retained[BASELINE],
            "mutable native report differs from the original completed snapshot")
    return {"schema": SCHEMA, "archive": initial, "native_sha256": expected,
            "invocation": invocation, "file_count": len(files),
            "directory_count": len(directories), "member_count": len(seen),
            "logical_file_bytes": sum(row["bytes"] for row in files.values()),
            "all_original_file_bytes_paths_modes_equal": True,
            "original_reader_required": True}


def pack(source, output, retention_source, expected, invocation):
    source, output = root(source), root(output, fresh=True)
    require(not source.is_relative_to(output) and not output.is_relative_to(source),
            "native transport output overlaps its input")
    source_pin, native_raw = pin(source / NATIVE, retain=True)
    native = validate_native(native_raw, expected, invocation, source)
    require((source / RESULT).read_bytes() == (source / BASELINE).read_bytes(),
            "completed native snapshot differs before archive creation")
    report = archive_owner.retain(source, output, root(retention_source))
    require(report["status"] == "COMPLETE" and report["archive"]["complete"],
            "canonical native archive did not complete")
    counts = report["archive"]["member_readback"]
    require(counts["symlink_members"] == counts["fifo_members"] == 0
            and counts["regular_members"] + counts["hardlink_members"] == len(native["files"]) + 2
            and counts["tar_members"] == len(native["files"]) + len(native["directories"]) + 3,
            "canonical archive omitted or added original native members")
    require(pin(source / NATIVE) == source_pin, "original native seal changed while archiving")
    archive_pin = pin(output / ARCHIVE)
    retained = report["archive"]["archive"]
    require(all(archive_pin[key] == retained[key] for key in ("bytes", "sha256")),
            "canonical archive full file differs from its streamed readback")
    receipt = {"schema": SCHEMA, "invocation": invocation, "native_sha256": expected,
               "archive": {"path": ARCHIVE, **archive_pin},
               "archive_manifest": pin(output / "manifest.json"),
               "writer": pin(Path(archive_owner.__file__).absolute()),
               "file_count": len(native["files"]) + 2,
               "directory_count": len(native["directories"]) + 1,
               "member_count": counts["tar_members"], "original_reader_required": True,
               "whole_runtime_replaced": False, "source_members_excluded": []}
    with (output / TRANSPORT).open("xb") as stream:
        stream.write(json_bytes(receipt))
    return pin(output / TRANSPORT)["sha256"]


def restore(artifact, output, expected_transport, expected_native, invocation):
    artifact, output = root(artifact), root(output, fresh=True)
    require(not output.is_relative_to(artifact) and not artifact.is_relative_to(output),
            "native transport output overlaps received evidence")
    require(type(expected_transport) is str and SHA256.fullmatch(expected_transport),
            "workflow-produced native transport SHA256 required")
    receipt_pin, raw = pin(artifact / TRANSPORT, retain=True)
    require(receipt_pin["sha256"] == expected_transport, "native transport seal differs")
    receipt = json_read(raw)
    require(set(receipt) == {"schema", "invocation", "native_sha256", "archive", "archive_manifest",
                            "writer", "file_count", "directory_count", "member_count",
                            "original_reader_required", "whole_runtime_replaced", "source_members_excluded"}
            and receipt["schema"] == SCHEMA and receipt["invocation"] == invocation
            and receipt["native_sha256"] == expected_native
            and receipt["archive"]["path"] == ARCHIVE
            and receipt["original_reader_required"] is True
            and receipt["whole_runtime_replaced"] is False
            and receipt["source_members_excluded"] == [],
            "native transport binding or scope differs")
    require(pin(Path(archive_owner.__file__).absolute()) == receipt["writer"],
            "canonical archive observer differs from its producer")
    archive = artifact / ARCHIVE
    archive_pin = pin(archive)
    require(archive_pin == {key: receipt["archive"][key] for key in ("bytes", "sha256")},
            "received complete archive bytes differ")
    manifest_pin, manifest_raw = pin(artifact / "manifest.json", retain=True)
    require(manifest_pin == receipt["archive_manifest"], "canonical archive receipt changed")
    manifest = json_read(manifest_raw)
    require(manifest["status"] == "COMPLETE" and manifest["archive"]["complete"] is True
            and manifest["source"] == str(output)
            and manifest["source_links_dereferenced"] is False
            and manifest["fixture_permissions_changed"] is False,
            "canonical archive is incomplete or selected another source")
    canonical = archive_owner.load_current()
    deadline = time.monotonic() + RESTORE_SECONDS
    check = archive_owner.execute(
        "native-transport-inspect", [sys.executable, "-I", "-B", str(SELF), "inspect",
         "--artifact", str(artifact), "--output", str(output),
         "--native-sha256", expected_native, "--invocation", invocation],
        artifact, deadline - time.monotonic(), canonical)
    require(check["complete"], "complete original native archive inspection failed")
    checked = json_read((artifact / "native-transport-inspect.stdout").read_bytes())
    require(checked["archive"] == archive_pin and checked["native_sha256"] == expected_native
            and checked["invocation"] == invocation
            and all(checked[key] == receipt[key] for key in
                    ("file_count", "directory_count", "member_count"))
            and checked["all_original_file_bytes_paths_modes_equal"] is True,
            "complete native inspection differs from the producer")
    remaining = deadline - time.monotonic()
    require(remaining > 0, "native restore exhausted its original archive bound")
    output.mkdir(mode=0o700)
    extracted = archive_owner.execute(
        "native-transport-extract",
        [str(archive_owner.TAR), "--extract", "--file", str(archive),
         "--use-compress-program=" + str(archive_owner.ZSTD), "--directory", str(output),
         "--no-same-owner", "--same-permissions", "--delay-directory-restore"],
        artifact, remaining, canonical)
    require(extracted["complete"], "complete original native archive extraction failed")
    require(pin(archive) == archive_pin and pin(artifact / TRANSPORT) == receipt_pin
            and pin(artifact / "manifest.json") == manifest_pin,
            "native transport input changed while restoring")
    restored_pin, native_raw = pin(output / NATIVE, retain=True)
    validate_native(native_raw, expected_native, invocation, output)
    require(restored_pin["sha256"] == expected_native, "restored original native seal differs")
    require(time.monotonic() <= deadline, "native restore exceeded its original archive bound")
    result = {"schema": SCHEMA, "status": "RESTORED", "native_sha256": expected_native,
              "transport_sha256": expected_transport, "archive": archive_pin,
              "file_count": checked["file_count"], "directory_count": checked["directory_count"],
              "original_reader_required": True, "whole_runtime_replaced": False}
    with (artifact / "native-transport-restore.json").open("xb") as stream:
        stream.write(json_bytes(result))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("pack", "restore", "inspect"))
    parser.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("--retention-source", type=Path)
    parser.add_argument("--native-sha256", required=True)
    parser.add_argument("--invocation", required=True)
    parser.add_argument("--transport-sha256")
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.phase == "pack":
        require(args.source is not None and args.retention_source is not None,
                "native transport source and original retention source required")
        digest = pack(args.source, args.output, args.retention_source, args.native_sha256, args.invocation)
        if args.github_output:
            with args.github_output.open("a") as stream:
                stream.write("native_transport_sha256=" + digest + "\n")
        print(json.dumps({"native_transport_sha256": digest, "original_reader_required": True}))
    elif args.phase == "restore":
        require(args.artifact is not None and args.transport_sha256 is not None,
                "received native transport and exact workflow SHA256 required")
        print(json.dumps(restore(args.artifact, args.output, args.transport_sha256,
                                 args.native_sha256, args.invocation), sort_keys=True))
    else:
        require(args.artifact is not None, "native inspection archive required")
        print(json.dumps(inspect_archive(args.artifact / ARCHIVE, args.native_sha256,
                                         args.invocation, args.output.absolute()), sort_keys=True))


if __name__ == "__main__":
    main()
