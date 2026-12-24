"""Retain original CI evidence for the unprivileged artifact uploader.

This copies already selected evidence. It does not execute a product, change an
original inode, remove an account, or grant a qualification from copied records.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import tempfile

SCHEMA = "hepta.audit.native-read-ci-evidence-export.v1"
SOURCE_DIR = "hia-native-read-ci-input/evidence"
OUTPUT_DIR = "hia-native-read-ci-upload"
FILE_CAP = 1 << 30
TOTAL_CAP = 8 << 30
FILE_COUNT_CAP = 200000
DENIED_NAMES = frozenset((".ssh", ".hia-private-ssh", ".git", "id_ed25519",
    "id_rsa", "id_ecdsa", "ssh_host_ed25519_key", "ssh_host_rsa_key"))
PRIVATE_MARKERS = (b"-----BEGIN OPENSSH PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN PRIVATE KEY-----", b"-----BEGIN ENCRYPTED PRIVATE KEY-----")

def need(value, message):
    if not value:
        raise ValueError(message)

def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
        value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def absolute(value):
    need(type(value) is str and value and not any(c in value for c in "\0\r\n"),
        "canonical absolute path text required")
    path = Path(value)
    need(path.is_absolute() and str(path) == os.path.normpath(value),
        "canonical absolute path required")
    for parent in (*reversed(path.parents), path):
        need(not parent.is_symlink(), "path or ancestor is a symlink")
    return path

def disjoint(source, output):
    need(not source.is_relative_to(output) and not output.is_relative_to(source),
        "original evidence and export must be disjoint")

def close_fd(fd, primary):
    try:
        os.close(fd)
    except BaseException as error:
        if primary is None:
            raise
        primary.add_note("close original descriptor: " + repr(error))

def original_inventory(source, source_owner):
    """Capture all directory entries and physical identities without following links."""
    source = absolute(str(source))
    directories = {}
    files = {}
    total = 0
    def visit(path, depth):
        nonlocal total
        need(depth <= 32, "evidence directory depth bound")
        current = path.lstat()
        need(stat.S_ISDIR(current.st_mode) and current.st_uid == source_owner
            and not stat.S_IMODE(current.st_mode) & 0o7022,
            "original evidence directory owner/mode differs")
        with os.scandir(path) as entries:
            names = sorted(entry.name for entry in entries)
        need(not (set(names) & DENIED_NAMES), "private account or Git material is not exportable")
        directories[str(path)] = (stamp(current), names)
        for name in names:
            child = path / name
            info = child.lstat()
            need(not stat.S_ISLNK(info.st_mode), "evidence symlink refused")
            if stat.S_ISDIR(info.st_mode):
                visit(child, depth + 1)
            else:
                need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid == source_owner
                    and not stat.S_IMODE(info.st_mode) & 0o7022,
                    "bounded original singleton file required")
                need(0 <= info.st_size <= FILE_CAP, "original file byte bound")
                total += info.st_size
                need(total <= TOTAL_CAP and len(files) < FILE_COUNT_CAP,
                    "complete original evidence bounds")
                files[str(child)] = stamp(info)
        need(stamp(path.lstat()) == stamp(current), "directory changed during inventory")
    visit(source, 0)
    return directories, files, total

def read_original(path, physical):
    path = absolute(str(path))
    need(stamp(path.lstat()) == physical, "original changed before open")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    primary = None
    try:
        need(stamp(os.fstat(fd)) == physical, "original descriptor identity differs")
        pieces = []
        remaining = physical[6]
        while remaining:
            piece = os.read(fd, min(1 << 20, remaining))
            need(piece, "short original evidence")
            pieces.append(piece)
            remaining -= len(piece)
        need(not os.read(fd, 1) and stamp(os.fstat(fd)) == physical
            and stamp(path.lstat()) == physical, "original changed during capture")
        return b"".join(pieces)
    except BaseException as error:
        primary = error
        raise
    finally:
        close_fd(fd, primary)

def create_retained(path, raw, uid, gid):
    """Only a newly created copy receives uploader ownership."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    primary = None
    try:
        first = os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and first.st_nlink == 1
            and first.st_uid == os.geteuid(), "new retained file identity")
        at = 0
        while at < len(raw):
            written = os.write(fd, raw[at:])
            need(written > 0, "short retained evidence write")
            at += written
        os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o400)
        os.fsync(fd)
        after = os.fstat(fd)
        need(after.st_uid == uid and after.st_gid == gid
            and stat.S_IMODE(after.st_mode) == 0o400
            and after.st_nlink == 1 and after.st_size == len(raw)
            and after.st_dev == first.st_dev and after.st_ino == first.st_ino,
            "retained uploader ownership differs")
        physical = stamp(after)
    except BaseException as error:
        primary = error
        raise
    finally:
        close_fd(fd, primary)
    need(read_original(path, physical) == raw, "new retained bytes differ")
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw),
        "physical": list(physical)}

def copy_regular(source, target, physical, uid, gid):
    raw = read_original(source, physical)
    need(not any(marker in raw for marker in PRIVATE_MARKERS),
        "private key material must not enter artifact evidence")
    retained = create_retained(target, raw, uid, gid)
    need(read_original(source, physical) == raw, "original changed while copying")
    return {"original": {"path": str(source), "bytes": len(raw), "sha256": sha(raw),
        "physical": list(physical)}, "retained": retained}

def finish_directory(path, uid, gid, mode=0o500):
    first = path.lstat()
    need(stat.S_ISDIR(first.st_mode) and first.st_uid in (os.geteuid(), uid)
        and mode in (0o500, 0o700), "new retained directory owner differs")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    primary = None
    try:
        need(stamp(os.fstat(fd)) == stamp(first), "new retained directory replaced")
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
        after = os.fstat(fd)
        need(after.st_dev == first.st_dev and after.st_ino == first.st_ino
            and after.st_uid == uid and after.st_gid == gid
            and stat.S_IMODE(after.st_mode) == mode
            and stamp(path.lstat()) == stamp(after), "uploader directory access differs")
    except BaseException as error:
        primary = error
        raise
    finally:
        close_fd(fd, primary)

def original_closure(source, source_owner, expected, rows, immutable_inputs):
    result = {"original_inventory_unchanged": False,
        "copied_original_bytes_unchanged": False,
        "immutable_inputs_unchanged": False, "errors": []}
    try:
        need(original_inventory(source, source_owner) == expected,
            "complete original member inventory or physical identities changed")
        result["original_inventory_unchanged"] = True
    except BaseException as error:
        result["errors"].append({"where": "original inventory", "error": repr(error)})
    try:
        for row in rows:
            original = row["original"]
            need(sha(read_original(original["path"], tuple(original["physical"]))) == original["sha256"],
                "complete original evidence bytes changed")
        result["copied_original_bytes_unchanged"] = True
    except BaseException as error:
        result["errors"].append({"where": "copied original bytes", "error": repr(error)})
    try:
        for row in immutable_inputs:
            need(sha(read_original(row["path"], tuple(row["physical"]))) == row["sha256"],
                "immutable exporter input changed")
        result["immutable_inputs_unchanged"] = True
    except BaseException as error:
        result["errors"].append({"where": "immutable inputs", "error": repr(error)})
    return result

def atomic_final(path, raw, uid, gid):
    """The final rename publishes success after every validation has completed.

    The temporary file is outside the directory selected for artifact upload.
    No fallible validation or ownership change follows the successful rename.
    """
    need(not path.exists() and not path.is_symlink(), "final export record already exists")
    fd, temporary = tempfile.mkstemp(prefix=".hia-evidence-export-", suffix=".pending",
        dir=path.parent.parent)
    temporary = Path(temporary)
    primary = None
    moved = False
    try:
        try:
            at = 0
            while at < len(raw):
                written = os.write(fd, raw[at:])
                need(written > 0, "short final export write")
                at += written
            os.fchown(fd, uid, gid)
            os.fchmod(fd, 0o400)
            os.fsync(fd)
            physical = stamp(os.fstat(fd))
            need(physical[3] == 1 and physical[4:6] == (uid, gid)
                and stat.S_IMODE(physical[2]) == 0o400 and physical[6] == len(raw),
                "final export file identity")
        except BaseException as error:
            primary = error
            raise
        finally:
            close_fd(fd, primary)
        need(read_original(temporary, physical) == raw, "final export staged bytes differ")
        need(not path.exists() and not path.is_symlink(), "final export destination changed")
        os.rename(temporary, path)
        moved = True
        return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}
    except BaseException as error:
        primary = error
        raise
    finally:
        if not moved:
            try:
                temporary.unlink()
            except BaseException as error:
                if primary is None:
                    raise
                primary.add_note("remove unpublished export record: " + repr(error))

def retain_failure(output, target_directories, uid, gid, primary, closure, rows):
    """Retain a failed or incomplete copy without changing any original inode."""
    secondary = []
    for path in sorted(target_directories, key=lambda p: len(p.parts), reverse=True):
        try:
            finish_directory(path, uid, gid, 0o700 if path == output else 0o500)
        except BaseException as error:
            secondary.append({"where": str(path), "error": repr(error)})
            primary.add_note("failed export new-directory access: " + repr(error))
    report = {"schema": SCHEMA + ".failure", "status": "FAIL",
        "primary": {"type": type(primary).__name__, "message": str(primary)},
        "source_closure": closure, "new_copy_access_errors": secondary,
        "copied_files": rows, "original_inodes_chowned": False,
        "product_qualification_granted": False, "native_execution_started": False,
        "final_success_record_published": False}
    raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    try:
        create_retained(output / "FAILURE.json", raw, uid, gid)
    except BaseException as error:
        primary.add_note("retain export failure record: " + repr(error))

def export_tree(source, output, uid, gid, source_owner, provenance, immutable_inputs=()):
    source = absolute(str(source))
    output = absolute(str(output))
    disjoint(source, output)
    need(type(uid) is int and type(gid) is int and uid > 0 and gid > 0,
        "explicit unprivileged artifact uploader required")
    need(not output.exists() and output.parent.is_dir(), "fresh export destination required")
    directories, files, total = original_inventory(source, source_owner)
    need(files, "no original evidence files")
    expected = (directories, files, total)
    for row in immutable_inputs:
        need(sha(read_original(row["path"], tuple(row["physical"]))) == row["sha256"],
            "immutable exporter input changed before copy")
    target_directories = []
    rows = []
    primary = None
    closure = None
    output_created = False
    try:
        output.mkdir(mode=0o700)
        output_created = True
        target_directories.append(output)
        target_root = output / "evidence"
        target_root.mkdir(mode=0o700)
        target_directories.append(target_root)
        for old in sorted(directories, key=lambda p: (len(Path(p).parts), p)):
            if Path(old) == source:
                continue
            target = target_root / Path(old).relative_to(source)
            target.mkdir(mode=0o700)
            target_directories.append(target)
        for old, physical in sorted(files.items()):
            path = Path(old)
            rows.append(copy_regular(path, target_root / path.relative_to(source), physical, uid, gid))
        for path in sorted(target_directories, key=lambda p: len(p.parts), reverse=True):
            finish_directory(path, uid, gid, 0o700 if path == output else 0o500)
        for row in (value["retained"] for value in rows):
            need(sha(read_original(row["path"], tuple(row["physical"]))) == row["sha256"],
                "retained export changed before publication")
    except BaseException as error:
        primary = error
    finally:
        closure = original_closure(source, source_owner, expected, rows, immutable_inputs)
        if closure["errors"]:
            error = ValueError("original export closure failed: " + repr(closure["errors"]))
            if primary is None:
                primary = error
            else:
                primary.add_note(str(error))
    if primary is not None:
        if output_created:
            retain_failure(output, target_directories, uid, gid, primary, closure, rows)
        raise primary
    report = {"schema": SCHEMA, "status": "PASS", "source": str(source),
        "output": str(output), "source_owner": source_owner,
        "uploader": {"uid": uid, "gid": gid}, "provenance": provenance,
        "files": rows, "file_count": len(rows), "file_bytes": total,
        "source_directories": {key: {"physical": list(value[0]), "members": value[1]}
            for key, value in sorted(directories.items())},
        "source_closure": closure,
        "all_original_bytes_and_physical_identities_unchanged": True,
        "original_inodes_chowned": False, "original_paths_rewritten": False,
        "private_account_keys_included": False, "new_copies_owner_readable": True,
        "new_export_root_mode": "0700", "new_evidence_directories_mode": "0500",
        "new_evidence_files_mode": "0400",
        "native_execution_started": False, "system_manager_commands": 0,
        "product_qualification_granted": False,
        "scope": "retention-only; a stable capture does not establish process termination or product qualification"}
    encoded = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    try:
        return atomic_final(output / "EXPORT.json", encoded, uid, gid)
    except BaseException as error:
        final_closure = original_closure(source, source_owner, expected, rows, immutable_inputs)
        retain_failure(output, target_directories, uid, gid, error, final_closure, rows)
        raise

def admit(args, environ):
    need(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
        and sys.platform == "linux" and os.uname().machine == "x86_64"
        and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
        "isolated explicit CI root exporter required")
    expected = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_REPOSITORY": "TrillionniumFoundation/hepta-runtime"}
    need(all(environ.get(k) == v for k, v in expected.items()), "actual hosted workflow required")
    uid, gid = environ.get("SUDO_UID", ""), environ.get("SUDO_GID", "")
    need(re.fullmatch("[1-9][0-9]*", uid) is not None
        and re.fullmatch("[1-9][0-9]*", gid) is not None, "original runner numeric identity")
    account = pwd.getpwuid(int(uid))
    need(account.pw_name == environ.get("SUDO_USER") == "runner"
        and account.pw_gid == int(gid), "original artifact uploader differs")
    run, attempt = environ.get("GITHUB_RUN_ID", ""), environ.get("GITHUB_RUN_ATTEMPT", "")
    need(re.fullmatch("[1-9][0-9]*", run) is not None
        and re.fullmatch("[1-9][0-9]*", attempt) is not None
        and args.token == run + "-" + attempt, "original workflow attempt differs")
    commit = environ.get("GITHUB_SHA", "")
    need(re.fullmatch("[0-9a-f]{40}", commit) is not None, "actual harness commit required")
    temporary = absolute(environ.get("RUNNER_TEMP"))
    source, output = absolute(args.source), absolute(args.output)
    need(temporary.is_dir() and source == temporary / SOURCE_DIR
        and output == temporary / OUTPUT_DIR, "only the selected CI evidence is exportable")
    source_mode = source.lstat()
    need(stat.S_ISDIR(source_mode.st_mode) and source_mode.st_uid == source_mode.st_gid == 0,
        "original root-created fixture evidence required")
    return int(uid), int(gid), {"repository": expected["GITHUB_REPOSITORY"],
        "run_id": run, "run_attempt": attempt, "harness_commit": commit}

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("source", "output", "token"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    uid, gid, provenance = admit(args, os.environ)
    entry = absolute(str(Path(__file__).absolute()))
    original = entry.lstat()
    need(stat.S_ISREG(original.st_mode) and original.st_nlink == 1, "exporter source singleton")
    raw = read_original(entry, stamp(original))
    provenance["exporter"] = {"path": str(entry), "bytes": len(raw), "sha256": sha(raw)}
    os.umask(0o077)
    guard = {**provenance["exporter"], "physical": list(stamp(original))}
    result = export_tree(args.source, args.output, uid, gid, 0, provenance, (guard,))
    print(json.dumps({"status": "PASS", "export": result, "product_qualification_granted": False},
        sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
