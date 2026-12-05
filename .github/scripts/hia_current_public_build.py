# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind and transport current public build inputs; original owners qualify them.

This driver does not implement cold or module compilation. It calls the existing
source check and CurrentServiceCompiler reader, and carries every ordinary cold
file and directory with its original relative path and mode between two jobs.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time

SCHEMA = "hepta.runtime.current-public-cold-transport.v1"
MANIFEST = "cold-transport.json"
ARCHIVE = "cold.tar"
LINKER_MANIFEST = "linker-profile.json"
LINKER_SCHEMA = "hepta.runtime.current-public-linker.v1"
SYSTEM_LINKER = Path("/usr/bin/ld")
SYSTEM_ASSEMBLER = Path("/usr/bin/as")
PROFILE = "native/public_hia_service_compiler.json"
CI_INPUTS = (
    ".github/scripts/hia_current_public_build.py", ".github/workflows/hia-current-public-build.yml",
    "scripts/test_runtime_ci_contract.py", ".agents/release.md",
)


def require(value, message):
    if not value:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate transport field")
            result[key] = value
        return result
    def constant(value):
        raise ValueError("non-JSON transport number: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def ordinary(path):
    path = Path(path).absolute()
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1, "ordinary single-link file required: " + str(path))
    return info


def file_pin(path):
    before = ordinary(path)
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for raw in iter(lambda: stream.read(1 << 20), b""):
            digest.update(raw)
    after = ordinary(path)
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_nlink", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, field) == getattr(after, field) for field in fields),
            "transport input changed during read")
    return {"bytes": before.st_size, "sha256": digest.hexdigest()}


def directory(path, *, fresh=False):
    path = Path(path).absolute()
    require(path.parent.resolve(strict=True) == path.parent and not path.is_symlink(),
            "directory crosses a symbolic link")
    if fresh:
        require(not path.exists(), "output directory must be fresh")
    else:
        require(stat.S_ISDIR(path.lstat().st_mode), "directory required")
    return path


def relative(name):
    require(type(name) is str and name and "\0" not in name, "invalid relative member")
    path = PurePosixPath(name)
    require(path.parts and not path.is_absolute() and path.as_posix() == name
            and all(part not in (".", "..") for part in path.parts), "noncanonical relative member")
    return path


def snapshot(source):
    source = directory(source)
    require(stat.S_IMODE(source.stat().st_mode) <= 0o777, "unsupported root permission bits")
    files, directories = {}, {}
    for parent, names, members in os.walk(source, followlinks=False):
        for name in sorted(names + members):
            path = Path(parent) / name
            rel = path.relative_to(source).as_posix()
            relative(rel)
            info = path.lstat()
            mode = stat.S_IMODE(info.st_mode)
            require(0 <= mode <= 0o777, "unsupported special permission bits")
            if stat.S_ISDIR(info.st_mode):
                directories[rel] = mode
            else:
                require(stat.S_ISREG(info.st_mode), "link or special cold member refused: " + rel)
                files[rel] = {"mode": mode, **file_pin(path)}
    return {"root_mode": stat.S_IMODE(source.stat().st_mode), "files": files, "directories": directories}


def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0"), timeout=30).decode().strip()


def committed_file(runtime, expected, name):
    """Read actual bytes against the selected tree, including index-hidden edits."""
    path = runtime / name
    ordinary(path)
    raw = path.read_bytes()
    physical = file_pin(path)
    require(physical == {"bytes": len(raw), "sha256": sha(raw)}, "Git input changed during read")
    row = git(runtime, "ls-tree", "-z", expected, "--", name)
    require(row.endswith("\0") and row.count("\0") == 1, "selected tree lacks one ordinary input: " + name)
    metadata, actual = row[:-1].split("\t")
    mode, kind, blob = metadata.split()
    require(actual == name and kind == "blob" and mode in ("100644", "100755")
            and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob
            and bool(path.stat().st_mode & 0o111) == (mode == "100755"),
            "physical Runtime input differs from the selected Git tree: " + name)
    return {**physical, "git_blob": blob, "git_mode": mode}


def runtime_identity(runtime, expected):
    runtime = directory(runtime)
    require(re.fullmatch(r"[0-9a-f]{40}", expected) is not None, "exact Runtime commit required")
    require(git(runtime, "rev-parse", "HEAD") == expected, "Runtime checkout is not the selected commit")
    require(not git(runtime, "status", "--porcelain=v1", "--untracked-files=no"), "Runtime checkout changed")
    committed = {name: committed_file(runtime, expected, name) for name in (
        *CI_INPUTS, "native/runtime_mcp_sources.json", PROFILE, "scripts/public_nine_build.py",
        "scripts/hia_native_build.py", "scripts/public_hia_service_compiler.py")}
    sys.path.insert(0, str(runtime / "scripts"))
    spec = importlib.util.spec_from_file_location("current_public_source", runtime / "scripts/public_nine_build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    checked = module.source_check(runtime)
    from hia_native_build import HEPTA_COMMIT, HEPTA_TREE
    profile = decode((runtime / PROFILE).read_bytes())
    for key in ("source_commit", "source_tree"):
        require(re.fullmatch(r"[0-9a-f]{40}", profile[key]) is not None, "service identity is not a full Git identity")
    return {"runtime_commit": expected, "runtime_tree": git(runtime, "rev-parse", "HEAD^{tree}"),
        "committed_inputs": committed,
        "native_source_binding": file_pin(runtime / "native/runtime_mcp_sources.json"),
        "source_check_sha256": sha(canonical(checked)), "source_count": len(checked["files"]),
        "service_profile": file_pin(runtime / PROFILE), "service_commit": profile["source_commit"],
        "service_tree": profile["source_tree"], "legacy_commit": HEPTA_COMMIT, "legacy_tree": HEPTA_TREE}


def verify_service(runtime, service, cold, area):
    area = directory(area, fresh=True)
    area.mkdir(mode=0o700)
    # Isolation also keeps the legacy d3e compiler out of the current reader's imports.
    code = """import importlib.util, json, sys
from pathlib import Path
runtime, source, cold, area = map(Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location('current_service_reader', runtime/'scripts/public_hia_service_compiler.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
reader = module.CurrentServiceCompiler(runtime, source, cold, area)
reader._recheck()
print(json.dumps(reader.identity, sort_keys=True))
"""
    with (area / "reader.stdout").open("xb") as stdout, (area / "reader.stderr").open("xb") as stderr:
        result = subprocess.run([sys.executable, "-I", "-B", "-c", code,
            str(runtime), str(service), str(cold), str(area)], stdout=stdout, stderr=stderr, check=False)
    require(result.returncode == 0, "original CurrentServiceCompiler refused: "
            + (area / "reader.stderr").read_text(errors="replace")[-16384:])
    require((area / "reader.stderr").stat().st_size == 0, "original compiler reader returned stderr")
    return decode((area / "reader.stdout").read_bytes())


def write_json(path, value):
    with Path(path).open("xb") as stream:
        stream.write(canonical(value))


def pack(runtime, expected, service, source, output, invocation):
    require(re.fullmatch(r"[0-9]+-[0-9]+", invocation) is not None, "workflow run and attempt required")
    source, output = directory(source), directory(output, fresh=True)
    identity = runtime_identity(runtime, expected)
    verify_service(runtime, service, source / "cold.json", source / "compiler-admission")
    captured = snapshot(source)
    output.mkdir(mode=0o700)
    archive = output / ARCHIVE
    with tarfile.open(archive, "x:", format=tarfile.PAX_FORMAT) as writer:
        for name, mode in sorted(captured["directories"].items()):
            row = tarfile.TarInfo(name)
            row.type, row.mode, row.mtime = tarfile.DIRTYPE, mode, 0
            writer.addfile(row)
        for name, pin in sorted(captured["files"].items()):
            row = tarfile.TarInfo(name)
            row.mode, row.size, row.mtime = pin["mode"], pin["bytes"], 0
            with (source / name).open("rb") as stream:
                writer.addfile(row, stream)
    require(snapshot(source) == captured, "cold tree changed during complete transport")
    require(runtime_identity(runtime, expected) == identity, "Runtime source changed during transport")
    document = {"schema": SCHEMA, "invocation": invocation, "identity": identity,
        "source_root": str(source), "source": captured, "archive": file_pin(archive),
        "source_members_excluded": [], "qualification_granted_by_transport": False}
    write_json(output / MANIFEST, document)
    return sha((output / MANIFEST).read_bytes())


def restore(runtime, expected, service, artifact, output, invocation, expected_transport, admission):
    artifact, output = directory(artifact), directory(output, fresh=True)
    require({path.name for path in artifact.iterdir()} == {MANIFEST, ARCHIVE},
            "complete transport contains extra or missing files")
    require(re.fullmatch(r"[0-9a-f]{64}", expected_transport) is not None, "exact transport digest required")
    manifest_path = artifact / MANIFEST
    ordinary(manifest_path)
    raw = manifest_path.read_bytes()
    require(sha(raw) == expected_transport, "transport manifest differs from this run's job output")
    document = decode(raw)
    require(set(document) == {"schema", "invocation", "identity", "source_root", "source", "archive",
            "source_members_excluded", "qualification_granted_by_transport"}
            and document["schema"] == SCHEMA and document["invocation"] == invocation
            and document["source_root"] == str(output) and document["source_members_excluded"] == []
            and document["qualification_granted_by_transport"] is False, "transport source, run or scope differs")
    identity = runtime_identity(runtime, expected)
    require(document["identity"] == identity, "transport Runtime or compiler profile differs")
    captured = document["source"]
    require(set(captured) == {"root_mode", "files", "directories"}, "cold inventory fields differ")
    files, directories = captured["files"], captured["directories"]
    require(type(files) is dict and type(directories) is dict and not set(files) & set(directories),
            "cold inventory repeats a path")
    require(type(captured["root_mode"]) is int and 0 <= captured["root_mode"] <= 0o777,
            "invalid original root mode")
    for mode in directories.values():
        require(type(mode) is int and 0 <= mode <= 0o777, "invalid original directory mode")
    for pin in files.values():
        require(type(pin) is dict and set(pin) == {"mode", "bytes", "sha256"}
                and type(pin["mode"]) is int and 0 <= pin["mode"] <= 0o777
                and type(pin["bytes"]) is int and pin["bytes"] >= 0
                and type(pin["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]) is not None,
                "invalid original file identity")
    for name in set(files) | set(directories):
        parent = relative(name).parent.as_posix()
        require(parent == "." or parent in directories, "cold member lacks its declared parent")
    archive = artifact / ARCHIVE
    require(file_pin(archive) == document["archive"], "complete cold archive differs")
    with tarfile.open(archive, "r:") as reader:
        members = reader.getmembers()
        names = [member.name for member in members]
        require(len(names) == len(set(names)) and set(names) == set(files) | set(directories),
                "duplicate, extra or missing cold archive member")
        for member in members:
            relative(member.name)
            require(not member.linkname and not member.pax_headers.get("linkpath"), "cold archive link refused")
            require(set(member.pax_headers) <= {"path", "size"}, "unknown cold archive extension")
            if member.name in directories:
                require(member.type == tarfile.DIRTYPE and member.size == 0 and member.mode == directories[member.name],
                        "cold directory type or mode differs")
            else:
                pin = files[member.name]
                require(set(pin) == {"mode", "bytes", "sha256"} and member.type == tarfile.REGTYPE
                        and member.size == pin["bytes"] and member.mode == pin["mode"],
                        "cold file type, size or mode differs")
            require(type(member.mode) is int and 0 <= member.mode <= 0o777, "special archive mode refused")
        with archive.open("rb") as tail:
            tail.seek(reader.offset)
            padding = tail.read()
        required_size = ((reader.offset + 1024 + tarfile.RECORDSIZE - 1) // tarfile.RECORDSIZE) * tarfile.RECORDSIZE
        require(len(padding) >= 1024 and not any(padding) and archive.stat().st_size == required_size,
                "cold archive has extra or malformed trailing data")
        output.mkdir(mode=0o700)
        for name in sorted(directories, key=lambda value: (len(PurePosixPath(value).parts), value)):
            (output / name).mkdir(mode=0o700)
        for member in members:
            if not member.isfile():
                continue
            destination, digest, count = output / member.name, hashlib.sha256(), 0
            with reader.extractfile(member) as source, destination.open("xb") as target:
                for block in iter(lambda: source.read(1 << 20), b""):
                    target.write(block)
                    digest.update(block)
                    count += len(block)
            require({"bytes": count, "sha256": digest.hexdigest()} ==
                    {key: files[member.name][key] for key in ("bytes", "sha256")}, "cold file bytes differ")
            destination.chmod(member.mode)
        for name in sorted(directories, key=lambda value: len(PurePosixPath(value).parts), reverse=True):
            (output / name).chmod(directories[name])
        output.chmod(captured["root_mode"])
    require(snapshot(output) == captured, "complete restored cold tree differs")
    compiler = verify_service(runtime, service, output / "cold.json", admission)
    require(snapshot(output) == captured and file_pin(archive) == document["archive"]
            and file_pin(manifest_path) == {"bytes": len(raw), "sha256": sha(raw)}
            and runtime_identity(runtime, expected) == identity,
            "transport input changed at terminal original-reader boundary")
    return {"status": "RESTORED_AND_ORIGINAL_COMPILER_ADMITTED", "identity": identity,
        "compiler": compiler, "transport_sha256": expected_transport,
        "qualification_granted_by_transport": False}


def executable_identity(path):
    path = Path(path).absolute()
    resolved = path.resolve(strict=True)
    value = file_pin(resolved)
    require(resolved.read_bytes().startswith(b"\x7fELF") and os.access(resolved, os.X_OK),
            "native ELF tool required: " + str(path))
    result = subprocess.run([str(resolved), "--version"], capture_output=True, timeout=10, check=False)
    require(result.returncode == 0 and not result.stderr and result.stdout,
            "native tool version read failed: " + str(path))
    require(file_pin(resolved) == value and path.resolve(strict=True) == resolved,
            "native tool changed during version read")
    return {"launch_path": str(path), "resolved_path": str(resolved),
        "mode": stat.S_IMODE(resolved.stat().st_mode), "file": value,
        "version": result.stdout.decode().splitlines()[0],
        "version_output": {"bytes": len(result.stdout), "sha256": sha(result.stdout)}}


def linker_source(real):
    # The kernel's initial argv/envp are forwarded without a shell or a new owner.
    # Put the default before the original arguments: an explicit original hash
    # style (including the seed compiler's --hash-style=both) keeps precedence.
    code = '''.intel_syntax noprefix
.section .text
.global _start
_start:
    mov r8, rsp
    mov rcx, QWORD PTR [r8]
    cmp rcx, 1
    jb .Lfailed
    lea rdx, [r8+rcx*8+16]
    lea rax, [rcx*8+16]
    sub rsp, rax
    mov rsi, rsp
    lea rdi, [rip+.Lreal]
    mov QWORD PTR [rsi], rdi
    lea rax, [rip+.Lflag]
    mov QWORD PTR [rsi+8], rax
    mov r9, 1
.Lcopy:
    cmp r9, rcx
    jae .Lexecute
    mov rax, QWORD PTR [r8+r9*8+8]
    mov QWORD PTR [rsi+r9*8+8], rax
    inc r9
    jmp .Lcopy
.Lexecute:
    mov QWORD PTR [rsi+rcx*8+8], 0
    mov eax, 59
    syscall
.Lfailed:
    mov edi, 127
    mov eax, 60
    syscall
.section .rodata
.Lflag:
    .asciz "--hash-style=gnu"
.Lreal:
'''
    # Numeric bytes preserve spaces and every UTF-8 path byte without quoting.
    return (code + "    .byte " + ",".join(str(value) for value in os.fsencode(real) + b"\0")
            + '\n.section .note.GNU-stack,"",@progbits\n').encode()


def configure_linker(runtime, expected, output, invocation):
    require(re.fullmatch(r"[0-9]+-[0-9]+", invocation) is not None, "workflow run and attempt required")
    identity = runtime_identity(runtime, expected)
    output = directory(output, fresh=True)
    origin = executable_identity(SYSTEM_LINKER)
    assembler = executable_identity(SYSTEM_ASSEMBLER)
    require(origin["version"].startswith("GNU ld "), "original GNU linker required")
    output.mkdir(mode=0o700)
    inputs = output / "inputs"
    inputs.mkdir(mode=0o700)
    (inputs / "bin").mkdir(mode=0o700)
    (inputs / "real").mkdir(mode=0o700)
    real = inputs / "real" / Path(origin["resolved_path"]).name
    with real.open("xb") as stream:
        stream.write(Path(origin["resolved_path"]).read_bytes())
    real.chmod(0o555)
    require(file_pin(real) == origin["file"]
            and file_pin(Path(origin["resolved_path"])) == origin["file"],
            "linker bytes changed before the private executable was admitted")
    private = executable_identity(real)
    require(private["file"] == origin["file"] and private["version_output"] == origin["version_output"],
            "private complete linker differs or cannot use the original host loader")
    source = inputs / "ld-driver.S"
    source.write_bytes(linker_source(real))
    commands = [
        [assembler["resolved_path"], "--64", "-o", "ld-driver.o", "ld-driver.S"],
        [str(real), "-nostdlib", "--build-id=none", "-z", "noexecstack", "-e", "_start",
         "-o", "bin/ld", "ld-driver.o"],
    ]
    records = []
    for index, command in enumerate(commands):
        started = time.monotonic()
        result = subprocess.run(command, cwd=inputs, capture_output=True, timeout=90, check=False)
        for stream, raw in (("stdout", result.stdout), ("stderr", result.stderr)):
            (inputs / (str(index) + "." + stream)).write_bytes(raw)
        records.append({"argv": command, "returncode": result.returncode,
                        "seconds": time.monotonic() - started})
        require(result.returncode == 0 and not result.stderr, "native linker driver construction failed")
    for path in sorted(inputs.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        path.chmod(0o555 if path.is_dir() or path in (real, inputs / "bin/ld") else 0o444)
    inputs.chmod(0o555)
    driver = executable_identity(inputs / "bin/ld")
    require(driver["version_output"] == origin["version_output"], "linker driver does not execute the real GNU linker")
    require(executable_identity(SYSTEM_LINKER) == origin and executable_identity(SYSTEM_ASSEMBLER) == assembler
            and runtime_identity(runtime, expected) == identity, "linker source changed during configuration")
    document = {"schema": LINKER_SCHEMA, "identity": identity, "invocation": invocation,
        "profile_root": str(output), "default_arguments": ["--hash-style=gnu"],
        "original_arguments_preserved": True, "driver_environment_forwarded": True,
        "original_linker": origin, "private_linker": private, "driver": driver,
        "assembler": assembler, "construction": records, "inputs": snapshot(inputs),
        "qualification_granted_by_configuration": False}
    raw = canonical(document)
    with (output / LINKER_MANIFEST).open("xb") as stream:
        stream.write(raw)
    (output / LINKER_MANIFEST).chmod(0o444)
    output.chmod(0o555)
    verify_linker(runtime, expected, output, invocation, sha(raw))
    return sha(raw)


def verify_linker(runtime, expected, output, invocation, expected_profile):
    output = directory(output)
    require(type(expected_profile) is str and re.fullmatch(r"[0-9a-f]{64}", expected_profile),
            "complete linker profile digest required")
    require({path.name for path in output.iterdir()} == {"inputs", LINKER_MANIFEST}
            and stat.S_IMODE(output.stat().st_mode) == 0o555, "linker profile domain or mode differs")
    manifest = output / LINKER_MANIFEST
    raw = manifest.read_bytes()
    require(file_pin(manifest) == {"bytes": len(raw), "sha256": expected_profile}
            and stat.S_IMODE(manifest.stat().st_mode) == 0o444, "linker manifest differs from command input")
    document = decode(raw)
    require(set(document) == {"schema", "identity", "invocation", "profile_root", "default_arguments",
            "original_arguments_preserved", "driver_environment_forwarded", "original_linker",
            "private_linker", "driver", "assembler", "construction", "inputs",
            "qualification_granted_by_configuration"}, "linker profile fields differ")
    require(document["schema"] == LINKER_SCHEMA and document["profile_root"] == str(output)
            and document["invocation"] == invocation and document["identity"] == runtime_identity(runtime, expected)
            and document["default_arguments"] == ["--hash-style=gnu"]
            and document["original_arguments_preserved"] is True
            and document["driver_environment_forwarded"] is True
            and document["qualification_granted_by_configuration"] is False,
            "linker profile source, invocation or configuration differs")
    inputs = output / "inputs"
    require(snapshot(inputs) == document["inputs"], "complete private linker input changed")
    require(executable_identity(SYSTEM_LINKER) == document["original_linker"], "original system linker changed")
    real = inputs / "real" / Path(document["original_linker"]["resolved_path"]).name
    require(executable_identity(real) == document["private_linker"]
            and document["private_linker"]["file"] == document["original_linker"]["file"],
            "complete real linker bytes differ")
    driver = inputs / "bin/ld"
    require({path.name for path in driver.parent.iterdir()} == {"ld"}
            and executable_identity(driver) == document["driver"]
            and (inputs / "ld-driver.S").read_bytes() == linker_source(real),
            "native linker argument driver differs")
    require(snapshot(inputs) == document["inputs"]
            and file_pin(manifest) == {"bytes": len(raw), "sha256": expected_profile},
            "linker inputs changed during terminal readback")
    return document


def run_with_linker(runtime, expected, profile, invocation, digest, kind, legacy, bootstrap,
                    service, cold, output, receipt):
    runtime = directory(runtime)
    profile = directory(profile)
    checked = verify_linker(runtime, expected, profile, invocation, digest)
    legacy = directory(legacy)
    output = directory(output, fresh=True)
    if kind == "bootstrap":
        require(not any((bootstrap, service, cold)), "bootstrap command has unrelated graph arguments")
        command = [sys.executable, "-I", "-S", "-B", str(runtime / "scripts/hia_native_build.py"),
                   "--hepta", str(legacy), "--build-root", str(output)]
    else:
        require(kind == "graph" and bootstrap and service and cold, "complete original graph arguments required")
        command = [sys.executable, "-I", "-B", str(runtime / "scripts/hia_native_runtime_mcp_build.py"),
            "--source", str(runtime), "--hepta", str(legacy), "--bootstrap", str(directory(bootstrap)),
            "--service-hepta", str(directory(service)), "--service-cold", str(Path(cold).absolute()),
            "--output", str(output)]
    receipt = Path(receipt).absolute()
    require(receipt.parent.resolve(strict=True) == receipt.parent and not receipt.exists()
            and not receipt.is_symlink(), "fresh original command receipt required")
    environment = dict(os.environ)
    original_path = environment.get("PATH", "")
    environment["PATH"] = str(profile / "inputs/bin") + os.pathsep + original_path
    require(shutil.which("ld", path=environment["PATH"]) == str(profile / "inputs/bin/ld"),
            "private linker was not selected")
    record = {"command": command, "cwd": os.getcwd(), "linker_profile_sha256": digest,
        "effective_linker_default_arguments": checked["default_arguments"],
        "original_linker": checked["original_linker"], "private_linker": checked["private_linker"],
        "native_driver": checked["driver"], "environment_changes": {"PATH": environment["PATH"]},
        "only_environment_change": "PATH", "original_path": original_path,
        "returncode": None, "terminal_linker_readback": False, "qualification_granted_by_configuration": False}
    write_json(receipt.with_name(receipt.name + ".started"), record)
    started = time.monotonic()
    try:
        # All original inner deadlines and the unchanged workflow limit apply.
        result = subprocess.run(command, env=environment, check=False)
        record["returncode"] = result.returncode
    finally:
        record["seconds"] = time.monotonic() - started
        try:
            require(verify_linker(runtime, expected, profile, invocation, digest) == checked,
                    "linker configuration changed while the original command ran")
            record["terminal_linker_readback"] = True
        except Exception as error:
            record["terminal_error"] = {"type": type(error).__name__, "message": str(error)}
            raise
        finally:
            write_json(receipt, record)
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


def main():
    require(sys.flags.isolated and not sys.flags.optimize and sys.dont_write_bytecode,
            "current build transport requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("select", "pack", "restore", "linker", "with-linker"))
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--expected-runtime", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--service", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("--invocation")
    parser.add_argument("--transport-sha256")
    parser.add_argument("--admission", type=Path)
    parser.add_argument("--github-output", type=Path)
    parser.add_argument("--linker-sha256")
    parser.add_argument("--kind", choices=("bootstrap", "graph"))
    parser.add_argument("--legacy", type=Path)
    parser.add_argument("--bootstrap", type=Path)
    parser.add_argument("--cold", type=Path)
    parser.add_argument("--build-output", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    if args.action == "select":
        result = runtime_identity(args.runtime, args.expected_runtime)
        write_json(args.output, result)
        outputs = {key: result[key] for key in ("service_commit", "service_tree", "legacy_commit", "legacy_tree")}
    elif args.action == "pack":
        require(args.service and args.source and args.invocation, "complete cold producer arguments required")
        digest = pack(args.runtime, args.expected_runtime, args.service, args.source, args.output, args.invocation)
        result = outputs = {"transport_sha256": digest, "qualification_granted_by_transport": False}
    elif args.action == "restore":
        require(args.service and args.artifact and args.invocation and args.transport_sha256 and args.admission,
                "complete cold consumer arguments required")
        result = restore(args.runtime, args.expected_runtime, args.service, args.artifact, args.output,
            args.invocation, args.transport_sha256, args.admission)
        outputs = {}
    elif args.action == "linker":
        require(args.invocation, "linker configuration invocation required")
        digest = configure_linker(args.runtime, args.expected_runtime, args.output, args.invocation)
        result = outputs = {"linker_sha256": digest, "qualification_granted_by_configuration": False}
    else:
        require(args.invocation and args.linker_sha256 and args.kind and args.legacy
                and args.build_output and args.receipt, "complete original command configuration required")
        return run_with_linker(args.runtime, args.expected_runtime, args.output, args.invocation,
            args.linker_sha256, args.kind, args.legacy, args.bootstrap, args.service, args.cold,
            args.build_output, args.receipt)
    if args.github_output:
        with args.github_output.open("a") as stream:
            for key, value in outputs.items():
                if type(value) is str:
                    stream.write(key + "=" + value + "\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
