"""Author and build the bounded HIA checkpoint-window candidate. No checkpoint I/O."""
from __future__ import annotations

import time
START = time.monotonic()
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import sys

CLOSURE_SHA = "ddd39020ffde45d626e6ef19dfe0daf1c442c25bafccf15a7562486b15efcd15"
PSEUDO_SHA = "dcc4be5f6ee02e97e0c83b56512c0377a7bd4cace376edcc01597ac0079b8bed"
SUPPORT_SHA = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
HELPER_SHA = "fc8624cc760735a0fdaea46fb5c7434c09cc1fe96d8b218d510a3858fe3305bc"
HEAD = "0e494f6ef72109fd58cd4db07af5b072f92d1dfe"
TREE = "9344da92d89c1984c3c6e264c0306f8326bc56b2"

def need(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def unique(raw):
    def pairs(items):
        value = {}
        for name, item in items:
            need(name not in value, "duplicate JSON key")
            value[name] = item
        return value
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=lambda _v: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)

def read(path, expected=None, maximum=128 << 20):
    p = Path(path)
    need(p.is_absolute() and p.resolve(strict=True) == p, "canonical absolute input required")
    fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= maximum, "input bound/type differs")
        pieces, remaining = [], before.st_size
        while remaining:
            part = os.read(fd, min(65536, remaining))
            need(bool(part), "short input")
            pieces.append(part)
            remaining -= len(part)
        need(os.read(fd, 1) == b"", "trailing input")
        raw = b"".join(pieces)
        need(identity(before) == identity(os.fstat(fd)) == identity(os.stat(p, follow_symlinks=False)),
             "input identity changed")
        if expected is not None:
            need(pin(raw)["sha256"] == expected, "input complete SHA256 differs")
        return raw
    finally:
        os.close(fd)

def source_tree(root, manifest):
    need(manifest["schema"] == "hepta.wsp.hia-window-source-closure.v72"
         and manifest["commit"] == HEAD and manifest["tree"] == TREE,
         "source closure identity differs")
    rows = manifest["files"]
    need(len(rows) == 306, "complete 306-file closure required")
    seen, observed = set(), []
    for row in rows:
        name = row["path"]
        part = Path(name)
        need(not part.is_absolute() and all(p not in ("", ".", "..") for p in part.parts)
             and name not in seen and row["mode"] == "100644", "invalid source row")
        seen.add(name)
        raw = read(root / name, row["sha256"], maximum=8 << 20)
        need(len(raw) == row["bytes"] and
             hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["git_blob"],
             "source Git/extent pin differs")
        observed.append({"path": name, **pin(raw)})
    actual = set()
    for directory, children, files in os.walk(root, followlinks=False):
        need(all(not (Path(directory) / item).is_symlink() for item in children),
             "source directory symlink")
        actual.update(str((Path(directory) / name).relative_to(root)) for name in files)
    need(actual == seen, "untracked source or bytecode is forbidden")
    return observed

def save(directory, name, value):
    raw = value if type(value) is bytes else (json.dumps(value, sort_keys=True, indent=2,
                allow_nan=False) + "\n").encode()
    need(Path(name).name == name and len(raw) <= 16 << 20, "bounded flat output required")
    with (directory / name).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"path": name, **pin(raw)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--closure", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--pseudo", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (119, 120))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, 175 - (time.monotonic() - START)))
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "-I -S -B required")
    need(not any(name.startswith("HEPTA_HIA_") for name in os.environ), "unbound HIA selection")
    need(not any(os.environ.get(name) for name in
         ("PYTHONPATH", "PYTHONHOME", "LD_PRELOAD", "LD_LIBRARY_PATH")), "unbound loader selection")
    need(re.fullmatch("[0-9a-f]{64}", args.profile_sha256), "profile pin required")
    closure = unique(read(args.closure, CLOSURE_SHA))
    root = args.hepta.resolve(strict=True)
    runtime = args.runtime.resolve(strict=True)
    before = source_tree(root, closure)
    profile = unique(read(args.profile, args.profile_sha256))
    need(profile.get("ready") is True and list(sys.version_info[:3]) == profile["python_version"],
         "actual qualified interpreter profile differs")
    binaries = profile["binary_pins"]
    need(set(binaries) == {"python", "linker", "libc", "dynamic_loader", "libffi"},
         "qualified host binary roles differ")
    for row in binaries.values():
        raw = read(Path(row["path"]), row["sha256"])
        need(len(raw) == row["bytes"] and raw[:4] == b"\x7fELF", "qualified host binary differs")
    need(Path(sys.executable).resolve() == Path(binaries["python"]["path"]), "interpreter differs")
    support_path = runtime / "hia/authoring/public_extract/source_support.py"
    helper_path = runtime / "hia/native/binary_call_plan.hepta"
    support = read(support_path, SUPPORT_SHA)
    helper = read(helper_path, HELPER_SHA)
    pseudo = read(args.pseudo, PSEUDO_SHA)
    out = args.output
    need(out.is_absolute() and out.parent.resolve(strict=True) == out.parent
         and not out.exists() and not out.is_symlink()
         and not out.is_relative_to(root) and not out.is_relative_to(runtime), "fresh isolated output required")
    out.mkdir(mode=0o700)
    namespace = {"__name__": "wsp_pinned_source_support", "__file__": str(support_path)}
    exec(compile(support, str(support_path), "exec"), namespace)
    api = namespace["tools"](root)
    constants = {
        "REQUEST": int.from_bytes(b"HCWPA002", "little"),
        "RESPONSE": int.from_bytes(b"HCWPR002", "little"),
        "SHORT": 0xfffffffe, "INVALID": 0xffffffff, "NONE": 0xffffffffffffffff,
    }
    source, names, author = namespace["compile_new"](
        api, helper, {"load": "f1", "put": "f3"}, pseudo.decode(),
        constants, "weight_cohort_window_apply_f64_v84")
    need(names["entry"] == "f0", "fixed exported entry differs")
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    checked = assemble_program(source)
    save(out, "window.hepta", source)
    save(out, "window.core.json", checked.canonical_bytes)
    save(out, "AUTHORING.json", author)
    image = emit_program_machine(checked, foreign_buffer_exports=(("f0", 1 << 20),))
    need(image.foreign_buffer_exports == (("f0", 1 << 20),) and "f0" in image.exports
         and image.machine_plan_sha256 is None, "emitted byte ABI differs")
    save(out, "window.o", image.object_bytes)
    commands = []
    compiled = compile_program_machine(image, program=checked, output=out / "window.so",
        kind="shared", linker=binaries["linker"]["path"], command_log=commands,
        parent_death_guard=True, timeout_seconds=20)
    final = read(out / "window.so", compiled["artifact_sha256"], maximum=8 << 20)
    need(compiled["toolchain"]["sha256"] == binaries["linker"]["sha256"]
         and compiled["toolchain"]["version"] == profile["linker_version"],
         "actual linker differs from qualification")
    binding = {
        "abi": "hepta.weight.hia-window-transform.v2",
        "source_sha256": pin(source)["sha256"], "core_sha256": checked.sha256,
        "compiler_sha256": image.implementation_sha256,
        "object_sha256": pin(image.object_bytes)["sha256"],
        "image_sha256": pin(final)["sha256"],
    }
    manifest = {
        "schema": "hepta.weight.hia-window-qualification-image.v2",
        "image_path": str(out / "window.so"), "entry": "f0",
        "foreign_extent": 1 << 20, "binding": binding,
    }
    save(out, "manifest.json", manifest)
    save(out, "COMPILATION.json", compiled)
    save(out, "LINKER_COMMANDS.json", commands)
    after = source_tree(root, closure)
    need(after == before and read(support_path, SUPPORT_SHA) == support
         and read(helper_path, HELPER_SHA) == helper and read(args.pseudo, PSEUDO_SHA) == pseudo,
         "authoring dependencies changed")
    for row in binaries.values():
        read(Path(row["path"]), row["sha256"])
    save(out, "SOURCE_BEFORE.json", before)
    save(out, "SOURCE_AFTER.json", after)
    result = {
        "schema": "hepta.weight.hia-window-build-result.v84",
        "status": "NATIVE_CANDIDATE_BUILT_UNQUALIFIED", "binding": binding,
        "source_files_verified": len(before), "source_import_and_authoring_executed": True,
        "native_entry_calls": 0, "SMT_queries": 0, "checkpoint_reads": 0,
        "checkpoint_edits": 0, "production_selected": False,
        "safe_core_wordpair_proof_transferred": False,
        "allowed_word_bytes": [8], "prior_v1_qualification_transferred": False,
        "wall_seconds_since_entry": time.monotonic() - START,
        "self_CPU_seconds": resource.getrusage(resource.RUSAGE_SELF).ru_utime +
                            resource.getrusage(resource.RUSAGE_SELF).ru_stime,
        "child_and_wrapper_cost_not_complete": True,
    }
    save(out, "RESULT.json", result)
    rows = []
    for path in sorted(out.iterdir()):
        need(path.is_file() and not path.is_symlink(), "unexpected build output")
        rows.append({"path": path.name, **pin(read(path))})
    save(out, "OUTPUT_MANIFEST.json", {"schema": "hepta.weight.hia-window-build-output.v84", "files": rows})
    print(json.dumps(result, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
