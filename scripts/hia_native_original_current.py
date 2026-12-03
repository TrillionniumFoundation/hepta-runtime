"""Run the unchanged original readers with the explicitly admitted current q.

The physical qualifier, original pipeline and comparison bodies are retained
whole. Only this new entry point selects their already bound current module
identities before the original imports happen. Direct old entry points keep
their original behavior, and every old argument, reader and deadline remains.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import types


ROOT = Path(__file__).absolute().parents[1]
SELF = "scripts/hia_native_original_current.py"
PREPARATION = {"path": ".github/scripts/hia_native_prepare.py", "bytes": 57999,
    "sha256": "386529ae8578858a57b10b74f2e75a8b52338ed2f05c065500afac6a822d5d3f",
    "git_blob": "715ad252483b51612305d061a29d38859f2538f1"}
READERS = {
    "compare_hia_runtime_rust": {
        "path": "scripts/compare_hia_runtime_rust.py", "bytes": 199224,
        "sha256": "c4fea83804820a9627d525e623dcd78216ddd1df329ff3fbe86037283b609386",
        "git_blob": "ece45fb8dc961397c394270e1f3328618e51f328"},
    "hia_native_rust_pipeline": {
        "path": "scripts/hia_native_rust_pipeline.py", "bytes": 51789,
        "sha256": "fd8077ee6406caaea16ee5be5b8275c54390500239db388d0b41b3bdb5635dbd",
        "git_blob": "2e719ae0470debd3d147e9dc86d70f8db5b4b046"},
}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def import_custody(source, coordinator):
    """Capture the current reachable source directories and refuse bytecode.

    The external complete source transport is the bootstrap authority. This
    fresh pathname walk covers both qualification and coordinator import roots;
    terminal calls repeat it, including names and every directory identity.
    """
    source, coordinator = Path(source).absolute(), Path(coordinator).absolute()
    require(coordinator.name == "scripts" and coordinator.parent.name == ".github",
            "current coordinator requires its ordinary import directory")
    projects = sorted({source, coordinator.parents[1]}, key=str)
    result = {}
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    def directory(path, descend):
        original = path.lstat()
        require(stat.S_ISDIR(original.st_mode) and path.resolve(strict=True) == path,
                "current import source directory is redirected")
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            require(stamp(os.fstat(descriptor)) == stamp(original),
                    "current import directory changed while opening")
            names = sorted(os.listdir(descriptor))
            require(not any(name == "__pycache__" or name.endswith(".pyc") for name in names),
                    "current import source contains bytecode cache")
            if descend:
                for name in names:
                    info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                    require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
                            "current import source contains redirected or special entry")
                    if stat.S_ISDIR(info.st_mode):
                        directory(path / name, True)
                        require(stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) == stamp(info),
                                "current import child directory changed during capture")
            require(sorted(os.listdir(descriptor)) == names
                and stamp(os.fstat(descriptor)) == stamp(original)
                and stamp(path.lstat()) == stamp(original),
                "current import directory changed during complete capture")
            result[str(path)] = {"physical": list(stamp(original)), "names": names}
        finally:
            os.close(descriptor)
    for project in projects:
        directory(project, False)
        directory(project / ".github", False)
        directory(project / "scripts", True)
        directory(project / ".github/scripts", True)
    return result


def bind_original_readers(source, pipeline, capture):
    """One fresh import boundary; existing reader modules are never replaced.

    The caller supplies its admitted pipeline and full no-follow reader. The
    production entry below additionally admits every file, including this
    entry, through the partition's immutable current whole-source relation.
    """
    source = Path(source).absolute()
    require(source.resolve(strict=True) == source
        and Path(pipeline.__file__).absolute() == source / "scripts/hia_native_pipeline.py"
        and pipeline._CURRENT_BUILD_SOURCE is not None
        and pipeline.q.ROOT == source, "current original reader needs the admitted current pipeline")
    q = pipeline.q
    descriptor = pipeline._CURRENT_BUILD_SOURCE.identity(q)
    captured = {name: capture(source, row["path"]) for name, row in READERS.items()}
    for name, row in READERS.items():
        require(pin(captured[name][0]) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                "complete original reader source differs: " + name)
        require(name not in sys.modules, "original reader was imported before current source selection: " + name)
    existing_pipeline = sys.modules.get("hia_native_pipeline")
    require(existing_pipeline is None or existing_pipeline is pipeline,
            "another pipeline module already owns the original reader import")
    physical = sys.modules.get("qualify_hia_runtime_native")
    require(physical is not None and (physical is q or (
        getattr(physical, "__file__", None) == str(source / "scripts/qualify_hia_runtime_native.py")
        and getattr(getattr(physical, "sources", None), "__code__", None) is not None
        and physical.sources.__code__.co_filename == str(source / "scripts/qualify_hia_runtime_native.py"))),
        "another qualifier module already owns the original reader import")
    sys.modules["hia_native_pipeline"] = pipeline
    sys.modules["qualify_hia_runtime_native"] = q
    loaded = {}
    for name, row in READERS.items():
        module = types.ModuleType(name)
        module.__file__ = str(source / row["path"])
        sys.modules[name] = module
        loaded[name] = module
        exec(compile(captured[name][0], module.__file__, "exec"), module.__dict__)
    original, comparison = loaded["hia_native_rust_pipeline"], loaded["compare_hia_runtime_rust"]
    require(original.p is pipeline and original.q is q and original.r is comparison
        and comparison.sources is q.sources and comparison.MODULES is q.MODULES,
        "original readers retained a different qualifier or source closure")
    state = {"source": source, "pipeline": pipeline, "q": q, "descriptor": descriptor,
             "capture": capture, "captured": captured, "modules": loaded}
    unchanged(state)
    return original, state


def unchanged(state):
    source, pipeline, q = state["source"], state["pipeline"], state["q"]
    modules = state["modules"]
    require(pipeline.q is q and pipeline._CURRENT_BUILD_SOURCE.identity(q) == state["descriptor"]
        and sys.modules.get("hia_native_pipeline") is pipeline
        and sys.modules.get("qualify_hia_runtime_native") is q
        and all(sys.modules.get(name) is module for name, module in modules.items()),
        "current original reader module custody changed")
    original, comparison = modules["hia_native_rust_pipeline"], modules["compare_hia_runtime_rust"]
    require(original.p is pipeline and original.q is q and original.r is comparison
        and comparison.sources is q.sources and comparison.MODULES is q.MODULES,
        "original reader aliases changed after actual import")
    require({name: state["capture"](source, row["path"]) for name, row in READERS.items()}
            == state["captured"], "complete original reader bytes or physical identity changed")


def main():
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "current original reader requires -I -B and enabled assertions")
    require(ROOT.resolve(strict=True) == ROOT and Path(__file__).absolute() == ROOT / SELF,
            "current original reader requires its exact ordinary source path")
    # This entry consumes an externally admitted complete source transport.
    # Reject reachable caches before loading the current coordinator; no
    # self-referential coordinator hash is invented as an admission authority.
    imports = import_custody(ROOT, ROOT / ".github/scripts")
    owner_path = ROOT / PREPARATION["path"]
    owner_raw = owner_path.read_bytes()
    require(pin(owner_raw) == {key: PREPARATION[key] for key in ("bytes", "sha256", "git_blob")}
        and "hia_native_prepare" not in sys.modules,
        "current original reader requires the complete fresh preparation source")
    path = ROOT / ".github/scripts/hia_native_partition.py"
    partition = types.ModuleType("_current_original_partition")
    partition.__file__ = str(path)
    # -B prevents writes, but an import loader can still execute valid pyc.
    # The admission authority must start from the actual source bytes.
    exec(compile(path.read_bytes(), str(path), "exec"), partition.__dict__)
    before = partition.identity(ROOT)
    require(before.get("schema") == "hepta.runtime.native-partition-source-identity.v5"
        and SELF in before["executed"]
        and all(row["path"] in before["executed"] for row in READERS.values()),
        "current original reader lacks the complete explicit current source profile")
    require(before["execution_import_custody"] == imports,
            "current original reader import directories changed during bootstrap")
    names = tuple(sorted(set(before["executed"]) | {
        ".github/scripts/" + name for name in before["current"]}))
    physical = {name: partition._source_content(ROOT, name) for name in names}
    directories = partition._build_directories(ROOT, names)
    pipeline = partition.load_pipeline(ROOT)
    require(pipeline._CURRENT_BUILD_SOURCE.identity(pipeline.q) == before["derived_qualifier_source"],
            "current original reader selected another derived qualifier")
    original, state = bind_original_readers(ROOT, pipeline, partition._source_content)
    try:
        # The physical original source supplies argparse, every selected phase,
        # every native/Rust evidence reader, and every original process budget.
        return original.main()
    finally:
        unchanged(state)
        require(partition.identity(ROOT) == before,
                "complete current original reader profile changed at terminal readback")
        require({name: partition._source_content(ROOT, name) for name in names} == physical
                and partition._build_directories(ROOT, names) == directories,
                "current original reader physical source or parent directory changed")
        require(import_custody(ROOT, ROOT / ".github/scripts") == imports,
                "current original reader import directories changed at terminal readback")
        print("HIA_CURRENT_ORIGINAL_SOURCE " + json.dumps({
            "source_identity": before, "original_reader_bodies_modified": False,
            "original_cli_arguments": sys.argv[1:], "historical_pass_relabelled": False,
            "current_qualification_granted_by_dispatcher": False,
        }, sort_keys=True, allow_nan=False), file=sys.stderr, flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
