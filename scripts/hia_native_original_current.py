"""Run the unchanged original readers with the explicitly admitted current q.

The physical qualifier, original pipeline and comparison bodies are retained
whole. Only this new entry point selects their already bound current module
identities before the original imports happen. Direct old entry points keep
their original behavior, and every old argument, reader and deadline remains.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import types


ROOT = Path(__file__).absolute().parents[1]
SELF = "scripts/hia_native_original_current.py"
PREPARATION = {"path": ".github/scripts/hia_native_prepare.py", "bytes": 48946,
    "sha256": "52a4e53cb4a2e022bab7d573806419c835fb539c99b718e1c3ad8c5552cf6699",
    "git_blob": "d3cb9c3b439ada1e8a7be8db4df9b61ce89c2667"}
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
    owner_path = ROOT / PREPARATION["path"]
    owner_raw = owner_path.read_bytes()
    require(pin(owner_raw) == {key: PREPARATION[key] for key in ("bytes", "sha256", "git_blob")}
        and "hia_native_prepare" not in sys.modules,
        "current original reader requires the complete fresh preparation source")
    preparation = types.ModuleType("hia_native_prepare")
    preparation.__file__ = str(owner_path)
    exec(compile(owner_raw, str(owner_path), "exec"), preparation.__dict__)
    sys.modules["hia_native_prepare"] = preparation
    path = ROOT / ".github/scripts/hia_native_partition.py"
    partition = types.ModuleType("_current_original_partition")
    partition.__file__ = str(path)
    # -B prevents writes, but an import loader can still execute valid pyc.
    # The admission authority must start from the actual source bytes.
    exec(compile(path.read_bytes(), str(path), "exec"), partition.__dict__)
    require(partition.preparation is preparation,
            "partition imported another preparation authority")
    before = partition.identity(ROOT)
    require(before.get("schema") == "hepta.runtime.native-partition-source-identity.v4"
        and SELF in before["executed"]
        and all(row["path"] in before["executed"] for row in READERS.values()),
        "current original reader lacks the complete explicit current source profile")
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
        print("HIA_CURRENT_ORIGINAL_SOURCE " + json.dumps({
            "source_identity": before, "original_reader_bodies_modified": False,
            "original_cli_arguments": sys.argv[1:], "historical_pass_relabelled": False,
            "current_qualification_granted_by_dispatcher": False,
        }, sort_keys=True, allow_nan=False), file=sys.stderr, flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
