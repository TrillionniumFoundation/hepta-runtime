"""Exact typed-catalog predecessors for the existing historical readers.

Only complete fixed source bytes are projected. Retained Rust, CI and test
files are comparison data; this module never imports or executes them.
The existing main-convergence and catalog readers execute unchanged code.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

CATALOG_HELPER = "scripts/hia_native_typed_catalog_v3.py"
CATALOG_HELPER_PIN = {"bytes": 17200, "sha256": "43b22ce18947aa2452ac7f19992f63758f34ad251467b2ca38b84090a3af4710"}
CATALOG = "src/mcp/hia_tool_catalog.json"
CATALOG_PIN = {"bytes": 234631, "sha256": "ef5f340c5cfb09855528cc3183b96171669aa0f3ca7c10336657573eb86fce58"}
SERVER = "src/mcp/server.rs"
MAIN_MAP = ".github/scripts/hia_runtime_main_convergence_relation.json"
MAIN_FILES = (
    "src/main.rs", "src/mcp/fs/remote.rs", "src/mcp/fs/shell_tests.rs",
    "src/mcp/hia_provider.rs", "src/mcp/mod.rs", "src/mcp/runtime/config.rs",
    "src/mcp/runtime/config_tests.rs", "src/mcp/runtime/effect_owner_fence.rs",
    "src/mcp/runtime/jobs.rs", "src/mcp/runtime/request_results.rs",
    "src/mcp/runtime/ssh.rs", SERVER,
)
CATALOG_FILES = (
    CATALOG, "src/mcp/hia_contract_tests.rs",
    "tests/fixtures/hia_protocol_reference_catalog_d022649.json",
    "tests/fixtures/hia_contract_tests_reference_491884.rs",
    ".github/scripts/hia_runtime_closure_catalog_relation.json",
)
FALSE_FLAGS = ("current_product_qualified", "historical_pass_relabelled",
               "native_or_rust_executed", "production_activated")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pin(raw, mode):
    return {**identity(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), "mode": mode}


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns,
            value.st_ctime_ns)


def take(source, name):
    source = Path(source).absolute()
    relative = Path(name)
    require(relative.parts and not relative.is_absolute()
            and ".." not in relative.parts and relative.as_posix() == name,
            "typed history source path escaped")
    require(source.resolve(strict=True) == source,
            "typed history source root is redirected")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptors, ancestors = [], []
    try:
        parent = os.open(source, flags | os.O_DIRECTORY)
        descriptors.append(parent)
        root_identity = stamp(os.fstat(parent))
        require(stamp(source.lstat()) == root_identity, "typed history root changed")
        for component in relative.parts[:-1]:
            child = os.open(component, flags | os.O_DIRECTORY, dir_fd=parent)
            descriptors.append(child)
            actual = stamp(os.fstat(child))
            require(stamp(os.stat(component, dir_fd=parent, follow_symlinks=False)) == actual,
                    "typed history ancestor changed: " + name)
            ancestors.append((parent, component, child, actual))
            parent = child
        descriptor = os.open(relative.name, flags | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and stat.S_IMODE(before.st_mode) == 0o644
                    and 0 <= before.st_size <= 1 << 20,
                    "typed history source is not a bounded ordinary file: " + name)
            raw = stream.read(before.st_size + 1)
            require(len(raw) == before.st_size
                    and stamp(os.fstat(stream.fileno())) == stamp(before)
                    and stamp(os.stat(relative.name, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                    "typed history source changed while reading: " + name)
        for parent, component, child, actual in reversed(ancestors):
            require(stamp(os.fstat(child)) == actual
                    and stamp(os.stat(component, dir_fd=parent, follow_symlinks=False)) == actual,
                    "typed history ancestor changed at readback: " + name)
        require(stamp(os.fstat(descriptors[0])) == root_identity
                and stamp(source.lstat()) == root_identity,
                "typed history root changed at readback")
        return raw, 0o644, stamp(before)
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def capture(source, name, observed):
    row = take(source, name)
    require(name not in observed or observed[name] == row,
            "typed history repeated source differs: " + name)
    observed[name] = row
    return row[0]


def recheck(source, observed):
    for name, row in observed.items():
        require(take(source, name) == row,
                "typed history complete physical source changed: " + name)


def component(source, observed):
    raw = capture(source, CATALOG_HELPER, observed)
    require(identity(raw) == CATALOG_HELPER_PIN, "typed history catalog helper differs")
    require(identity(capture(source, CATALOG, observed)) == CATALOG_PIN,
            "typed history current catalog differs")
    namespace = {"__name__": "typed_history_catalog_source", "__file__": str(source / CATALOG_HELPER)}
    exec(compile(raw, namespace["__file__"], "exec", dont_inherit=True), namespace)
    names = set(namespace["SOURCE_FILES"]) | {
        namespace[key] for key in ("RELATION", "BUILDER", "PRIOR_VALIDATOR",
                                   "PRIOR_COMPOSITION", "VALIDATOR", "COMPOSITION")}
    for name in sorted(names):
        capture(source, name, observed)
    previous, report = namespace["prior_sources"](source)
    validator = namespace["verify_current_validator"](source)
    require(set(previous) == set(namespace["SOURCE_FILES"]),
            "typed history predecessor domain differs")
    for name, body in previous.items():
        require(pin(body, "100644") == report["prior"][name],
                "typed history predecessor body differs: " + name)
        require(pin(observed[name][0], "100644") == report["current"][name],
                "typed history actual current body differs: " + name)
    recheck(source, observed)
    return previous, {
        "source_relation": report["source_relation"],
        "current": copy.deepcopy(report["current"]),
        "prior": copy.deepcopy(report["prior"]),
        "current_validator": validator,
        "comparison_source_commit": "73d66a1dfc2d38d0a865e1f40544bdaa9ab9f5c1",
        "historical_admission_only": True, **dict.fromkeys(FALSE_FLAGS, False),
    }


def project(source, names, previous, observed, original_reader):
    names = set(names)
    selected = {}
    for name in sorted(names):
        raw = capture(source, name, observed)
        selected[name] = previous.get(name, raw)
    with tempfile.TemporaryDirectory(prefix="hia-typed-history-data-") as temporary:
        view = Path(temporary).resolve(strict=True)
        for name, body in selected.items():
            path = view / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(body)
            path.chmod(0o644)
        physical = {name: take(view, name) for name in sorted(names)}
        try:
            result = original_reader(view)
        finally:
            recheck(source, observed)
            require({path.relative_to(view).as_posix() for path in view.rglob("*")
                     if not path.is_dir()} == names,
                    "typed history comparison domain changed")
            for name, row in physical.items():
                require(take(view, name) == row,
                        "typed history comparison physical file changed: " + name)
    return result


def main_convergence(source, original_reader):
    source = Path(source).absolute()
    observed = {}
    try:
        previous, typed = component(source, observed)
        restored, prior_report = project(source, (*MAIN_FILES, MAIN_MAP), previous,
                                         observed, original_reader)
        require(type(prior_report) is dict and set(restored) == set(MAIN_FILES),
                "typed history did not reach the complete preceding main tuple")
        prior = {key: copy.deepcopy(value) for key, value in prior_report.items()
                 if key not in ("current_physical_files", "source_relation_physical")}
        return restored, {
            **prior,
            "schema": "hepta.runtime.typed-catalog-main-convergence-observation.v1",
            "current_files": {name: pin(observed[name][0], observed[name][1]) for name in MAIN_FILES},
            "current_physical_files": {name: list(observed[name][2]) for name in MAIN_FILES},
            "source_relation_physical": list(observed[MAIN_MAP][2]),
            "typed_catalog_predecessor": typed,
            "preceding_main_convergence": prior,
            "typed_current_physical_files": {name: list(row[2]) for name, row in sorted(observed.items())},
            "private_comparison_domain_and_physical_files_checked": True,
            "historical_admission_only": True, **dict.fromkeys(FALSE_FLAGS, False),
        }
    finally:
        recheck(source, observed)


def catalog(source, original_reader):
    source = Path(source).absolute()
    observed = {}
    try:
        previous, typed = component(source, observed)
        restored, prior = project(source, CATALOG_FILES, previous, observed, original_reader)
        require(set(restored) == {CATALOG, "src/mcp/hia_contract_tests.rs"},
                "typed history catalog predecessor domain differs")
        return restored, {
            "schema": "hepta.runtime.typed-catalog-historical-input-observation.v1",
            "current_catalog": pin(observed[CATALOG][0], 0o644),
            "current_contract_controls": pin(observed["src/mcp/hia_contract_tests.rs"][0], 0o644),
            "typed_catalog_predecessor": typed,
            "preceding_catalog_relation": copy.deepcopy(prior),
            "current_physical_files": {name: list(row[2]) for name, row in sorted(observed.items())},
            "private_comparison_domain_and_physical_files_checked": True,
            "historical_admission_only": True, **dict.fromkeys(FALSE_FLAGS, False),
        }
    finally:
        recheck(source, observed)
