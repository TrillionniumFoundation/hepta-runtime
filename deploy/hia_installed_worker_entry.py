#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Installed-only Python entry used by an explicitly prepared release qualifier.

The preparer embeds this source and its immutable installation configuration in
an executable with a real, pinned Python -ISB shebang. Runtime's original worker
arguments and stdin are forwarded unchanged to the public installed Worker.
This entry does not grant a new tool or native execution authority.
"""
from __future__ import annotations

import hashlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import time

SCHEMA = "hepta.runtime.installed-entry.v1"
WORKER_PREFIX = ("-B", "-E", "-s", "-m", "hepta.hia_agent_worker")
MAX_FILE = 512 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def relative(name):
    require(type(name) is str and bool(name) and "\\" not in name, "invalid installed member")
    path = Path(name)
    require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == name,
            "invalid installed member")
    return path


def ordinary(path, *, retain=False):
    path = Path(path)
    require(not any(item.is_symlink() for item in (path, *path.parents)), "installed input traverses a symbolic link")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and not stat.S_IMODE(before.st_mode) & 0o7022
                and 0 <= before.st_size <= MAX_FILE, "installed input is not a bounded, protected regular file")
        state = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
                               value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        digest, size, chunks = hashlib.sha256(), 0, []
        while True:
            chunk = os.read(descriptor, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            require(size <= MAX_FILE, "installed input grew past its bound")
            digest.update(chunk)
            if retain:
                chunks.append(chunk)
        require(size == before.st_size and state(before) == state(os.fstat(descriptor))
                == state(path.lstat()), "installed input changed while being read")
        identity = {"sha256": digest.hexdigest(), "bytes": size, "mode": format(stat.S_IMODE(before.st_mode), "04o")}
        return (b"".join(chunks) if retain else None), identity
    finally:
        os.close(descriptor)


def inventory(root):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
            "installed root is not a canonical directory")
    result = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "installed payload contains a symbolic link")
        if path.is_dir():
            continue
        name = path.relative_to(root).as_posix()
        require(not name.startswith("hepta/") or path.suffix.lower() not in {".pyc", ".pyo", ".so", ".pyd"},
                "installed Hepta bytecode or extension shadow is not admitted")
        result[name] = ordinary(path)[1]
    return result


def check_inventory(root, expected):
    require(type(expected) is dict and bool(expected), "complete installed inventory required")
    for name in expected:
        relative(name)
    observed = inventory(root)
    require(canonical(observed) == canonical(expected), "complete installed payload differs from its original wheel")
    return hashlib.sha256(canonical(observed)).hexdigest()


class InstalledLoader(importlib.machinery.SourceFileLoader):
    """Load admitted Python source bytes directly, without a pyc read or write."""
    def __init__(self, fullname, path, guard):
        super().__init__(fullname, str(path))
        self.guard = guard

    def get_code(self, fullname):
        require(fullname == self.name, "installed module name changed")
        raw = self.get_data(self.path)
        self.guard.loaded[fullname] = {"path": self.path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        return compile(raw, self.path, "exec", dont_inherit=True)

    def get_data(self, path):
        path = Path(path)
        require(path.is_relative_to(self.guard.root), "installed loader escaped its admitted root")
        name = path.relative_to(self.guard.root).as_posix()
        require(name in self.guard.files, "unlisted installed module/resource")
        raw, identity = ordinary(path, retain=True)
        require(canonical(identity) == canonical(self.guard.files[name]), "installed module/resource changed before loading")
        return raw


class InstalledImports(importlib.abc.MetaPathFinder):
    def __init__(self, root, files, forbidden):
        self.root, self.files, self.forbidden = Path(root), files, tuple(map(Path, forbidden))
        self.loaded = {}

    def find_spec(self, fullname, path=None, target=None):
        require(target is None, "installed Worker module reload is not admitted")
        if fullname in {"tools", "tests"} or fullname.startswith(("tools.", "tests.")):
            raise ModuleNotFoundError("installed Worker imported checkout qualification code: " + fullname)
        if fullname == "hepta" or fullname.startswith("hepta."):
            stem = fullname.replace(".", "/")
            names = [name for name in (stem + ".py", stem + "/__init__.py") if name in self.files]
            require(len(names) == 1, "installed Hepta module is absent or ambiguous: " + fullname)
            location = self.root / names[0]
            return importlib.util.spec_from_file_location(fullname, location,
                loader=InstalledLoader(fullname, location, self))
        found = importlib.machinery.PathFinder.find_spec(fullname, path)
        if found is not None and found.origin not in {None, "built-in", "frozen"}:
            origin = Path(found.origin).resolve()
            require(not any(origin.is_relative_to(root) for root in self.forbidden),
                    "installed process imported a forbidden source checkout")
        return None

    def check_origins(self):
        observed = {}
        for name, module in tuple(sys.modules.items()):
            if name in {"tools", "tests"} or name.startswith(("tools.", "tests.")):
                raise ValueError("installed process retained checkout qualification code")
            location = getattr(module, "__file__", None)
            if location is not None:
                require(not any(Path(location).resolve().is_relative_to(root) for root in self.forbidden),
                        "loaded module came from a forbidden source checkout")
            if name == "hepta" or name.startswith("hepta."):
                require(type(location) is str and name in self.loaded
                        and Path(location).resolve() == Path(self.loaded[name]["path"]),
                        "Hepta module did not use the admitted installed loader")
                observed[name] = self.loaded[name]
        require(observed == self.loaded and bool(observed), "installed module origin inventory is incomplete")
        return observed


class InstalledM3Imports(InstalledImports):
    """Keep the package-safe M3 profile outside every checkout namespace."""
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "experiments" or fullname.startswith("experiments."):
            raise ModuleNotFoundError("installed M3 imported checkout experiment code: " + fullname)
        return super().find_spec(fullname, path, target)

    def check_origins(self):
        require(not any(name == "experiments" or name.startswith("experiments.")
                        for name in sys.modules),
                "installed M3 retained checkout experiment code")
        return super().check_origins()


class ByteWitness:
    """Observe the exact passed-through bytes; never parse or re-encode stdin."""
    def __init__(self, original):
        self.original, self.digest, self.length = original, hashlib.sha256(), 0
        self.retained = bytearray()

    def _record(self, data):
        self.digest.update(data)
        self.length += len(data)
        remaining = (1 << 20) - len(self.retained)
        self.retained.extend(data[:max(remaining, 0)])

    def read(self, *args):
        data = self.original.read(*args)
        self._record(data)
        return data

    def readline(self, *args):
        data = self.original.readline(*args)
        self._record(data)
        return data

    def write(self, data):
        count = self.original.write(data)
        require(type(count) is int and 0 <= count <= len(data), "stdout byte write is incomplete")
        self._record(data[:count])
        return count

    def __iter__(self):
        return self

    def __next__(self):
        value = self.readline()
        if not value:
            raise StopIteration
        return value

    def __getattr__(self, name):
        return getattr(self.original, name)

    def identity(self):
        return {"bytes": self.length, "sha256": self.digest.hexdigest(),
                "retained_bytes": len(self.retained), "complete": len(self.retained) == self.length}


class TextWitness:
    def __init__(self, original):
        self.original = original
        self.buffer = ByteWitness(original.buffer)

    def write(self, text):
        # Product text output uses the same encoding and passes to the same fd.
        count = self.original.write(text)
        self.buffer._record(text[:count].encode(self.original.encoding or "utf-8", self.original.errors or "strict"))
        return count

    def __getattr__(self, name):
        return getattr(self.original, name)


def consumer_loop(config):
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_native_helpers import native_helpers_scope
    with native_helpers_scope(config["bundle"], config["bundle_sha256"]):
        service = HIAAgentService(Path(config["state_root"]), artifact_roots=[Path(config["artifact_root"])])
        try:
            for raw in sys.stdin.buffer:
                request = json.loads(raw)
                try:
                    action = request["action"]
                    if action == "probe":
                        from hepta.hia_agent_identity_native import installed_agent_identity
                        image = installed_agent_identity(os.environ["HEPTA_HIA_AGENT_IDENTITY_MANIFEST"])
                        result = {"u64_max": image.uint64("18446744073709551615"),
                            "u64_overflow": image.uint64("18446744073709551616"),
                            "lowercase_digest": image.digest("a" * 64), "uppercase_digest": image.digest("A" * 64),
                            "installation": service.identities}
                    elif action == "installation":
                        result = service.identities
                    elif action == "acquire":
                        result = service.acquire_slot(request["slot"])
                    elif action == "invoke":
                        result = service.invoke_lease(request["lease"], "transform", request.get("arguments", [9]))
                    elif action == "release":
                        result = service.release_slot(request["lease"])
                    elif action == "inspect":
                        result = service.inspect_slot(request["slot"])
                    elif action == "exit":
                        break
                    else:
                        raise ValueError("unknown consumer action")
                    response = {"ok": True, "result": result}
                except Exception as exc:
                    response = {"ok": False, "error": {"type": type(exc).__name__,
                        "code": getattr(exc, "code", None), "message": str(exc)}}
                # Match the retained public consumer protocol's JSON spelling.
                sys.stdout.buffer.write(json.dumps(response, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False, allow_nan=False).encode() + b"\n")
                sys.stdout.buffer.flush()
        finally:
            service.close()
    return 0



def check_object_compiler_selection(config, arguments):
    """Admit only the explicitly installed primitive object producer selection."""
    selected = config.get("object_compiler")
    if selected is None:
        return
    require(config["mode"] == "worker" and type(selected) is dict
            and set(selected) == {"profile", "manifest_path", "manifest_identity",
                "executable_path", "executable_identity", "source_commit", "source_tree",
                "source_sha256", "cold_report_sha256"}
            and selected["profile"] == "installed-primitive-v8-object-v1",
            "unknown installed object compiler selection")
    native = Path(config["native_root"])
    for name in ("manifest", "executable"):
        path = Path(selected[name + "_path"])
        require(path.is_absolute() and path.resolve(strict=True) == path
                and path.is_relative_to(native),
                "object compiler must use its new installed native directory")
        relative_name = path.relative_to(native).as_posix()
        require(config["native_files"].get(relative_name) == selected[name + "_identity"]
                and ordinary(path)[1] == selected[name + "_identity"],
                "installed object compiler bytes differ from the full native inventory")
    require(type(selected["source_sha256"]) is dict and bool(selected["source_sha256"]),
            "object compiler requires original source bindings")
    for name, digest in selected["source_sha256"].items():
        relative(name)
        require(config["installed_files"].get("hepta/_data/" + name, {}).get("sha256") == digest,
                "object compiler source differs from installed resources")
    value_options = {
        "--state-root", "--artifact-root", "--expected-worker-sha256",
        "--expected-backend-sha256", "--expected-catalog-sha256",
        "--native-helpers-manifest", "--expected-native-helpers-sha256",
        "--selfhost-compiler-manifest", "--selfhost-compiler-sha256"}
    switches = {"--installation-manifest", "--request-json-stdin"}
    values, found_switches, position = {}, [], 0
    while position < len(arguments):
        option = arguments[position]
        position += 1
        if option in switches:
            require(option not in found_switches, "duplicate installed Worker switch")
            found_switches.append(option)
            continue
        require(option in value_options and position < len(arguments),
                "installed object profile refuses another producer or argument")
        value = arguments[position]
        position += 1
        require(option == "--artifact-root" or option not in values,
                "duplicate installed object profile argument")
        values.setdefault(option, []).append(value)
    require(len(found_switches) == 1, "exactly one original Worker operation is required")
    bundle = Path(config["bundle"])
    _, bundle_identity = ordinary(bundle)
    common = {
        "--native-helpers-manifest": [str(bundle)],
        "--expected-native-helpers-sha256": [bundle_identity["sha256"]],
        "--selfhost-compiler-manifest": [selected["manifest_path"]]}
    require(all(values.get(name) == value for name, value in common.items()),
            "object compiler and three helpers must remain explicitly selected")
    pins = values.get("--selfhost-compiler-sha256", [])
    require(len(pins) == 1 and type(pins[0]) is str and len(pins[0]) == 64
            and all(c in "0123456789abcdef" for c in pins[0]),
            "original compiler pin is missing or malformed")
    # A different well-formed compiler pin must reach the public Worker's own
    # refusal. It never changes the independently bound executable or manifest.
    allowed = set(common) | {"--selfhost-compiler-sha256"}
    if found_switches == ["--request-json-stdin"]:
        expected = {"--state-root": [config["state_root"]],
                    "--artifact-root": [config["artifact_root"]]}
        require(all(values.get(name) == value for name, value in expected.items()),
                "object compiler request changed its original state or artifact roots")
        for name in ("--expected-worker-sha256", "--expected-backend-sha256",
                     "--expected-catalog-sha256"):
            require(len(values.get(name, [])) == 1, "original Worker identity pin is absent")
        allowed |= set(expected) | {"--expected-worker-sha256", "--expected-backend-sha256",
                                    "--expected-catalog-sha256"}
    require(set(values) == allowed, "installed object profile has an unreviewed argument")



def _check_installed_module_arguments(arguments, *, manifest_path, state_root, artifact_root, profile):
    """Check the separate module selection without opening a manifest or helper.

    The eventual portable selector owns payload admission. A well-formed wrong
    compiler pin must still reach the public Worker's original refusal; this
    check never replaces its pin check with an inferred qualification.
    """
    require(profile in {"installed-module-m3-native-core-object-v1",
                        "installed-module-m3-word64-workspace-elf-v1"},
            "unknown explicit installed module profile")
    value_options = {
        "--state-root", "--artifact-root", "--expected-worker-sha256",
        "--expected-backend-sha256", "--expected-catalog-sha256",
        "--selfhost-compiler-manifest", "--selfhost-compiler-sha256",
        "--selfhost-module-profile",
    }
    switches = {"--installation-manifest", "--request-json-stdin"}
    require(type(arguments) in {list, tuple}
            and all(type(value) is str for value in arguments),
            "installed M3 arguments must be the original text argv")
    values, selected_switches, position = {}, [], 0
    while position < len(arguments):
        option = arguments[position]
        position += 1
        if option in switches:
            require(option not in selected_switches, "duplicate installed M3 Worker switch")
            selected_switches.append(option)
            continue
        require(option in value_options and position < len(arguments),
                "installed M3 refuses another producer, external helper or argument")
        require(option not in values, "duplicate installed M3 Worker argument")
        values[option] = arguments[position]
        position += 1
    require(len(selected_switches) == 1, "exactly one original M3 Worker operation is required")
    require(values.get("--selfhost-module-profile") == profile
            and values.get("--selfhost-compiler-manifest") == manifest_path,
            "installed M3 requires its own explicit profile and portable manifest")
    pin = values.get("--selfhost-compiler-sha256")
    require(type(pin) is str and len(pin) == 64
            and all(value in "0123456789abcdef" for value in pin),
            "installed M3 compiler pin is missing or malformed")
    allowed = {"--selfhost-module-profile", "--selfhost-compiler-manifest",
               "--selfhost-compiler-sha256"}
    if selected_switches == ["--request-json-stdin"]:
        require(values.get("--state-root") == state_root
                and values.get("--artifact-root") == artifact_root,
                "installed M3 request changed its original state or artifact root")
        expected_pins = {"--expected-worker-sha256", "--expected-backend-sha256",
                         "--expected-catalog-sha256"}
        for name in expected_pins:
            value = values.get(name)
            require(type(value) is str and len(value) == 64
                    and all(letter in "0123456789abcdef" for letter in value),
                    "installed M3 Worker identity pin is missing or malformed")
        allowed |= {"--state-root", "--artifact-root"} | expected_pins
    require(set(values) == allowed, "installed M3 profile has an unreviewed argument")



def check_installed_m3_arguments(arguments, *, manifest_path, state_root, artifact_root):
    return _check_installed_module_arguments(arguments, manifest_path=manifest_path,
        state_root=state_root, artifact_root=artifact_root,
        profile="installed-module-m3-native-core-object-v1")


def check_installed_word64_arguments(arguments, *, manifest_path, state_root, artifact_root):
    return _check_installed_module_arguments(arguments, manifest_path=manifest_path,
        state_root=state_root, artifact_root=artifact_root,
        profile="installed-module-m3-word64-workspace-elf-v1")


def check_installed_m3_selection(config, arguments):
    """Bind the new copies with the real package-safe, read-only selector."""
    selected = config.get("object_compiler")
    fields = {"profile", "manifest_path", "manifest_identity",
              "compiler_manifest_path", "compiler_manifest_identity",
              "native_helpers_path", "native_helpers_identity", "source", "installed_identity"}
    require(config["mode"] == "worker" and type(selected) is dict and set(selected) == fields
            and selected["profile"] == "installed-module-m3-native-core-object-v1",
            "unknown installed M3 object compiler selection")
    native = Path(config["native_root"])
    for name in ("manifest", "compiler_manifest", "native_helpers"):
        path = Path(selected[name + "_path"])
        require(path.is_absolute() and path.resolve(strict=True) == path
                and path.is_relative_to(native),
                "installed M3 component must remain in its new native directory")
        member = path.relative_to(native).as_posix()
        expected = selected[name + "_identity"]
        require(canonical(config["native_files"].get(member)) == canonical(expected)
                and canonical(ordinary(path)[1]) == canonical(expected),
                "installed M3 component differs from its full native inventory")
    require(config["bundle"] == selected["native_helpers_path"]
            and config["bundle_sha256"] == selected["native_helpers_identity"]["sha256"],
            "installed M3 configuration changed its internally owned bundle")
    check_installed_m3_arguments(arguments, manifest_path=selected["manifest_path"],
        state_root=config["state_root"], artifact_root=config["artifact_root"])
    # Import only after the installed loader owns every Hepta origin. This API
    # reads and checks copies; it does not enter or map the generated program.
    from hepta.hia_installed_m3_core_producer import InstalledM3Selection
    selection = InstalledM3Selection(
        Path(selected["manifest_path"]), selected["manifest_identity"]["sha256"])
    actual = selection.identity()
    require(str(selection.manifest_path) == selected["manifest_path"]
            and str(selection.compiler_manifest_path) == selected["compiler_manifest_path"]
            and str(selection.helper_path) == selected["native_helpers_path"]
            and selection.helper_sha256 == selected["native_helpers_identity"]["sha256"]
            and canonical(actual) == canonical(selected["installed_identity"])
            and canonical(actual["source"]) == canonical(selected["source"]),
            "actual installed M3 selection differs from its source-prepared binding")
    selection.check()
    return selection


def check_installed_word64_selection(config, arguments):
    """Readmit the separate wrapper and its untouched closed M3 payload."""
    selected = config.get("object_compiler")
    fields = {"profile", "manifest_path", "manifest_identity", "original_m3", "installed_identity"}
    require(config["mode"] == "worker" and type(selected) is dict and set(selected) == fields
            and selected["profile"] == "installed-module-m3-word64-workspace-elf-v1",
            "unknown installed word64 wrapper selection")
    original = selected["original_m3"]
    require(type(original) is dict
            and original.get("profile") == "installed-module-m3-native-core-object-v1",
            "word64 requires its distinct original M3 payload")
    # This is a read-only selector call, not a rewritten original Worker argv.
    # The actual new-profile argv below reaches the public Worker unchanged.
    original_config = dict(config, object_compiler=original)
    original_arguments = ["--installation-manifest",
        "--selfhost-compiler-manifest", original["manifest_path"],
        "--selfhost-compiler-sha256", original["manifest_identity"]["sha256"],
        "--selfhost-module-profile", original["profile"]]
    original_selection = check_installed_m3_selection(original_config, original_arguments)
    native, wrapper = Path(config["native_root"]), Path(selected["manifest_path"])
    require(wrapper.is_absolute() and wrapper.resolve(strict=True) == wrapper
            and wrapper.is_relative_to(native)
            and not wrapper.is_relative_to(original_selection.root),
            "word64 wrapper must be outside the unchanged closed M3 namespace")
    expected = selected["manifest_identity"]
    require(canonical(config["native_files"].get(wrapper.relative_to(native).as_posix())) == canonical(expected)
            and canonical(ordinary(wrapper)[1]) == canonical(expected),
            "word64 wrapper differs from its complete native inventory")
    check_installed_word64_arguments(arguments, manifest_path=str(wrapper),
        state_root=config["state_root"], artifact_root=config["artifact_root"])
    from hepta.hia_installed_word64_workspace_selection import InstalledWord64Selection
    selection = InstalledWord64Selection(wrapper, expected["sha256"])
    require(str(selection.path) == str(wrapper)
            and selection.original.manifest_path == original_selection.manifest_path
            and selection.original.root == original_selection.root
            and not wrapper.is_relative_to(selection.original.root)
            and canonical(selection.identity()) == canonical(selected["installed_identity"])
            and canonical(selection.original.identity()) == canonical(original["installed_identity"]),
            "word64 wrapper or actual original M3 path and identity changed after preparation")
    original_selection.check()
    selection.check()
    return selection


def bound_entry(config):
    started = time.monotonic_ns()
    require(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode is True,
            "installed entry requires its actual Python -I -S -B interpreter")
    require(config.get("schema") == SCHEMA and config.get("mode") in {"worker", "consumer"},
            "explicit installed entry configuration required")
    require(config.get("object_compiler") is None or config["mode"] == "worker",
            "installed object compiler does not authorize a consumer entry")
    require(not any(name == "hepta" or name.startswith("hepta.") for name in sys.modules),
            "Hepta was imported before installed admission")
    root, native, cwd = map(Path, (config["installed_root"], config["native_root"], config["cwd"]))
    forbidden = tuple(map(Path, config["forbidden_source_roots"]))
    require(Path.cwd().resolve() == cwd and cwd.is_absolute()
            and not any(path.is_relative_to(source) for path in (root, native, cwd) for source in forbidden),
            "installed execution must use its registered directory outside source checkouts")
    executable = Path("/proc/self/exe").resolve(strict=True)
    require(str(executable) == config["python"]["path"]
            and canonical(ordinary(executable)[1]) == canonical(config["python"]["identity"]),
            "actual installed interpreter differs from its retained executable")
    before = {"installed": check_inventory(root, config["installed_files"]),
              "native": check_inventory(native, config["native_files"])}
    entry = {"path": str(Path(__file__).resolve()), "identity": ordinary(Path(__file__).resolve())[1]}
    object_selection = config.get("object_compiler")
    installed_m3 = (type(object_selection) is dict
                    and object_selection.get("profile") == "installed-module-m3-native-core-object-v1")
    installed_word64 = (type(object_selection) is dict
        and object_selection.get("profile") == "installed-module-m3-word64-workspace-elf-v1")
    guard_type = InstalledM3Imports if installed_m3 or installed_word64 else InstalledImports
    guard = guard_type(root, config["installed_files"], forbidden)
    sys.meta_path.insert(0, guard)
    sys.path.insert(0, str(root))
    original_in, original_out = sys.stdin, sys.stdout
    sys.stdin, sys.stdout = TextWitness(original_in), TextWitness(original_out)
    code, error, origins, stdin_product_bytes = 1, None, {}, None
    m3_selection, m3_identity, m3_rechecked = None, None, False
    word64_selection, word64_identity, word64_rechecked = None, None, False
    try:
        if config["mode"] == "worker":
            require(tuple(sys.argv[1:6]) == WORKER_PREFIX, "only the original Runtime Worker argv prefix is admitted")
            if installed_m3:
                m3_selection = check_installed_m3_selection(config, sys.argv[6:])
                m3_identity = m3_selection.identity()
            elif installed_word64:
                word64_selection = check_installed_word64_selection(config, sys.argv[6:])
                word64_identity = word64_selection.identity()
            else:
                check_object_compiler_selection(config, sys.argv[6:])
            from hepta.hia_agent_worker import main
            code = main(sys.argv[6:])
            stdin_product_bytes = sys.stdin.buffer.length
            if "--request-json-stdin" in sys.argv[6:]:
                # Pin/image refusal can precede the public Worker's first read.
                # Retain the untouched remainder only after main has returned;
                # do not pre-read, re-encode or claim the product consumed it.
                remainder = sys.stdin.buffer.read((512 << 10) + 1)
                require(sys.stdin.buffer.length <= 512 << 10 and len(remainder) <= 512 << 10,
                        "original Runtime stdin exceeded its unchanged 512 KiB bound")
        else:
            require(len(sys.argv) == 1, "installed consumer receives only its original stdin protocol")
            code = consumer_loop(config)
        require(type(code) is int, "installed public entry did not return an exit code")
        if m3_selection is not None:
            m3_selection.check()
            require(canonical(m3_selection.identity()) == canonical(m3_identity),
                    "installed M3 selection changed during the original Worker call")
            m3_rechecked = True
        if word64_selection is not None:
            word64_selection.check()
            require(canonical(word64_selection.identity()) == canonical(word64_identity),
                    "installed word64 selection changed during the original Worker call")
            word64_rechecked = True
        origins = guard.check_origins()
        require(before == {"installed": check_inventory(root, config["installed_files"]),
                           "native": check_inventory(native, config["native_files"])}, "installed payload changed during execution")
        require(canonical(ordinary(executable)[1]) == canonical(config["python"]["identity"])
                and ordinary(Path(entry["path"]))[1] == entry["identity"], "installed executable changed during execution")
        return code
    except BaseException as exc:
        error = {"type": type(exc).__name__, "message": str(exc)[:1024]}
        raise
    finally:
        sys.stdout.flush()
        streams = {"stdin": sys.stdin.buffer.identity(), "stdout": sys.stdout.buffer.identity()}
        stream_bytes = {"stdin": bytes(sys.stdin.buffer.retained), "stdout": bytes(sys.stdout.buffer.retained)}
        sys.stdin, sys.stdout = original_in, original_out
        sys.meta_path.remove(guard)
        prefix = config["mode"] + "-" + str(os.getpid()) + "-" + str(started)
        for name, raw in stream_bytes.items():
            streams[name]["path"] = prefix + "." + name + ".raw"
            descriptor = os.open(Path(config["observation_root"]) / streams[name]["path"],
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        report = {"schema": "hepta.runtime.installed-entry-observation.v1", "mode": config["mode"],
            "pid": os.getpid(), "argv": list(sys.argv), "cwd": str(cwd), "entry": entry,
            "python": config["python"], "python_flags": {"isolated": sys.flags.isolated,
                "no_site": sys.flags.no_site, "dont_write_bytecode": sys.dont_write_bytecode},
            "configuration_sha256": hashlib.sha256(canonical(config)).hexdigest(),
            "transport_arguments_sha256": os.environ.get("HIA_TRANSPORT_ARGUMENTS_SHA256"),
            "stdin_product_bytes": stdin_product_bytes,
            "stdin_after_product_bytes": (streams["stdin"]["bytes"] - stdin_product_bytes
                if stdin_product_bytes is not None else None),
            "inventory_before": before, "hepta_origins": origins, "streams": streams,
            "elapsed_ns": time.monotonic_ns() - started, "returncode": code, "error": error,
            "installed_scope_preserved": error is None, "source_checkout_imports": 0 if error is None else None,
            "consumer_authority": "original installed service lease only" if config["mode"] == "consumer" else None,
            "whole_worker_native": False, "production_activated": False}
        if installed_m3:
            report["installed_m3_selection"] = {"identity": m3_identity,
                "selector_admitted_before_worker": m3_selection is not None,
                "selector_rechecked_after_worker": m3_rechecked,
                "original_source_records_rewritten": False,
                "original_physical_custody_restored": False}
        if installed_word64:
            report["installed_word64_selection"] = {"identity": word64_identity,
                "selector_admitted_before_worker": word64_selection is not None,
                "selector_rechecked_after_worker": word64_rechecked,
                "original_M3_qualification_transferred": False,
                "generated_target_execution": False}
        destination = Path(config["observation_root"]) / (prefix + ".json")
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(canonical(report) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())


def bound_word64_preparation(config):
    """Prepare only wrapper metadata under the actual isolated installed loader."""
    fields = {"schema", "mode", "installed_root", "native_root", "cwd", "observation_root",
        "installed_files", "native_files", "forbidden_source_roots", "python",
        "object_compiler", "bundle", "bundle_sha256", "state_root", "artifact_root", "destination"}
    require(type(config) is dict and set(config) == fields
            and config["schema"] == "hepta.runtime.installed-word64-wrapper-prepare.v1"
            and config["mode"] == "worker" and len(sys.argv) == 1,
            "closed installed word64 metadata preparation required")
    require(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode is True,
            "wrapper preparation requires its actual Python -I -S -B interpreter")
    require(not any(name == "hepta" or name.startswith("hepta.") for name in sys.modules),
            "Hepta was imported before installed wrapper preparation")
    started = time.monotonic_ns()
    root, native, cwd = map(Path, (config["installed_root"], config["native_root"], config["cwd"]))
    forbidden = tuple(map(Path, config["forbidden_source_roots"]))
    destination, observations = Path(config["destination"]), Path(config["observation_root"])
    require(Path.cwd().resolve(strict=True) == cwd and cwd.is_absolute()
            and destination.is_absolute() and destination.resolve() == destination
            and destination.is_relative_to(native) and not destination.exists()
            and observations.is_absolute() and observations.resolve(strict=True) == observations
            and not observations.is_relative_to(native)
            and not any(path.is_relative_to(source)
                for path in (root, native, cwd, observations) for source in forbidden),
            "wrapper preparation must use new private paths outside source checkouts")
    executable = Path("/proc/self/exe").resolve(strict=True)
    require(str(executable) == config["python"]["path"]
            and canonical(ordinary(executable)[1]) == canonical(config["python"]["identity"]),
            "wrapper preparation interpreter differs from its retained executable")
    before = {"installed": check_inventory(root, config["installed_files"]),
              "native": check_inventory(native, config["native_files"])}
    own_entry = {"path": str(Path(__file__).resolve(strict=True)),
                 "identity": ordinary(Path(__file__).resolve(strict=True))[1]}
    guard = InstalledM3Imports(root, config["installed_files"], forbidden)
    sys.meta_path.insert(0, guard)
    sys.path.insert(0, str(root))
    original = config["object_compiler"]
    result, failure, origins = None, None, {}
    try:
        arguments = ["--installation-manifest",
            "--selfhost-compiler-manifest", original["manifest_path"],
            "--selfhost-compiler-sha256", original["manifest_identity"]["sha256"],
            "--selfhost-module-profile", "installed-module-m3-native-core-object-v1"]
        selected = check_installed_m3_selection(config, arguments)
        require(not destination.is_relative_to(selected.root),
                "wrapper metadata cannot add a member to the closed original M3 payload")
        from hepta.hia_installed_word64_workspace_selection import prepare_wrapper
        prepared = prepare_wrapper(selected.manifest_path, selected.sha256, destination)
        expected = dict(config["native_files"])
        relative_name = destination.relative_to(native).as_posix()
        require(relative_name not in expected, "wrapper preparation would replace an original member")
        expected[relative_name] = ordinary(destination)[1]
        selected.check()
        after = {"installed": check_inventory(root, config["installed_files"]),
                 "native": check_inventory(native, expected)}
        require(before["installed"] == after["installed"]
                and canonical(ordinary(executable)[1]) == canonical(config["python"]["identity"])
                and ordinary(Path(own_entry["path"]))[1] == own_entry["identity"],
                "wrapper preparation changed its package, interpreter or admitted entry")
        origins = guard.check_origins()
        result = {"schema": "hepta.runtime.installed-word64-wrapper-preparation.v1",
            "status": "PREPARED_NOT_QUALIFIED", "profile": "installed-module-m3-word64-workspace-elf-v1",
            "wrapper": prepared, "original_m3": original, "native_root": str(native),
            "native_files": expected, "inventory_before": before, "inventory_after": after,
            "hepta_origins": origins, "source_checkout_imports": 0,
            "generated_target_execution": False, "installed_MCP_verified": False,
            "original_M3_qualification_transferred": False, "default_selected": False}
        return result
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:1024]}
        raise
    finally:
        sys.meta_path.remove(guard)
        require(sys.path[0] == str(root), "installed wrapper preparation import root changed")
        del sys.path[0]
        observation = {"schema": "hepta.runtime.installed-word64-wrapper-owner-observation.v1",
            "pid": os.getpid(), "argv": list(sys.argv), "cwd": str(cwd), "entry": own_entry,
            "python": config["python"], "configuration_sha256": hashlib.sha256(canonical(config)).hexdigest(),
            "inventory_before": before, "hepta_origins": origins, "result": result, "error": failure,
            "elapsed_ns": time.monotonic_ns() - started, "metadata_only": True,
            "generated_target_execution": False, "installed_MCP_verified": False}
        path = observations / ("word64-prepare-" + str(os.getpid()) + "-" + str(started) + ".json")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(canonical(observation) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
