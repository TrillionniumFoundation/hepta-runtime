#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete source custody and normal compiler/Rust construction for status5."""
import ast
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import shutil
import shlex
import stat
import struct
import subprocess
import sys
import time
import tomllib
from types import ModuleType, SimpleNamespace

TESTS = "tests/hia_native/public_process_observation/"
PREFIX = "authoring/public_process_v1/"
ORIGINALS = {
    TESTS + "qualify_controller_startup.py": "320f47aa73d00ec89ac024fb23c887f15cdfb4202e41b8cacedc28a3d714d92b",
    TESTS + "qualify_startup_carrier.py": "a40b00e6fa0f29eb440485a489be96bc0435bbe1f66f3885b57d19b506824030",
    TESTS + "qualify_controller_role_file.py": "adb7e8814ca855013bfdc15f6b8df0c7610911e22e5705a658499d532f312c33",
    TESTS + "qualify_binding.py": "6ec2f84404b56bc3795bcee5dc0d9dc4871d2f3c8884488927106c3625446126",
}
SOURCES = {
    "controller_startup": "staged/public_process_controller_startup_v1.hepta",
    "controller_role": "staged/public_process_controller_role_file_v1.hepta",
    "controller_manifest": "staged/public_process_controller_manifest_v1.hepta",
    "controller_manifest_error": "staged/public_process_controller_manifest_error_v1.hepta",
}


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


class Guard:
    def __init__(self):
        self.files = {}
        self.trees = {}
        self.absent_paths = set()

    def capture(self, path, expected=None):
        path = Path(path).absolute()
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode) and path.resolve(strict=True) == path, path
        raw = path.read_bytes()
        after = path.lstat()
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        assert all(getattr(before, name) == getattr(after, name) for name in fields), path
        item = dict(**pin(raw), mode=stat.S_IMODE(before.st_mode),
                    identity={name: getattr(before, name) for name in fields})
        if expected is not None:
            assert pin(raw) == expected, (str(path), pin(raw), expected)
        assert path not in self.absent_paths
        assert path not in self.files or self.files[path] == item, ("changed input", str(path))
        self.files[path] = item
        return raw

    def absent(self, path):
        path = Path(path).absolute()
        assert not os.path.lexists(path), path
        self.absent_paths.add(path)

    def tree(self, root):
        root = Path(root).resolve(strict=True)
        names = set()
        for path in root.rglob("*"):
            assert not path.is_symlink(), path
            if path.is_file():
                self.capture(path)
                names.add(str(path.relative_to(root)))
            else:
                assert path.is_dir(), path
        assert root not in self.trees or self.trees[root] == names
        self.trees[root] = names

    def recheck(self):
        for path in tuple(self.files):
            self.capture(path)
        for path in self.absent_paths:
            assert not os.path.lexists(path), path
        for root, names in self.trees.items():
            assert {str(p.relative_to(root)) for p in root.rglob("*") if not p.is_dir()} == names

    def identities(self):
        return {str(p): row for p, row in sorted(self.files.items())}


def module(name, path, raw, namespace=None):
    result = ModuleType(name)
    result.__file__ = str(path)
    if namespace:
        result.__dict__.update(namespace)
    exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    return result


class Commands:
    def __init__(self, output, guard):
        self.root = output / "commands"
        self.root.mkdir()
        self.guard = guard
        self.rows = []

    def run(self, label, argv, *, cwd=None, body=None, timeout=180, env=None):
        argv = list(map(str, argv))
        tool = Path(argv[0]) if "/" in argv[0] else Path(shutil.which(argv[0]))
        tool = tool.resolve(strict=True)
        self.guard.capture(tool)
        before = time.monotonic()
        selected_environment = None if env is None else {name: env[name] for name in (
            "RUSTC", "CARGO_BUILD_JOBS", "PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME",
            "TMPDIR", "LANG", "LC_ALL") if name in env}
        row = dict(label=label, argv=argv, executable=dict(path=str(tool), **self.guard.files[tool]),
                   cwd=str(cwd or Path.cwd()), timeout_seconds=timeout,
                   build_environment=selected_environment, check=False)
        if body is not None:
            row["stdin"] = self.evidence(label + ".stdin", body)
        result = subprocess.run(argv, input=body, stdin=subprocess.DEVNULL if body is None else None,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, timeout=timeout, env=env)
        row.update(returncode=result.returncode, elapsed_seconds=time.monotonic() - before,
                   stdout=self.evidence(label + ".stdout", result.stdout),
                   stderr=self.evidence(label + ".stderr", result.stderr))
        self.rows.append(row)
        assert result.returncode == 0, (label, result.stderr.decode(errors="replace"))
        return result.stdout

    def evidence(self, name, raw):
        path = self.root / name
        with path.open("xb") as stream:
            stream.write(raw)
        return dict(path=str(path), **pin(self.guard.capture(path)))


def selected_source(text, names):
    tree = ast.parse(text)
    pieces = []
    for name in names:
        matches = [node for node in tree.body if
            isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == name or
            isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)]
        assert len(matches) == 1, name
        pieces.append(ast.get_source_segment(text, matches[0]))
    return "\n\n".join(pieces) + "\n"


def loader(runtime, guard):
    path = runtime / (TESTS + "qualify_controller_startup.py")
    raw = guard.capture(path)
    assert pin(raw)["sha256"] == ORIGINALS[TESTS + path.name]
    selected = selected_source(raw.decode(), ("LOADER_PIN", "load_images"))
    reader = module("status_helpers_original_loader", path, selected,
                    dict(json=json, ModuleType=ModuleType, sha=lambda b: pin(b)["sha256"]))
    return reader, dict(full_file=pin(raw), selected=pin(selected.encode()))


def construct(args, guard, commands):
    root = args.runtime
    author = module("status_helpers_author", args.source / "author_observation_status_helpers.py",
                    guard.capture(args.source / "author_observation_status_helpers.py"))
    for name, expected in author.REFERENCES.items():
        assert pin(guard.capture(root / name))["sha256"] == expected
    for name, expected in author.STANDARD.items():
        assert pin(guard.capture(args.rust_std / name))["sha256"] == expected
    for name, expected in ORIGINALS.items():
        assert pin(guard.capture(root / name))["sha256"] == expected
    for name in ("scripts/hia_native_loader.py", "scripts/public_hia_service_compiler.py",
                 "native/public_hia_service_compiler.json", "Cargo.toml", "Cargo.lock",
                 "src/mcp/hia_helper_process.rs", "src/mcp/hia_contract.rs", "src/mcp/hia_tool_catalog.json"):
        guard.capture(root / name)
    staged = sorted(args.authored.iterdir())
    assert {p.name for p in staged} == {author.PREFIX + s for s in (".hepta", ".pseudo", "_composition.json")}
    expected = {p.name: guard.capture(p) for p in staged}
    generated = args.output / "regenerated"
    commands.run("normal-author", [sys.executable, "-I", "-B", args.source / "author_observation_status_helpers.py",
        "--runtime", root, "--hepta", args.hepta, "--rust-std", args.rust_std, "--output", generated], timeout=180)
    assert {p.name for p in generated.iterdir()} == set(expected)
    for name, raw in expected.items():
        assert guard.capture(generated / name) == raw
    compiler_path = root / "scripts/public_hia_service_compiler.py"
    cm = module("status_helpers_original_cold", compiler_path, guard.capture(compiler_path))
    compiler = cm.CurrentServiceCompiler(root, args.hepta, args.cold, args.output)
    guard.capture(args.output / "COMPILER_ADMISSION.json")
    sources = {name: root / PREFIX / relative for name, relative in SOURCES.items()}
    sources["sha256"] = args.hepta / "examples/hia_bootstrap/sha256.hepta"
    sources["status_helpers"] = generated / (author.PREFIX + ".hepta")
    components = {}
    for name, path in sources.items():
        raw = guard.capture(path)
        manifest = compiler.compile("observation-status-helpers-" + name, path)
        manifest_raw = guard.capture(manifest)
        meta = json.loads(manifest_raw)
        assert guard.capture(manifest.parent / meta["source"]) == raw
        image = guard.capture(manifest.parent / meta["image"])
        assert meta["source_sha256"] == pin(raw)["sha256"] and meta["image_sha256"] == pin(image)["sha256"]
        build = json.loads(guard.capture(manifest.parent / "build.json"))
        assert build["compiler_dependency"] == compiler.identity
        guard.tree(manifest.parent)
        components[name] = dict(source=pin(raw), source_path=str(path),
            manifest=str(manifest.relative_to(args.output)), manifest_identity=pin(manifest_raw), image_identity=pin(image))
    compiler._recheck()
    guard.recheck()
    construction = dict(schema="hepta.runtime.status-helpers-native-construction.v1", status="PASS",
        public_route_qualified=False, author_regeneration_exact=True, components=components,
        compiler_admission=pin(guard.capture(args.output / "COMPILER_ADMISSION.json")))
    write(args.output / "CONSTRUCTION.json", construction)
    guard.capture(args.output / "CONSTRUCTION.json")
    reader, selection = loader(root, guard)
    images = reader.load_images(root, args.output)
    for name, image in images.items():
        assert pin(ctypes.string_at(image._address, image._size)) == components[name]["image_identity"]
    return compiler, images, construction, selection


def original_startup(args, guard, images, library):
    # Execute exact complete class/functions, without importing unrelated test gates.
    binding_path = args.runtime / (TESTS + "qualify_binding.py")
    bt = guard.capture(binding_path).decode()
    helpers = selected_source(bt, ("pack", "sha", "word", "exact_item"))
    base = dict(ctypes=ctypes, fcntl=fcntl, hashlib=hashlib, json=json, mmap=mmap, os=os,
                Path=Path, stat=stat, struct=struct, ModuleType=ModuleType,
                PTR=ctypes.c_void_p, SIZE=ctypes.c_uint64)
    bound = module("status_helpers_original_binding", binding_path, helpers, base)
    base.update({name: getattr(bound, name) for name in ("pack", "sha", "word", "exact_item")})
    rp = args.runtime / (TESTS + "qualify_controller_role_file.py")
    role = module("status_helpers_original_identity", rp,
        selected_source(guard.capture(rp).decode(), ("image_identity",)), base)
    sp = args.runtime / (TESTS + "qualify_controller_startup.py")
    st = guard.capture(sp).decode()
    startup_text = selected_source(st, ("LOADER_PIN", "TABLE", "INVALID", "SHORT", "CALL", "GROW", "NO_FD",
        "Guarded", "load_images", "Startup", "logical_roles", "make_release", "write_manifest"))
    startup = module("status_helpers_original_startup", sp, startup_text, base | {"role": role})
    cp = args.runtime / (TESTS + "qualify_startup_carrier.py")
    carrier_text = selected_source(guard.capture(cp).decode(), ("Mapping", "Carrier"))
    old = "self.images = startup.load_images(runtime,build)"
    assert carrier_text.count(old) == 1
    derived = carrier_text.replace(old, "self.images = _admitted_images")
    assert derived.replace("self.images = _admitted_images", old) == carrier_text
    carrier = module("status_helpers_original_carrier", cp, derived,
                     base | {"startup": startup, "_admitted_images": images})
    catalog = guard.capture(args.runtime / "src/mcp/hia_tool_catalog.json")
    receipt = json.loads(guard.capture(args.runtime / PREFIX / "staged/public_process_controller_startup_v1_composition.json"))
    instance = carrier.Carrier(args.runtime, args.output, library, receipt, catalog)
    proof = dict(binding=pin(helpers.encode()), identity=pin(selected_source(guard.capture(rp).decode(), ("image_identity",)).encode()),
        startup=pin(startup_text.encode()), carrier_before=pin(carrier_text.encode()), carrier_after=pin(derived.encode()),
        sole_constructor_image_reuse_inverse_exact=True, actual_original_startup_C=True)
    return startup, instance, proof, bound.exact_item


def elf_domain(raw):
    assert raw[:5] == b"\x7fELF\x02"
    offset = struct.unpack_from("<Q", raw, 40)[0]
    size, count, name_index = struct.unpack_from("<HHH", raw, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + size * i) for i in range(count)]
    strings = raw[sections[name_index][4]:sections[name_index][4] + sections[name_index][5]]
    allocated = [(strings[s[0]:].split(b"\0", 1)[0].decode(), s[2], s[5]) for s in sections if s[2] & 2 and s[5]]
    assert len(allocated) == 1 and allocated[0][:2] == (".text", 6), allocated
    return allocated


def build_libraries(args, guard, commands):
    tools = {name: Path(shutil.which(name)).resolve(strict=True) for name in ("as", "ld", "cc", "readelf", "nm", "objcopy")}
    for name, path in tools.items():
        commands.run("version-" + name, [path, "--version"], timeout=30)
    source = args.source / "observation_status_helpers_native_bridge.S"
    obj = args.output / "status-helpers.o"
    commands.run("assemble-production", [tools["as"], "--64", "-o", obj, source], timeout=30)
    guard.capture(obj)
    elf = args.output / "status-helpers-production.elf"
    commands.run("link-production", [tools["ld"], "-nostdlib", "-static", "--no-dynamic-linker", "-z", "noexecstack",
        "-e", "runtime_observation_status_helpers_selected", "-Ttext=0x100000", "-o", elf, obj], timeout=30)
    raw = guard.capture(elf)
    allocated = elf_domain(raw)
    headers = commands.run("production-headers", [tools["readelf"], "-lW", elf], timeout=30)
    relocs = commands.run("production-relocations", [tools["readelf"], "-rW", elf], timeout=30)
    dynamic = commands.run("production-dynamic", [tools["readelf"], "-dW", elf], timeout=30)
    undefined = commands.run("production-undefined", [tools["nm"], "-u", elf], timeout=30)
    assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
    assert b"There are no relocations" in relocs and b"There is no dynamic section" in dynamic and not undefined
    text = args.output / "status-helpers-production.text"
    commands.run("production-text", [tools["objcopy"], "--only-section=.text", "-O", "binary", elf, text], timeout=30)
    guard.capture(text)
    inputs = [args.runtime / PREFIX / name for name in
              ("controller_startup_carrier.c", "controller_startup_bridge.S", "controller_role_file_bridge.S")]
    inputs += [source, args.source / "status_helpers_native_test_support.c"]
    for path in inputs:
        guard.capture(path)
    for path in (args.source / "observation_status_helpers_native_bridge.h",
                 args.runtime / PREFIX / "borrowed_bytes_carrier.h"):
        guard.capture(path)
    # Bind the actual preprocessor's complete system/local header closure before
    # compiling either C input. This is a read-only compiler dependency query.
    for index, path in enumerate(p for p in inputs if p.suffix == ".c"):
        dependencies = commands.run("headers-" + str(index), [tools["cc"], "-M", "-MT", "hia_input",
            "-I", args.source, "-I", args.runtime / PREFIX, path], timeout=30)
        text_dependencies = dependencies.decode().replace("\\\n", " ")
        assert text_dependencies.startswith("hia_input:")
        for name in shlex.split(text_dependencies.split(":", 1)[1]):
            guard.capture(Path(name).resolve(strict=True))
    for name in ("cc1", "collect2"):
        path = commands.run("actual-" + name, [tools["cc"], "-print-prog-name=" + name], timeout=30).decode().strip()
        guard.capture(Path(path).resolve(strict=True))
    library = args.output / "status-helpers-test.so"
    commands.run("link-test-carrier", [tools["cc"], "-shared", "-fPIC", "-Wl,-z,noexecstack", "-Wall", "-Wextra",
        "-Werror", "-I", args.source, "-I", args.runtime / PREFIX, "-o", library, *inputs], timeout=30)
    guard.capture(library)
    # A real ELF fixture consumed by both original installation implementations.
    assembly = args.output / "installed-helper.S"
    assembly.write_text(".global _start\n.text\n_start:\n mov $41,%edi\n mov $60,%eax\n syscall\n")
    guard.capture(assembly)
    binary = args.output / "installed-helper.elf"
    commands.run("build-installed-helper", [tools["cc"], "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start",
        assembly, "-o", binary], timeout=30)
    helper = guard.capture(binary)
    return library, helper, dict(elf=dict(path=str(elf), **pin(raw)), text=dict(path=str(text), **pin(guard.capture(text))),
        allocated=allocated, no_interpreter_no_dynamic_dependencies_no_relocations_no_static_writable_storage=True,
        test_library_not_production=pin(guard.capture(library)))


def rust_oracle(args, guard, commands, exact_item):
    root = args.runtime
    releases = guard.capture(root / "src/mcp/hia_controller_release.rs").decode()
    helpers = guard.capture(root / "src/mcp/hia_helper_process.rs").decode()
    contract = guard.capture(root / "src/mcp/hia_contract.rs").decode()
    request = guard.capture(root / "src/mcp/hia_request_prepare.rs").decode()
    wire = guard.capture(root / "src/mcp/hia_wire_candidate.rs").decode()
    role_text = guard.capture(root / (TESTS + "qualify_controller_role_file.py")).decode()
    tree = ast.parse(role_text)
    node, = [n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "RUST" for t in n.targets)]
    template = ast.literal_eval(node.value).split("\nfn observe(", 1)[0]
    stock = releases[releases.index("const CATALOG:"):releases.index("\n\tfn native_job_pin(")]
    stock += "\n}\n" + exact_item(releases, "fn native_job_limit(")
    sealed = exact_item(helpers, "const SEALS:", "F_SEAL_WRITE;") + "\n" + exact_item(helpers, "pub(super) fn sealed(")
    template = template.replace("CONTRACT_SHA", exact_item(contract, "pub(super) fn sha256("))
    template = template.replace("STOCK_SEALED", sealed).replace("STOCK_LOAD", stock)
    fragments = {}
    def item(label, text, start, end="\n}"):
        value = exact_item(text, start, end)
        fragments[label] = value
        return value.replace("pub(super) ", "pub(crate) ")
    parts = [item("install", releases, "pub fn install("),
        item("release_name", releases, "fn release_name("),
        item("admitted_image", releases, "fn admitted_image<"),
        item("selected", releases, "pub(super) fn selected("),
        item("image", releases, "pub(super) fn image(")]
    parts.append("mod hia_controller_release { pub(crate) use crate::{image,selected}; }")
    wire_parts = [item(name, wire, start) for name, start in (
        ("wire_image_selected", "pub(super) fn image_selected("),
        ("wire_read_regular", "fn read_regular("), ("wire_admit_executable", "pub(super) fn admit_executable("))]
    parts.append("mod hia_wire_candidate { use super::*; const BINARY_MAX:usize=1<<20;\n" + "\n".join(wire_parts) + "\n}")
    parts.append("use hia_wire_candidate::admit_executable;")
    for name in ("JOB_POLL_PATH", "JOB_POLL_SHA", "JOB_WITNESS_PATH", "JOB_WITNESS_SHA",
                 "JOB_TERMINAL_PATH", "JOB_TERMINAL_SHA", "JOB_LIFECYCLE_PATH", "JOB_LIFECYCLE_SHA", "JOB_TERMINAL_RECEIPT_PATH"):
        parts.append(item(name, request, "const " + name + ":", ";"))
    parts += [item("unavailable", request, "#[derive(Debug)]\npub(super) enum JobStatusUnavailable"),
              item("unavailable_display", request, "impl std::fmt::Display for JobStatusUnavailable"),
              item("unavailable_error", request, "impl std::error::Error for JobStatusUnavailable", "{}")]
    for name in ("job_witness_image", "job_terminal_image", "job_lifecycle_image"):
        parts.append(item(name, request, "pub(super) fn " + name + "("))
    poll = exact_item(request, "async fn job_poll(")
    begin = poll.index("\tstatic IMAGE:")
    end = poll.index("\t// Copy an opaque bounded prefix;")
    prefix = poll[begin:end]
    fragments["job_poll_image_exact_initialization_prefix"] = prefix
    parts.append("fn job_poll_image()->Result<&'static File> {\n" + prefix + "\tOk(image)\n}")
    receipt = exact_item(request, "pub(super) async fn job_terminal_state_from_receipt(")
    begin = receipt.index("\tlet image =")
    end = receipt.index("\tlet (status, output)", begin)
    prefix = receipt[begin:end]
    fragments["raw_receipt_exact_acquisition_prefix"] = prefix
    # The original `super::` resolves to the root's installed controller module.
    parts.append("mod receipt_acquisition { use super::*;\n pub(crate) fn raw()->Result<File> {\n"
                 "use JobStatusUnavailable::Terminal;\n" + prefix + "Ok(image)\n}\n}\nuse receipt_acquisition::raw as raw_receipt_image;")
    driver = guard.capture(args.source / "status_helpers_original_driver.rs").decode()
    assert driver.count("ORIGINAL_ITEMS") == 2
    driver = driver.replace("\nORIGINAL_ITEMS\n", "\n" + "\n".join(parts) + "\n")
    raw = (template + "\n" + driver).encode()
    output = args.output / "rust-oracle"
    source = output / "src"
    source.mkdir(parents=True)
    (source / "main.rs").write_bytes(raw)
    (source / "hia_tool_catalog.json").write_bytes(guard.capture(root / "src/mcp/hia_tool_catalog.json"))
    guard.tree(source)
    lock = guard.capture(root / "Cargo.lock")
    original_packages = {(p["name"], p["version"], p.get("checksum")) for p in tomllib.loads(lock.decode())["package"]}
    declared = tomllib.loads(guard.capture(root / "Cargo.toml").decode())
    dependencies = []
    for name in ("anyhow", "serde", "serde_json", "sha2", "libc"):
        value = declared["target"]["cfg(unix)"]["dependencies"][name] if name == "libc" else declared["dependencies"][name]
        requirement = value if isinstance(value, str) else value["version"]
        versions = [version for n, version, _ in original_packages if n == name and version.startswith(requirement)]
        assert len(versions) == 1
        attributes = 'version = "=' + versions[0] + '"'
        if isinstance(value, dict):
            attributes += ", features = " + json.dumps(value.get("features", []))
            if not value.get("default-features", True):
                attributes += ", default-features = false"
        dependencies.append(name + " = { " + attributes + " }")
    manifest = output / "Cargo.toml"
    manifest.write_text('[package]\nname="original-status-helpers"\nversion="0.0.0"\nedition="2024"\n[dependencies]\n' + "\n".join(dependencies) + "\n")
    guard.capture(manifest)
    (output / "Cargo.lock").write_bytes(lock)
    commands.evidence("original-Cargo.lock", lock)
    sysroot = args.rust_std.parents[6]
    rustc, cargo = sysroot / "bin/rustc", sysroot / "bin/cargo"
    versions = {}
    for name, tool in (("rustc", rustc), ("cargo", cargo)):
        data = commands.run(name + "-version", [tool, "--version", "--verbose"], timeout=30)
        assert b"1.95.0" in data
        versions[name] = dict(path=str(tool), identity=pin(guard.capture(tool)), version=data.decode())
    assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in versions["rustc"]["version"]
    actual_root = commands.run("rust-sysroot", [rustc, "--print", "sysroot"], timeout=30).decode().strip()
    assert Path(actual_root).resolve(strict=True) == sysroot
    for p in (sysroot / "lib/rustlib/x86_64-unknown-linux-gnu/lib").iterdir():
        if p.is_file():
            guard.capture(p.resolve(strict=True))
    for p in (sysroot / "lib").glob("*.so*"):
        guard.capture(p.resolve(strict=True))
    env = dict(os.environ, RUSTC=str(rustc), CARGO_BUILD_JOBS="1")
    for name in tuple(env):
        assert not (name.startswith(("CARGO_PROFILE_", "CARGO_TARGET_")) or name in
            ("RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP")) or not env[name], name
    config_directories = [p / ".cargo" for p in (output, *output.parents)]
    config_directories.append(Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))))
    for c in config_directories:
        for name in ("config", "config.toml"):
            path = c / name
            if os.path.lexists(path):
                config = tomllib.loads(guard.capture(path).decode())
                assert not set(config) & {"profile", "target", "env"}
                assert not set(config.get("build", {})) & {"rustc", "rustc-wrapper", "rustc-workspace-wrapper", "rustflags", "target"}
            else:
                guard.absent(path)
    metadata = json.loads(commands.run("cargo-metadata", [cargo, "metadata", "--offline", "--format-version", "1"], cwd=output, timeout=180, env=env))
    derived_lock = guard.capture(output / "Cargo.lock")
    assert all((p["name"], p["version"], p.get("checksum")) in original_packages
               for p in tomllib.loads(derived_lock.decode())["package"] if "source" in p)
    packages = []
    for package in metadata["packages"]:
        path = Path(package["manifest_path"]).resolve(strict=True)
        if package.get("source"):
            guard.tree(path.parent)
        else:
            guard.capture(path)
        packages.append(dict(id=package["id"], manifest=str(path)))
    built = commands.run("cargo-build", [cargo, "build", "--offline", "--locked", "--message-format=json", "-vv"], cwd=output, timeout=300, env=env)
    artifacts = [json.loads(line) for line in built.splitlines() if line.startswith(b"{")]
    selected = [row for row in artifacts if row.get("reason") == "compiler-artifact" and row.get("executable")]
    assert len(selected) == 1 and selected[0]["target"]["name"] == "original-status-helpers"
    binary = Path(selected[0]["executable"]).resolve(strict=True)
    assert binary == output / "target/debug/original-status-helpers"
    guard.tree(output / "target")
    proof = dict(original_items={name: pin(value.encode()) for name, value in fragments.items()},
        whole_release_loader_and_sealed_original=True, actual_original_once_lock_prefixes=True,
        poll_and_raw_prefix_only_no_helper_execution=True, generated_source=pin(raw),
        compiler=versions, sysroot=str(sysroot), manifest=pin(guard.capture(manifest)),
        derived_lock=pin(derived_lock), selected_packages=packages, actual_metadata=metadata,
        cargo_artifact=selected[0], actual_rustc_commands_retained_in_build_stderr=True,
        binary=dict(path=str(binary), **pin(guard.capture(binary))))
    return binary, proof
