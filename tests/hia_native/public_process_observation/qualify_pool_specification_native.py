#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fresh complete cold construction and original Specification comparison."""
import argparse
import ast
from collections import Counter
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import stat
import struct
import sys
import time
import tomllib
import traceback
from types import ModuleType

P = "authoring/public_process_v1/"
T = "tests/hia_native/public_process_observation/"
SUPPORT_SHA = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"


def constants(text, names):
    tree = ast.parse(text)
    definitions = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assert target.id not in definitions
                    definitions[target.id] = node.value
    def value(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return value(definitions[node.id])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return value(node.left) + value(node.right)
        if isinstance(node, ast.Dict):
            return {value(k): value(v) for k, v in zip(node.keys, node.values, strict=True)}
        raise ValueError("unsupported static constant expression")
    return {name: value(definitions[name]) for name in names}


def original(args, guard, commands, support):
    root = args.runtime
    raw = guard.capture(root / (T + "build_pool_profile_oracle.py"))
    base = support.module("pool_specification_original_builder", root / (T + "build_pool_profile_oracle.py"), raw)
    profile = guard.capture(root / base.PROFILE)
    config = guard.capture(root / base.CONFIG)
    assert support.pin(profile)["sha256"] == base.PROFILE_SHA
    assert support.pin(config)["sha256"] == base.CONFIG_SHA
    bridge = guard.capture(args.source / (T + "pool_profile_specification_original_bridge.rs"))
    crate = args.output / "original"
    source = crate / "src/mcp/runtime"
    source.mkdir(parents=True)
    (source / "profile.rs").write_bytes(profile + b"\n" + bridge)
    selected = base.function_bytes(config)
    main = base.MAIN_BEFORE.encode() + selected + base.MAIN_AFTER.encode()
    (crate / "src/main.rs").write_bytes(main)
    manifest = guard.capture(root / (T + "pool_profile_original_Cargo.toml"))
    lock = guard.capture(root / (T + "pool_profile_original_Cargo.lock"))
    (crate / "Cargo.toml").write_bytes(manifest)
    (crate / "Cargo.lock").write_bytes(lock)
    guard.tree(crate / "src")
    guard.capture(crate / "Cargo.toml")
    guard.capture(crate / "Cargo.lock")
    # The original small crate and its lock, features and complete Rust profile
    # remain unchanged. This gate adds actual compiler/package/source custody.
    versions = {}
    for name in ("rustc", "cargo"):
        tool = args.rust_toolchain / "bin" / name
        version = commands.run(name + "-version", [tool, "--version", "--verbose"], timeout=30).decode()
        assert "1.95.0" in version
        versions[name] = dict(path=str(tool), identity=support.pin(guard.capture(tool)), version=version)
    assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in versions["rustc"]["version"]
    rustc, cargo = (args.rust_toolchain / "bin" / name for name in ("rustc", "cargo"))
    selected_root = commands.run("rust-sysroot", [rustc, "--print", "sysroot"], timeout=30).decode().strip()
    assert Path(selected_root).resolve(strict=True) == args.rust_toolchain
    for directory in (args.rust_toolchain / "lib", args.rust_toolchain / "lib/rustlib/x86_64-unknown-linux-gnu/lib"):
        for path in directory.iterdir():
            if path.is_file():
                guard.capture(path.resolve(strict=True))
    env = dict(os.environ, RUSTC=str(rustc), CARGO_BUILD_JOBS="1")
    for name in tuple(env):
        assert not (name.startswith(("CARGO_PROFILE_", "CARGO_TARGET_")) or name in
            ("RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP")) or not env[name], name
    directories = [p / ".cargo" for p in (crate, *crate.parents)]
    directories.append(Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))))
    for directory in directories:
        for name in ("config", "config.toml"):
            path = directory / name
            if os.path.lexists(path):
                value = tomllib.loads(guard.capture(path).decode())
                assert not set(value) & {"profile", "target", "env"}
                assert not set(value.get("build", {})) & {"rustc", "rustc-wrapper", "rustc-workspace-wrapper", "rustflags", "target"}
            else:
                guard.absent(path)
    metadata = json.loads(commands.run("cargo-metadata", [cargo, "metadata", "--locked", "--offline", "--format-version", "1"], cwd=crate, env=env))
    for package in metadata["packages"]:
        path = Path(package["manifest_path"]).resolve(strict=True)
        if package.get("source"):
            guard.tree(path.parent)
        else:
            guard.capture(path)
    built = commands.run("cargo-build", [cargo, "build", "--locked", "--offline", "--message-format=json", "-vv"], cwd=crate, env=env, timeout=300)
    artifacts = [json.loads(line) for line in built.splitlines() if line.startswith(b"{")]
    selected_artifacts = [row for row in artifacts if row.get("reason") == "compiler-artifact" and row.get("executable")]
    assert len(selected_artifacts) == 1 and selected_artifacts[0]["target"]["name"] == "hia-pool-profile-original-oracle"
    binary = Path(selected_artifacts[0]["executable"]).resolve(strict=True)
    assert binary == crate / "target/debug/hia-pool-profile-original-oracle"
    assert guard.capture(crate / "Cargo.lock") == lock
    guard.tree(crate / "target")
    return binary, dict(complete_original_profile=support.pin(profile), complete_original_prefix_retained=True,
        bridge=support.pin(bridge), main=support.pin(main), original_valid_name=support.pin(selected),
        installed_configuration_stub_always_refuses=True, manifest=support.pin(manifest), lock=support.pin(lock),
        compiler=versions, packages=metadata, cargo_artifact=selected_artifacts[0],
        binary=dict(path=str(binary), **support.pin(guard.capture(binary))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "rust-toolchain", "source", "support", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    for name in ("runtime", "hepta", "cold", "rust_toolchain", "source", "support"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700)
    os.umask(0o022)
    temporary = a.output / "tmp"
    temporary.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(temporary)
    start = time.monotonic()
    report = dict(schema="hepta.runtime.pool-specification-complete-native.v1", status="FAIL",
        full_profile_qualified=False, public_pool_qualified=False, installed_configuration_qualified=False)
    raw = a.support.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SUPPORT_SHA
    support = ModuleType("pool_specification_custody")
    support.__file__ = str(a.support)
    exec(compile(raw, str(a.support), "exec", dont_inherit=True), support.__dict__)
    guard, images, compiler, native = support.Guard(), {}, None, None
    commands = support.Commands(a.output, guard)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support)
        guard.capture(Path(__file__))
        guard.capture(Path(sys.executable).resolve(strict=True))
        guard.tree(a.source)
        author_path = a.source / (P + "author_pool_profile_specification.py")
        author_raw = guard.capture(author_path)
        pins = constants(author_raw.decode(), ("PINS",))["PINS"]
        for name, expected in pins.items():
            assert support.pin(guard.capture(a.runtime / name))["sha256"] == expected, name
        assert guard.capture(a.source / "authoring/public_publication_v1/source_support.py") == guard.capture(a.runtime / "authoring/public_publication_v1/source_support.py")
        authored = a.output / "authored"
        replay = a.output / "authored-replay"
        for label, output in (("author", authored), ("author-replay", replay)):
            commands.run(label, [sys.executable, "-I", "-B", author_path, "--runtime", a.runtime,
                "--hepta", a.hepta, "--output", output], timeout=180)
            guard.tree(output)
        assert {p.name: guard.capture(p) for p in authored.iterdir()} == {p.name: guard.capture(p) for p in replay.iterdir()}
        stem = "public_process_pool_profile_specification_v1"
        source = authored / (stem + ".hepta")
        composition = json.loads(guard.capture(authored / (stem + "_composition.json")))
        assert composition["source"]["source"] == support.pin(guard.capture(source))
        compiler_path = a.runtime / "scripts/public_hia_service_compiler.py"
        cm = support.module("pool_specification_full_cold_compiler", compiler_path, guard.capture(compiler_path))
        compiler = cm.CurrentServiceCompiler(a.runtime, a.hepta, a.cold, a.output)
        manifest = compiler.compile("pool-profile-specification", source)
        meta = json.loads(guard.capture(manifest))
        image = guard.capture(manifest.parent / meta["image"])
        assert guard.capture(manifest.parent / meta["source"]) == guard.capture(source)
        assert meta["source_sha256"] == support.pin(guard.capture(source))["sha256"]
        assert meta["image_sha256"] == support.pin(image)["sha256"]
        assert json.loads(guard.capture(manifest.parent / "build.json"))["compiler_dependency"] == compiler.identity
        guard.tree(manifest.parent)
        components = {"pool_profile_specification": dict(source=support.pin(guard.capture(source)),
            manifest=str(manifest.relative_to(a.output)), manifest_identity=support.pin(guard.capture(manifest)),
            image_identity=support.pin(image))}
        support.write(a.output / "CONSTRUCTION.json", dict(status="PASS", public_route_qualified=False, components=components,
            compiler_admission=support.pin(guard.capture(a.output / "COMPILER_ADMISSION.json"))))
        guard.capture(a.output / "CONSTRUCTION.json")
        reader, loader_proof = support.loader(a.runtime, guard)
        guard.capture(a.runtime / "scripts/hia_native_loader.py")
        images = reader.load_images(a.runtime, a.output)
        assert set(images) == {"pool_profile_specification"}
        assert ctypes.string_at(images["pool_profile_specification"]._address, images["pool_profile_specification"]._size) == image
        sp = a.runtime / (T + "qualify_controller_startup.py")
        selected_guarded = support.selected_source(guard.capture(sp).decode(), ("Guarded",))
        guarded = support.module("pool_spec_original_guarded", sp, selected_guarded, dict(ctypes=ctypes, mmap=mmap, os=os))
        qp = a.source / (T + "qualify_pool_profile_specification.py")
        qt = guard.capture(qp).decode()
        selected = support.selected_source(qt, ("INVALID", "SHORT", "DATA", "MESSAGE", "LIMIT", "MAX_DIAGNOSTIC_BYTES",
            "OUTPUT_CAPACITY", "FIELDS", "KINDS", "pin", "encoded", "fixture_cases", "native_request", "Native"))
        owner = support.module("pool_specification_original_cases", qp, selected,
            dict(ctypes=ctypes, hashlib=hashlib, json=json, random=random, struct=struct, Guarded=guarded.Guarded))
        cases = owner.fixture_cases()
        assert len(cases) == 863
        old_path = a.source / "original-qualify_pool_profile_specification.py"
        old_selected = support.selected_source(guard.capture(old_path).decode(), ("FIELDS", "LIMIT", "encoded", "fixture_cases"))
        old = support.module("pool_specification_retained861", old_path, old_selected,
            dict(json=json, random=random, struct=struct))
        assert len(old.fixture_cases()) == 861 and old.fixture_cases() == cases[:861]
        binary, original_proof = original(a, guard, commands, support)
        request = b"".join(owner.encoded(dict(raw=row["raw"].hex())) + b"\n" for row in cases)
        output = commands.run("original-complete-corpus", [binary], cwd=a.runtime, body=request, timeout=180)
        expected = [json.loads(line) for line in output.splitlines()]
        assert len(expected) == len(cases)
        native = owner.Native(images["pool_profile_specification"])
        rows = []
        for case, before in zip(cases, expected, strict=True):
            after = native.observe(case["raw"])
            row = dict(case=case["name"], group=case["group"], input=support.pin(case["raw"]), original=before, native=after)
            rows.append(row)
            assert after == before, row
        boundary = [row for row in cases if row["group"] == "diagnostic-boundary"]
        controls, control_calls = native.controls(cases[0]["raw"], b'{"ssh_config":1.5}', boundary)
        assert len(controls) == 40 and control_calls == 45 and native.calls == 908
        messages = [len(row["error"].encode()) for row in expected if not row["ok"]]
        assert max(messages) == owner.MAX_DIAGNOSTIC_BYTES == 1572930
        comparison = b"".join(owner.encoded(row) + b"\n" for row in rows)
        comparison_path = a.output / "comparison.ndjson"
        comparison_path.write_bytes(comparison)
        guard.capture(comparison_path)
        support.write(a.output / "CONTROLS.json", controls)
        guard.capture(a.output / "CONTROLS.json")
        support.write(a.output / "ORIGINAL.json", original_proof)
        guard.capture(a.output / "ORIGINAL.json")
        support.write(a.output / "COMMANDS.json", commands.rows)
        assert json.loads(guard.capture(a.output / "COMMANDS.json")) == commands.rows
        compiler._recheck()
        assert ctypes.string_at(images["pool_profile_specification"]._address, images["pool_profile_specification"]._size) == image
        guard.recheck()
        report.update(status="PASS", comparison_count=len(cases), original861_preserved_byte_exact=True,
            groups=dict(Counter(row["group"] for row in cases)), controls=controls, control_calls=control_calls,
            native_calls=native.calls, maximum_diagnostic_bytes=max(messages), full_u64_status=True,
            components=components, original=original_proof, loader=loader_proof,
            selected_observer=support.pin(selected.encode()), selected_guarded=support.pin(selected_guarded.encode()),
            comparison=dict(path=str(comparison_path), **support.pin(comparison)),
            all_inputs_terminal_reread=True, actual_image_terminal_reread=True,
            inputs=guard.identities(), source_trees={str(path): sorted(names) for path, names in guard.trees.items()})
    except BaseException:
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        if native is not None:
            native.close()
        for image in images.values():
            image.close()
        report["elapsed_seconds"] = time.monotonic() - start
        support.write(a.output / "RESULT.json", report)
        print(json.dumps(dict(status=report["status"], comparisons=report.get("comparison_count"), elapsed=report["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
