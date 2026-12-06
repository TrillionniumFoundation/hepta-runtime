#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normal complete-cold agent image and freestanding carrier construction."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import time
import traceback
from types import ModuleType

SUPPORT = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
P = "authoring/public_process_v1/"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "support", "runtime", "hepta", "cold", "original-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    for name in ("bundle", "support", "runtime", "hepta", "cold", "original_report"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700)
    os.umask(0o022)
    temporary = a.output / "tmp"
    temporary.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(temporary)
    raw = a.support.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SUPPORT
    support = ModuleType("pool_agent_image_custody")
    support.__file__ = str(a.support)
    exec(compile(raw, str(a.support), "exec", dont_inherit=True), support.__dict__)
    guard = support.Guard()
    commands = support.Commands(a.output, guard)
    result = dict(schema="hepta.runtime.pool-agent-native-images.v1", status="FAIL",
        full_profile_behavior_qualified=False, actual_installed_query_qualified=False,
        agent_lookup_qualified=False, public_pool_qualified=False)
    started = time.monotonic()
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(Path(__file__))
        guard.capture(a.support)
        guard.capture(Path(sys.executable).resolve(strict=True))
        bundle = json.loads(guard.capture(a.bundle))
        assert bundle["schema"] == "hepta.runtime.pool-agent-source-bundle.v1"
        source = a.output / "source"
        source.mkdir(mode=0o700)
        for name, row in bundle["files"].items():
            path = source / name
            assert not Path(name).is_absolute() and ".." not in Path(name).parts
            raw = row["text"].encode()
            assert support.pin(raw) == row["identity"]
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(raw)
            path.chmod(0o644)
            guard.capture(path)
        guard.tree(source)
        authored = a.output / "authored"
        authored.mkdir()
        members = {}
        authors = (
            ("directory", "pool_profile_directory"),
            ("policy", "pool_profile_policy"),
        )
        for role, stem in authors:
            path = source / ("author_" + stem + ".py")
            author = support.module("pool_capability_author_" + role, path, guard.capture(path))
            references = getattr(author, "PINS", getattr(author, "REFERENCES", None))
            assert isinstance(references, dict)
            for name, digest in references.items():
                assert support.pin(guard.capture(a.runtime / name))["sha256"] == digest, name
            first = author.derive(a.runtime, a.hepta)
            second = author.derive(a.runtime, a.hepta)
            assert first == second
            image_source = authored / (role + ".hepta")
            image_source.write_bytes(first[0])
            image_source.with_suffix(".json").write_bytes(first[1])
            guard.capture(image_source)
            guard.capture(image_source.with_suffix(".json"))
            members[role] = image_source
        original_raw = guard.capture(a.original_report)
        assert support.pin(original_raw) == dict(bytes=3844853, sha256="90da931ac119c8b4144036f23aadd70cd0276dba45a62e389472d1ea7bbebe5d")
        original = json.loads(original_raw)
        assert original["status"] == "PASS" and original["all_inputs_terminal_reread"]
        path = source / "author_pool_agent_snapshot.py"
        author = support.module("pool_agent_author", path, guard.capture(path))
        authorities = {}
        authority_paths = {}
        for name, digest in author.AUTHORITY_PINS.items():
            suffix = "/library/std/src/" + name[4:] if name.startswith("std/") else "/" + name
            selected = [p for p, row in original["inputs"].items() if p.endswith(suffix) and row["sha256"] == digest]
            assert len(selected) == 1, (name, selected)
            authorities[name] = guard.capture(Path(selected[0]))
            assert support.pin(authorities[name])["sha256"] == digest
            authority_paths[name] = selected[0]
        for name, digest in author.PINS.items():
            assert support.pin(guard.capture(a.runtime / name))["sha256"] == digest
        first = author.derive(a.runtime, a.hepta, authorities)
        second = author.derive(a.runtime, a.hepta, authorities)
        assert first == second
        target = authored / "agent.hepta"
        target.write_bytes(first[0]); target.with_suffix(".json").write_bytes(first[1])
        guard.capture(target); guard.capture(target.with_suffix(".json"))
        members["agent"] = target
        support.write(a.output / "AUTHORITIES.json", authority_paths)
        guard.capture(a.output / "AUTHORITIES.json")
        members.update(sha_stream=a.hepta / "examples/hia_bootstrap/cold_sha256_stream.hepta",
            error_text=a.runtime / "native/public_process_original_errno_v1.hepta",
            metadata=a.runtime / (P + "staged/public_process_statx_metadata_v1.hepta"))
        compiler_path = a.runtime / "scripts/public_hia_service_compiler.py"
        compiler_module = support.module("pool_capability_current_compiler", compiler_path, guard.capture(compiler_path))
        compiler = compiler_module.CurrentServiceCompiler(a.runtime, a.hepta, a.cold, a.output)
        components = {}
        for name, path in members.items():
            raw = guard.capture(path)
            manifest = compiler.compile("pool-agent-" + name.replace("_", "-"), path)
            meta = json.loads(guard.capture(manifest))
            assert guard.capture(manifest.parent / meta["source"]) == raw
            image_path = manifest.parent / meta["image"]
            image = guard.capture(image_path)
            assert meta["source_sha256"] == support.pin(raw)["sha256"]
            assert meta["image_sha256"] == support.pin(image)["sha256"]
            assert json.loads(guard.capture(manifest.parent / "build.json"))["compiler_dependency"] == compiler.identity
            guard.tree(manifest.parent)
            components[name] = dict(source=str(path), source_identity=support.pin(raw), manifest=str(manifest),
                manifest_identity=support.pin(guard.capture(manifest)), image=str(image_path), image_identity=support.pin(image))
        assert len(components) == 6
        tools = {name: Path(shutil.which(name)).resolve(strict=True) for name in ("cc", "as", "ld", "nm", "readelf", "objcopy")}
        for name, path in tools.items():
            guard.capture(path)
            commands.run("version-" + name, [path, "--version"], timeout=30)
        for name in ("cc1", "collect2"):
            raw = commands.run("actual-" + name, [tools["cc"], "-print-prog-name=" + name], timeout=30)
            guard.capture(Path(raw.decode().strip()).resolve(strict=True))
        flags = ["-std=c11", "-O2", "-ffreestanding", "-fno-builtin", "-fPIC", "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fno-ident", "-fno-tree-loop-distribute-patterns",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function"]
        translations = {}
        for stem in ("pool_profile_directory_native_bridge", "pool_agent_snapshot_native_bridge"):
            path = source / (stem + ".c")
            deps = commands.run(stem + "-headers", [tools["cc"], "-M", "-MT", "hia_input", path], timeout=30)
            deps = deps.decode().replace("\\\n", " ")
            assert deps.startswith("hia_input:")
            for name in shlex.split(deps.split(":", 1)[1]):
                guard.capture(Path(name).resolve(strict=True))
            first = a.output / (stem + ".compiler.S")
            replay = a.output / (stem + ".replay.S")
            for ordinal, output in enumerate((first, replay)):
                commands.run(stem + "-compile-" + str(ordinal), [tools["cc"], *flags, "-S", path, "-o", output], timeout=60)
                guard.capture(output)
            assert guard.capture(first) == guard.capture(replay)
            translations[stem] = dict(source=support.pin(guard.capture(path)), assembly=str(first),
                compiler_output=support.pin(guard.capture(first)), replay_identical=True)
        layout = a.output / "carrier-layout.ld"
        layout.write_text("SECTIONS { . = 0x10000; .text : ALIGN(16) { *(.text .text.* .rodata .rodata.*) } /DISCARD/ : { *(.note.GNU-stack .comment .eh_frame) } }\n")
        guard.capture(layout)
        carriers = {}
        for mode in ("production", "observed"):
            build = a.output / ("carrier-" + mode)
            build.mkdir()
            objects = []
            for stem in ("pool_profile_directory_native_bridge", "pool_agent_snapshot_native_bridge"):
                extra = ["-DHIA_POOL_AGENT_NATIVE_OBSERVED=1"] if mode == "observed" and stem == "pool_agent_snapshot_native_bridge" else []
                assembly = build / (stem + ".S")
                commands.run(mode + "-" + stem + "-compile", [tools["cc"], *flags, *extra, "-S", source / (stem + ".c"), "-o", assembly], timeout=60)
                guard.capture(assembly)
                if not extra:
                    assert guard.capture(assembly) == guard.capture(Path(translations[stem]["assembly"]))
                obj = assembly.with_suffix(".o")
                commands.run(mode + "-" + stem + "-assemble", [tools["as"], "--64", "-o", obj, assembly], timeout=30)
                guard.capture(obj); objects.append(obj)
            for stem in ("statx_availability_native_bridge", "statx_metadata_native_bridge"):
                obj = build / (stem + ".o")
                commands.run(mode + "-" + stem + "-assemble", [tools["as"], "--64", "-o", obj, source / (stem + ".S")], timeout=30)
                guard.capture(obj); objects.append(obj)
            elf = build / "carrier.elf"
            commands.run(mode + "-link", [tools["ld"], "--no-undefined", "--fatal-warnings", "-z", "noexecstack", "-T", layout,
                "-e", "runtime_pool_agent_snapshot_new_native", "-o", elf, *objects], timeout=30)
            guard.capture(elf)
            undefined = commands.run(mode + "-undefined", [tools["nm"], "-u", elf], timeout=30)
            assert not undefined.strip()
            relocations = commands.run(mode + "-relocations", [tools["readelf"], "-rW", elf], timeout=30).decode()
            assert "There are no relocations in this file." in relocations
            segments = commands.run(mode + "-segments", [tools["readelf"], "-lW", elf], timeout=30).decode()
            assert "INTERP" not in segments and "DYNAMIC" not in segments
            sections = commands.run(mode + "-sections", [tools["readelf"], "-SW", elf], timeout=30).decode()
            assert ".bss" not in sections and ".data" not in sections and ".tdata" not in sections and ".tbss" not in sections
            nm = commands.run(mode + "-symbols", [tools["nm"], "-n", "--defined-only", elf], timeout=30).decode()
            symbols = {}
            for line in nm.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[1].lower() == "t":
                    symbols[parts[2]] = int(parts[0],16) - 0x10000
            raw = build / "carrier.text"
            commands.run(mode + "-extract-text", [tools["objcopy"], "-O", "binary", "--only-section=.text", elf, raw], timeout=30)
            identity = support.pin(guard.capture(raw))
            assert all(0 <= value < identity["bytes"] for value in symbols.values())
            assert "runtime_pool_agent_snapshot_new_native" in symbols and "hia_runtime_statx_native_init" in symbols
            carriers[mode] = dict(elf=str(elf), elf_identity=support.pin(guard.capture(elf)), text=str(raw), text_identity=identity,
                symbols=symbols, single_text=True, no_interp=True, no_unresolved_relocations=True)
            guard.tree(build)
        compiler._recheck()
        for module in tuple(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if filename and Path(filename).is_file():
                path = Path(filename).resolve(strict=True)
                if path.is_relative_to(a.runtime) or path.is_relative_to(a.hepta) or path.is_relative_to(source):
                    guard.capture(path)
        support.write(a.output / "COMMANDS.json", commands.rows)
        assert json.loads(guard.capture(a.output / "COMMANDS.json")) == commands.rows
        guard.capture(a.output / "COMPILER_ADMISSION.json")
        guard.recheck()
        result.update(status="PASS", components=components, translations=translations, carriers=carriers, authority_paths=authority_paths,
            runtime=str(a.runtime), compiler=str(a.hepta), cold=str(a.cold), source=str(source),
            input_bundle=support.pin(guard.capture(a.bundle)), compiler_admission=support.pin(guard.capture(a.output / "COMPILER_ADMISSION.json")),
            inputs=guard.identities(), all_inputs_terminal_reread=True)
    except BaseException:
        result["traceback"] = traceback.format_exc()
        raise
    finally:
        result["elapsed_seconds"] = time.monotonic() - started
        support.write(a.output / "RESULT.json", result)
        print(json.dumps(dict(status=result["status"], elapsed=result["elapsed_seconds"])), flush=True)

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
