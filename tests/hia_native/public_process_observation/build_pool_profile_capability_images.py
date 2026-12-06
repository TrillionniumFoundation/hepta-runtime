#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normal complete-cold compilation of the ten private Profile images."""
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
    for name in ("bundle", "support", "runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    for name in ("bundle", "support", "runtime", "hepta", "cold"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700)
    os.umask(0o022)
    temporary = a.output / "tmp"
    temporary.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(temporary)
    raw = a.support.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SUPPORT
    support = ModuleType("pool_capability_image_custody")
    support.__file__ = str(a.support)
    exec(compile(raw, str(a.support), "exec", dont_inherit=True), support.__dict__)
    guard = support.Guard()
    commands = support.Commands(a.output, guard)
    result = dict(schema="hepta.runtime.pool-profile-capability-native-images.v1", status="FAIL",
        full_profile_behavior_qualified=False, actual_installed_query_qualified=False,
        agent_lookup_qualified=False, public_pool_qualified=False)
    started = time.monotonic()
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(Path(__file__))
        guard.capture(a.support)
        guard.capture(Path(sys.executable).resolve(strict=True))
        bundle = json.loads(guard.capture(a.bundle))
        assert bundle["schema"] == "hepta.runtime.pool-profile-capability-source-bundle.v1"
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
            ("capability", "pool_profile_capability"),
            ("file", "pool_profile_file"),
            ("resolution", "pool_system_resolution"),
            ("directory", "pool_profile_directory"),
            ("hosts", "pool_profile_hosts"),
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
        spec_author = source / "specification/authoring/public_process_v1/author_pool_profile_specification.py"
        spec_stem = "public_process_pool_profile_specification_v1"
        for ordinal in (0, 1):
            target = authored / ("specification-" + str(ordinal))
            commands.run("author-specification-" + str(ordinal), [sys.executable, "-I", "-B",
                spec_author, "--runtime", a.runtime, "--hepta", a.hepta, "--output", target], timeout=180)
            guard.tree(target)
        for path in (authored / "specification-0").iterdir():
            assert guard.capture(path) == guard.capture(authored / "specification-1" / path.name)
        proof = json.loads(guard.capture(authored / "specification-0" / (spec_stem + "_composition.json")))
        for name, digest in proof["runtime_references"].items():
            assert support.pin(guard.capture(a.runtime / name))["sha256"] == digest, name
        members["specification"] = authored / "specification-0" / (spec_stem + ".hepta")
        members.update(sha_stream=a.hepta / "examples/hia_bootstrap/cold_sha256_stream.hepta",
            error_text=a.runtime / "native/public_process_original_errno_v1.hepta",
            metadata=a.runtime / (P + "staged/public_process_statx_metadata_v1.hepta"))
        compiler_path = a.runtime / "scripts/public_hia_service_compiler.py"
        compiler_module = support.module("pool_capability_current_compiler", compiler_path, guard.capture(compiler_path))
        compiler = compiler_module.CurrentServiceCompiler(a.runtime, a.hepta, a.cold, a.output)
        components = {}
        for name, path in members.items():
            raw = guard.capture(path)
            manifest = compiler.compile("pool-capability-" + name.replace("_", "-"), path)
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
        assert len(components) == 10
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
        for stem in ("pool_profile_file_native_bridge", "pool_system_resolution_native_bridge",
                     "pool_profile_directory_native_bridge", "pool_profile_capability_native_bridge"):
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
        result.update(status="PASS", components=components, translations=translations,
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
