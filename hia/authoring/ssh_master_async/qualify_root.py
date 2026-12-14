#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify per-request root effects with one newly admitted current HIA image."""
import argparse
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback
import types

HERE = "authoring/ssh_master_async"
AUTHOR_FILES = ("root.h", "root.S", "derive_root.py", "root_framed_fixture.c",
                "root_parallel_fixture.c", "read_root.py", "qualify_root.py", "ROOT_OWNER.md")
HEPTA_COMMIT = "d5e29598a4834e65e283099c20b3cfb6cb69c0e2"
HEPTA_TREE = "c676011df0d5e6edf312fffcc1f7d4927582d47e"
ORIGINAL = "authoring/ssh_master_lifecycle/"
DRIVER = "authoring/current_ssh_mux/qualify.py"


def module(path, name, raw):
    value = types.ModuleType(name); value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value


def construct(context, folder, driver, sources):
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    out = context.args.output / "root-build"; out.mkdir()
    author = module(folder / "derive_root.py", "root_continuation_derivation", sources["derive_root.py"])
    raw, relation = author.derive(context.root, folder)
    put(out / "root.S", raw); put(out / "DERIVATION.json", relation)
    manifest = context.manifests["root"]
    metadata = json.loads(read(manifest)); image = read(manifest.parent / metadata["image"])
    require(pin(image) == context.members["root"]["image"], "actual compiled root image changed")
    put(out / "root.bin", image)
    put(out / "image.S", b'.intel_syntax noprefix\n.section .text\n.balign 16\n.global ssh_root_hia\n.type ssh_root_hia,@function\nssh_root_hia:\n.incbin "root.bin"\n.size ssh_root_hia,.-ssh_root_hia\n.section .note.GNU-stack,"",@progbits\n')
    for name in ("root.h", "root_framed_fixture.c", "root_parallel_fixture.c"):
        put(out / name, sources[name])
    commands = [["as", "--64", "--fatal-warnings", "-o", n + ".o", n + ".S"] for n in ("root", "image")]
    commands.append(["ld", "-shared", "-nostdlib", "--no-undefined", "--fatal-warnings", "--build-id=none",
                     "-z", "noexecstack", "-z", "text", "-o", "root-async.so", "root.o", "image.o"])
    for name, target, extra in (("root_framed_fixture.c", "master-root", []),
                                ("root_parallel_fixture.c", "root-parallel", ["-pthread"])):
        commands.append(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-stack-protector",
            "-no-pie", *extra, name, "-L.", "-Wl,-rpath,$ORIGIN", "-Wl,--build-id=none", "-Wl,-z,noexecstack",
            "-l:root-async.so", "-o", target])
    commands += [["nm", "--undefined-only", "root-async.so"], ["readelf", "-dW", "root-async.so"],
                 ["readelf", "-rW", "root-async.so"], ["readelf", "-lW", "root-async.so"],
                 ["nm", "--defined-only", "--extern-only", "--format=posix", "root-async.so"]]
    observations = []
    for i, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        put(out / f"command-{i}.stdout", result.stdout); put(out / f"command-{i}.stderr", result.stderr)
        require(result.returncode == 0 and not result.stderr, "root continuation construction refused: " + repr(command))
        observations.append(dict(argv=command, exit_code=result.returncode, stdout=pin(result.stdout), stderr=pin(result.stderr)))
    require(not read(out / "command-5.stdout"), "native root object imports a runtime symbol")
    require(b"NEEDED" not in read(out / "command-6.stdout") and b"TEXTREL" not in read(out / "command-6.stdout"),
            "native root object requires an external runtime or text patch")
    require(b"R_X86_64" not in read(out / "command-7.stdout"), "native root object retains a dynamic relocation")
    require(b"RWE" not in read(out / "command-8.stdout"), "native root object has writable executable memory")
    defined = {}
    for line in read(out / "command-9.stdout").decode().splitlines():
        parts = line.split(); require(parts[0] not in defined, "duplicate actual root export")
        require(parts[1] not in ("B", "D", "G", "S", "C"), "native root object owns mutable global storage")
        defined[parts[0]] = parts[1]
    expected = {"ssh_root_async_" + name for name in ("start", "step", "advance", "view", "retire")} | {"ssh_root_hia"}
    require(set(defined) == expected and all(kind == "T" for kind in defined.values()), "native root API export differs")
    library = ctypes.CDLL(str(out / "root-async.so"), mode=os.RTLD_LOCAL | os.RTLD_NOW)
    address = ctypes.cast(library.ssh_root_hia, ctypes.c_void_p).value
    require(ctypes.string_at(address, len(image)) == image, "actual linked RX HIA differs from admitted compilation")
    with context.compiler.open_module(manifest) as loaded:
        require(ctypes.string_at(loaded._address, loaded._size) == image, "actual original loader RX differs")
    report = dict(schema="hepta.runtime.current-root-continuation-build.v1", status="PASS",
        inputs={name: pin(raw) for name, raw in context.sources.items()}, qualification_author=context.author,
        members={"root": dict(manifest_path=str(manifest), manifest=pin(read(manifest)), image=pin(image))},
        commands=observations, source_relation=relation, root_executable=pin(read(out / "master-root")),
        private_parallel_fixture=pin(read(out / "root-parallel")), runtime_object=pin(read(out / "root-async.so")),
        mutable_global_state=False, runtime_c_required=False, runtime_libc_required=False,
        private_c_fixtures=True, one_original_effect_per_step=True, filesystem_syscalls_may_block=True,
        actual_linked_rx_bytes_equal_admitted_hia=True, public_owned_worker_integrated=False,
        master_public_async_integrated=False, production_activated=False)
    put(out / "BUILD.json", report); context.register_build(out)
    return out, report


def observe(context, build, driver, reader):
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    out = context.args.output
    physical = json.loads(read(out / "root-native/report.json"))
    require(physical["status"] == "NATIVE_MASTER_ROOT_PASS" and len(physical["cases"]) == 11,
            "complete original eleven physical root cases did not pass")
    parallel = out / "parallel"; parallel.mkdir()
    command = ["/usr/bin/strace", "-f", "-s", "300", "-o", str(parallel / "native.trace"), "-e",
        "trace=openat,fstat,readlinkat,close,getrandom,mkdirat,newfstatat,unlinkat,clone,clone3,execve",
        str(build / "root-parallel"), str(parallel / "native-calls.bin")]
    started = time.monotonic_ns()
    actual = subprocess.run(command, capture_output=True, timeout=60, umask=0o022)
    put(parallel / "stdout", actual.stdout); put(parallel / "stderr", actual.stderr)
    require(actual.returncode == 0 and not actual.stderr, "actual interleaved root continuations failed")
    observed = json.loads(actual.stdout)
    require(observed["status"] == "ROOT_CONTINUATION_PARALLEL_PASS" and observed["roots"] == 32
            and observed["actual_concurrent_same_state_refusals"] == 1
            and observed["reentrant_refusals"] == observed["native_calls"]
            and observed["all_original_roots_retired"] is True, "actual root concurrency obligations differ")
    trace = read(parallel / "native.trace")
    require(trace.count(b"execve(") == 1 and trace.count(b"mkdirat(AT_FDCWD,") == 32
            and trace.count(b", AT_REMOVEDIR)") == 32, "actual original root effects missing from trace")
    cases, used = [], set()
    with context.compiler.open_module(context.manifests["root"]) as image:
        for path in sorted((out / "journals").glob("*.bin")):
            raw = read(path); events = reader.records(raw, False)
            result, terminals = reader.validate(image, events, count=1)
            matches = [case for case in physical["cases"] if read(out / "root-native" / case["name"] / "created.bin") == terminals[0][0]]
            require(len(matches) == 1 and matches[0]["name"] not in used, "original physical result does not bind one complete journal")
            case = matches[0]; used.add(case["name"])
            expected = [read(out / "root-native" / case["name"] / "created.bin")]
            if "removed" in case: expected.append(read(out / "root-native" / case["name"] / "removed.bin"))
            require(expected == terminals[0], "complete original observed outputs differ from actual HIA results")
            zipped = gzip.compress(raw, compresslevel=9, mtime=0)
            put(path.with_name(path.name + ".gz"), zipped)
            cases.append(dict(name=case["name"], journal=pin(raw), gzip=pin(zipped), replay=result))
        require(used == {case["name"] for case in physical["cases"]}, "an original physical case lacks complete native observations")
        raw = read(parallel / "native-calls.bin"); events = reader.records(raw, True)
        replay, terminals = reader.validate(image, events, count=32)
        require(replay["native_calls"] == observed["native_calls"]
                and replay["actual_effect_acknowledgements"] == observed["one_effect_steps"],
                "actual parallel counters differ from complete native records")
        require(all(len(values) == 2 and reader.U(values[0], 64) == 2 and reader.U(values[1], 64) == 3
                    for values in terminals.values()), "an interleaved root lacks original creation or retirement")
        controls = reader.negative_controls(image, events, 32)
        zipped = gzip.compress(raw, compresslevel=9, mtime=0)
        put(parallel / "native-calls.bin.gz", zipped)
        parallel_report = dict(physical=observed, replay=replay, journal=pin(raw), gzip=pin(zipped),
            kernel_trace=pin(trace), argv=command, elapsed_ns=time.monotonic_ns() - started,
            exit_code=actual.returncode, stderr=pin(actual.stderr), original_process_joined=True,
            timeout_seconds=60, umask=0o022, timed_out=False)
    report = dict(schema="hepta.runtime.root-continuation-read.v1", status="ROOT_CONTINUATION_READ_PASS",
        original_cases=cases, parallel=parallel_report, mutations=controls,
        native_calls=sum(row["replay"]["native_calls"] for row in cases) + replay["native_calls"],
        complete_native_bytes_replayed=True, kernel_effects_replayed=0,
        public_owned_worker_integrated=False, master_public_async_integrated=False, production_activated=False)
    put(out / "READ.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "producer-commit"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    for name in ("runtime", "hepta", "cold"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    assert not args.output.exists() and args.output.parent.resolve(strict=True) == args.output.parent
    assert not args.output.is_relative_to(args.runtime) and not args.output.is_relative_to(args.hepta)
    driver_raw = (args.runtime / DRIVER).read_bytes()
    driver = module(args.runtime / DRIVER, "current_root_driver", driver_raw)
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    author_root = Path(__file__).resolve(strict=True).parents[2]; folder = author_root / HERE
    sources = {name: read(folder / name) for name in AUTHOR_FILES}
    def author():
        require(driver.git(author_root, "rev-parse", "HEAD").decode().strip() == args.producer_commit
                and not driver.git(author_root, "status", "--porcelain=v1", "--untracked-files=all"),
                "exact clean independent root qualification author required")
        return dict(commit=args.producer_commit, tree=driver.git(author_root, "rev-parse", "HEAD^{tree}").decode().strip(),
            sources={HERE + "/" + name: driver.git_file(author_root, args.producer_commit, HERE + "/" + name)
                     for name in AUTHOR_FILES})
    class Context(driver.Context):
        def __init__(self):
            self.args, self.root, self.author = args, args.runtime, author()
            profile = json.loads(read(self.root / "authoring/current_ssh_mux/INPUTS.json"))
            names = set(profile["files"]) | {DRIVER, "authoring/current_ssh_mux/INPUTS.json", "native/current_ssh_mux_d5e29598.json"}
            self.sources, self.source_identity = {}, {}
            for name in sorted(names):
                self.source_identity[name] = driver.git_file(self.root, args.runtime_commit, name)
                self.sources[name] = read(self.root / name)
            require(self.sources[DRIVER] == driver_raw, "executed current driver differs from captured Git source")
            self.inputs = dict(members={"root": profile["members"]["root"]})
            sys.path.insert(0, str(self.root / "scripts"))
            from public_current_member_compiler import CurrentPublicCompiler
            self.compiler = CurrentPublicCompiler(self.root, args.hepta, args.cold, args.output / "compiler",
                expected_runtime_commit=args.runtime_commit, expected_runtime_tree=args.runtime_tree,
                expected_hepta_commit=HEPTA_COMMIT, expected_hepta_tree=HEPTA_TREE,
                compiler_profile="native/current_hia_compiler_d5e29598.json")
            path = self.compiler.compile("current-root-continuation", self.root / "native/ssh_master_root.hepta",
                                         standalone=None, buffer_profile="standard")
            self.manifests, self.members = {"root": path}, {"root": self.compiler.manifests[str(path)]}
            prior = json.loads(self.sources["native/current_ssh_mux_d5e29598.json"])["members"]["root"]
            require(self.members["root"]["image"] == prior["image"] and self.members["root"]["source"] == prior["source"],
                    "fresh current original root image differs from its separate prior qualification")
            self.calls, self.relations, self.stage_artifacts = [], {}, {}
            self.install_adapter()
        def recheck(self):
            self.compiler._recheck()
            require(author() == self.author, "root qualification author changed")
            require(all(read(folder / n) == raw for n, raw in sources.items()), "executed root author source changed")
            require(all(read(self.root / n) == raw for n, raw in self.sources.items()), "complete Runtime input changed")
            require(all(pin(read(Path(n))) == p for n, p in self.stage_artifacts.items()), "native construction changed")
        def program(self, relative, builder=False):
            require(not builder and relative in (ORIGINAL + "qualify_root.py", ORIGINAL + "qualify_root_receipts.py"),
                    "only complete original root qualification programs are admitted")
            return super().program(relative, builder=False)
    args.output.mkdir(mode=0o700)
    report = dict(schema="hepta.runtime.current-root-continuation-qualification.v1", status="INCOMPLETE",
        public_owned_worker_integrated=False, master_public_async_integrated=False, production_activated=False,
        filesystem_syscalls_may_block=True, historical_pass_relabelled=False)
    context, started = None, time.monotonic_ns()
    try:
        context = Context()
        report.update(runtime_source=context.compiler.runtime_tuple, compiler=context.compiler.identity,
            source_binding=pin(context.compiler.binding_raw), qualification_author=context.author,
            original_inputs=context.source_identity, actual_compilation=context.members["root"])
        build, construction = construct(context, folder, driver, sources)
        report["construction"] = pin(read(build / "BUILD.json"))
        journals = args.output / "journals"; journals.mkdir()
        require("HIA_ROOT_CONTINUATION_JOURNALS" not in os.environ, "private journal configuration already present")
        os.environ["HIA_ROOT_CONTINUATION_JOURNALS"] = str(journals)
        try:
            report["stages"] = [context.invoke(ORIGINAL + "qualify_root.py", "root-native",
                ["--runtime", args.runtime, "--build", build, "--output", args.output / "root-native"])]
        finally:
            del os.environ["HIA_ROOT_CONTINUATION_JOURNALS"]
        report["stages"].append(context.invoke(ORIGINAL + "qualify_root_receipts.py", "root-controls",
            ["--runtime", args.runtime, "--build", build, "--output", args.output / "root-controls"]))
        reader = module(folder / "read_root.py", "current_root_readback", sources["read_root.py"])
        report["readback"] = observe(context, build, driver, reader)
        report["original_receipt_controls"] = json.loads(read(args.output / "root-controls/report.json"))["cases"]
        context.recheck()
        report.update(status="CURRENT_ROOT_CONTINUATION_NATIVE_PASS", current_native_image_executed=True,
            all_source_and_artifact_bytes_terminal_reread=True, one_original_effect_per_step=True)
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_ns"] = time.monotonic_ns() - started
        if context is not None:
            report.update(source_transformations=context.relations, registered_build_artifacts=context.stage_artifacts)
        put(args.output / "QUALIFICATION.json", report)
        print(json.dumps(dict(status=report["status"], output=str(args.output))), flush=True)


if __name__ == "__main__":
    main()
