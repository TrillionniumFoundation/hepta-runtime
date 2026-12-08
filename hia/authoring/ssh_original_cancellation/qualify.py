#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the same original Cancellation across queue, commit and child lifetime."""
import argparse
import ctypes
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import traceback

HERE = "authoring/ssh_original_cancellation"
DRIVER_PIN = {"bytes": 23635, "sha256": "59062f67152e12d898607f51e92fd0ed66dfa9836834854c0e92829b8ddcb217"}
DRIVER_COMMIT = "03abd623cfee1dd5e96e7e8d0cdb55f02967139c"
RUNTIME_COMMIT = "88ab7d07ab2aaa43d7085731bb0e1d47ce03f99a"
RUNTIME_TREE = "2de7b066b27f33f968b833a6e727151d812fe0e5"
HEPTA_COMMIT = "d5e29598a4834e65e283099c20b3cfb6cb69c0e2"
HEPTA_TREE = "c676011df0d5e6edf312fffcc1f7d4927582d47e"
EXPECTED_IMAGES = {
    "admission": (88638, "8269d49451dc1b5ceffeabb752aef86a6bc3c77e1e3de3f980f7fe6e3b162499"),
    "child": (129587, "d0892ce5b9401d1edcc7508f6ff3964243ccea3b326fda3a203225b5aad1f39b"),
    "core": (167223, "468062ff96df6dde5847223a30bff1a2bbf0a111ec0ce92f25b02581a78f9386"),
    "io": (138526, "d5d59b66bf8277b04db1df777cfcb65128015b4f7a928b0c1b0cd8671d7ad8d8"),
    "future": (39292, "54dedffb9a7df590179b8cf8f7e34f2b058db15db15da0a8d8fb28b64660b221"),
}
CASES = (
    "cancel-before-any-request", "phase-cas-before-token-publication",
    "committed-entry-before-cancel", "dequeued-before-commit-cancel",
    "accepted-before-queue-cancel", "accepted-before-queue-freeze-owner-join",
    "original-deadline-before-submit", "invalid-original-identities",
    "reject-second-binding", "caller-reference-release-before-child-completion",
    "retained-cancellation-reference", "original-u128-deadline",
    "no-entry-cancellation", "invalid-capabilities", "32-concurrent-bind-once",
)
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def construct(context, author_folder, driver):
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    args = context.args
    build = args.output / "actor-build"; build.mkdir()
    derivation = load(author_folder / "derive_actor.py", "original_cancellation_derivation")
    raw, relation = derivation.derive(args.runtime, author_folder)
    put(build / "actor.S", raw); put(build / "DERIVATION.json", relation)
    members = {}
    assembly = '.intel_syntax noprefix\n.section .text\n'
    for label, manifest in context.manifests.items():
        metadata = json.loads(read(manifest)); image = manifest.parent / metadata["image"]
        require(pin(read(image)) == context.members[label]["image"], "fresh image changed")
        put(build / (label + ".bin"), read(image))
        assembly += f'.balign 16\n.global ssh_hia_{label}\nssh_hia_{label}:\n.incbin "{label}.bin"\n'
        members[label] = {"source": pin(context.sources[context.inputs["members"][label]["source"]]),
            "manifest": pin(read(manifest)), "manifest_path": str(manifest), "image": pin(read(image)),
            "original_image_unchanged": False, "explicit_current_image": True}
    put(build / "images.S", (assembly + '.section .note.GNU-stack,"",@progbits\n').encode())
    put(build / "qualified-relocatable.ld", context.sources["asm/ssh_direct/qualified-relocatable.ld"])
    put(build / "actor_fixture.c", context.sources["authoring/ssh_passenger/actor_fixture.c"])
    for name in ("fixture.c", "capability.h"):
        put(build / name, read(author_folder / name))
    commands = [["as", "--64", "-o", name + ".o", name + ".S"] for name in ("actor", "images")]
    commands += [["ld", "-r", "-T", "qualified-relocatable.ld", "-o", "ssh-passenger.o", "actor.o", "images.o"],
        ["ld", "-nostdlib", "--no-undefined", "--fatal-warnings", "--build-id=none", "-z", "noexecstack",
         "-e", "ssh_direct_start", "-o", "ssh-passenger.elf", "ssh-passenger.o"]]
    for executable, source, threaded in (("passenger-fixture", "actor_fixture.c", False),
                                         ("cancellation-fixture", "fixture.c", True)):
        command = ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-stack-protector", "-no-pie"]
        if threaded: command.append("-pthread")
        commands.append(command + ["-Wl,-z,noexecstack", "-o", executable, source, "ssh-passenger.o"])
    commands_log = []
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=build, capture_output=True, timeout=60)
        put(build / f"{index}.stdout", result.stdout); put(build / f"{index}.stderr", result.stderr)
        commands_log.append({"argv": command, "returncode": result.returncode,
            "stdout": pin(result.stdout), "stderr": pin(result.stderr)})
        require(result.returncode == 0, "actual native adapter construction failed: " + str(command))
    from hia_native_public_read_dependencies import elf_layout
    exports, segments, relocs = elf_layout(read(build / "ssh-passenger.elf"))
    _, _, object_relocs = elf_layout(read(build / "ssh-passenger.o"))
    require(not relocs and set(object_relocs) <= {2, 4}
            and {"ssh_direct_cancellation_new", "ssh_direct_cancellation_cancel",
                 "ssh_direct_cancellation_retain", "ssh_direct_cancellation_release",
                 "ssh_direct_cancellation_view", "ssh_direct_submit_with_cancellation"} <= exports.keys(),
            "complete native capability exports or relocations differ")
    construction = {"schema": "hepta.runtime.original-cancellation-actor-build.v1", "status": "PASS",
        "inputs": {name: pin(raw) for name, raw in context.sources.items()}, "members": members,
        "object": pin(read(build / "ssh-passenger.o")), "elf": pin(read(build / "ssh-passenger.elf")),
        "fixture": pin(read(build / "passenger-fixture")),
        "cancellation_fixture": pin(read(build / "cancellation-fixture")), "commands": commands_log,
        "derivation": pin(read(build / "DERIVATION.json")), "exports": exports, "segments": segments,
        "library_runtime_python_required": False, "library_runtime_rust_required": False,
        "library_runtime_libc_required": False, "fixture_libc_only": True,
        "actual_native_qualified": False, "public_route_qualified": False, "production_activated": False}
    put(build / "BUILD.json", construction); context.register_build(build)
    return build, relation


def qualify_original(context, build, driver):
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    observer = context.program("authoring/ssh_passenger/qualify_actor.py")
    reader = context.program("authoring/ssh_passenger/read_actor.py")
    modules = {policy: context.compiler.open_module(context.manifests[label])
               for policy, label in reader.LABELS.items()}
    cache, cases, replayed, baselines = {}, [], 0, {}
    try:
        for mode, name in enumerate(CASES, 1):
            folder = context.args.output / "original-cancellation" / name; folder.mkdir(parents=True)
            trace, journal = folder / "native.trace", folder / "native-calls.bin"
            argv = ["/usr/bin/strace", "-f", "-qq", "-s", "256", "-e", "trace=" + observer.TRACE,
                "-o", str(trace), str(build / "cancellation-fixture"), str(journal), str(mode)]
            result = subprocess.run(argv, capture_output=True, timeout=60)
            put(folder / "stdout.json", result.stdout); put(folder / "stderr", result.stderr)
            require(result.returncode == 0 and not result.stderr,
                    "actual original cancellation ordering failed: " + name + " code=" + str(result.returncode))
            observed = json.loads(result.stdout)
            require(observed["mode"] == mode and observed["owner_clear_tid"] == 0
                    and observed["cancellations_allocated"] == observed["cancellations_freed"] == 1
                    and observed["allocated"] == observed["freed"] == 1,
                    "original capability/request/owner was not completely retired")
            events = sorted((reader.decode(frame) for frame in reader.frames(read(journal))),
                            key=lambda event: event["sequence"])
            require([event["sequence"] for event in events] == list(range(1, len(events) + 1)),
                    "complete original native call order is absent")
            admission, counts = [], {label: 0 for label in reader.LABELS.values()}
            for event in events:
                reader.replay(modules[event["policy"]], event, cache)
                counts[reader.LABELS[event["policy"]]] += 1
                if event["policy"] == 1:
                    require(U(event["input"], 16) == observed["cancellation"]
                            and U(event["input"], 24) == observed["generation"]
                            and event["metadata"] == observed["cancellation"] + 512,
                            "a copied or replaced cancellation instance reached original policy")
                    admission.append(event)
                if event["policy"] == 5 and U(event["input"], 8) == 0:
                    require(U(event["input"], 56) == observed["deadline_low"]
                            and U(event["input"], 64) == observed["deadline_high"],
                            "original caller deadline was renewed at submission")
            initialized = [event for event in admission if U(event["input"], 8) == 0]
            require(len(initialized) == 1 and U(initialized[0]["input"], 56) == observed["deadline_low"]
                    and U(initialized[0]["input"], 64) == observed["deadline_high"],
                    "original admission was replaced/reinitialized or its deadline changed")
            for previous, current in zip(admission, admission[1:]):
                require(previous["after_work"] == current["work"], "original Admission state was copied or reset")
            cancellations = [event for event in admission if U(event["input"], 8) in (2, 3)]
            require(cancellations and any(U(event["input"], 8) == 2 for event in cancellations)
                    and any(U(event["input"], 8) == 3 for event in cancellations),
                    "separate original phase CAS/token publication missing")
            if mode == 2:
                phase = next(event for event in admission if U(event["input"], 8) == 2)
                token = next(event for event in admission if U(event["input"], 8) == 3)
                commit = next(event for event in admission if U(event["input"], 8) == 4)
                require(phase["sequence"] < commit["sequence"] < token["sequence"]
                        and U(commit["work"], 24) == 1 and U(commit["work"], 32) == 0,
                        "actual phase-CAS/token-publication race was not observed")
                baselines["phase"] = phase; baselines["commit"] = commit; baselines["token"] = token
            if mode in (3, 9, 10):
                commit = next(event for event in admission if U(event["input"], 8) == 4)
                phase = next(event for event in admission if U(event["input"], 8) == 2)
                require(commit["sequence"] < phase["sequence"] and U(phase["after_work"], 24) == 2,
                        "cancellation undid the already committed original operation")
            rows = observer.trace_lines(trace)
            if observed["spawned"]:
                kernel = observer.validate_trace(rows, {"pid": observed["original_pid"]}, True)
            else:
                require(not any(body.startswith("fork()") for _, body in rows), "uncommitted child forked")
                kernel = {"actual_forks": 0}
            files = {}
            for path in (trace, journal):
                raw = read(path); zipped = gzip.compress(raw, compresslevel=9, mtime=0)
                put(path.with_name(path.name + ".gz"), zipped)
                files[path.name] = {"raw": pin(raw), "gzip": pin(zipped)}
            cases.append({"name": name, "observed": observed, "actual_kernel": kernel,
                "native_calls": len(events), "policy_calls": counts, "files": files,
                "stdout": pin(result.stdout), "stderr": pin(result.stderr),
                "one_original_admission_instance": True, "complete_native_replay_exact": True})
            replayed += len(events)
            print(json.dumps({"case": name, "status": "PASS", "calls": len(events)}), flush=True)
        mutations = []
        for label, key, field, offset, value in (
            ("erase-phase-CAS", "phase", "after_work", 24, 0),
            ("publish-token-with-phase-CAS", "phase", "after_work", 32, 1),
            ("replace-original-identity", "commit", "input", 16, 1),
            ("invent-token-before-publication", "commit", "work", 32, 1),
            ("erase-token-publication", "token", "after_work", 32, 0),
            ("renew-original-deadline", "commit", "after_work", 40,
                U(baselines["commit"]["after_work"], 40) + 1),
        ):
            changed = dict(baselines[key]); raw = bytearray(changed[field]); assert U(raw, offset) != value
            struct.pack_into("<Q", raw, offset, value); changed[field] = bytes(raw)
            try:
                reader.replay(modules[1], changed, cache)
            except AssertionError:
                mutations.append({"name": label, "rejected": True})
            else:
                raise AssertionError("complete original cancellation mutation accepted: " + label)
    finally:
        for session in cache.values(): session.close()
        for image in modules.values(): image.close()
    return {"cases": cases, "native_calls": replayed, "mutations": mutations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "driver", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--producer-commit", required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    for name in ("runtime", "hepta", "cold", "driver"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    assert not args.output.exists() and args.output.parent.resolve(strict=True) == args.output.parent
    assert not args.output.is_relative_to(args.runtime) and not args.output.is_relative_to(args.hepta)
    driver_raw = args.driver.read_bytes()
    assert {"bytes": len(driver_raw), "sha256": hashlib.sha256(driver_raw).hexdigest()} == DRIVER_PIN
    driver = load(args.driver, "original_current_ssh_qualification_driver")
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    old_author_root, old_author = driver.producer(DRIVER_COMMIT)
    author_root = Path(__file__).resolve(strict=True).parents[2]
    author_folder = author_root / HERE
    own_names = [HERE + "/" + name for name in
                 ("qualify.py", "derive_actor.py", "capability.S", "capability.h", "fixture.c", "OWNER.md")]

    def author():
        require(driver.git(author_root, "rev-parse", "HEAD").decode().strip() == args.producer_commit
                and not driver.git(author_root, "status", "--porcelain=v1", "--untracked-files=all"),
                "exact committed independent cancellation author required")
        return {"commit": args.producer_commit,
            "tree": driver.git(author_root, "rev-parse", "HEAD^{tree}").decode().strip(),
            "sources": {name: driver.git_file(author_root, args.producer_commit, name) for name in own_names}}

    class Context(driver.Context):
        def __init__(self):
            self.args, self.root = args, args.runtime
            self.author_root, self.author = author_root, author()
            self.inputs = json.loads(read(old_author_root / driver.HERE / "INPUTS.json"))
            require(self.inputs["original_runtime_commit"] == RUNTIME_COMMIT
                    and self.inputs["original_runtime_tree"] == RUNTIME_TREE,
                    "complete original source tuple differs")
            self.sources = {}
            for name, expected in self.inputs["files"].items():
                require(driver.git_file(self.root, RUNTIME_COMMIT, name) == expected,
                        "complete original bound source differs: " + name)
                self.sources[name] = read(self.root / name)
            sys.path.insert(0, str(self.root / "scripts"))
            from public_current_member_compiler import CurrentPublicCompiler
            self.compiler = CurrentPublicCompiler(self.root, args.hepta, args.cold, args.output / "compiler",
                expected_runtime_commit=RUNTIME_COMMIT, expected_runtime_tree=RUNTIME_TREE,
                expected_hepta_commit=HEPTA_COMMIT, expected_hepta_tree=HEPTA_TREE,
                compiler_profile="native/current_hia_compiler_d5e29598.json")
            self.manifests, self.members, self.calls, self.relations, self.stage_artifacts = {}, {}, [], {}, {}
            for label, (size, digest) in EXPECTED_IMAGES.items():
                definition = self.inputs["members"][label]
                manifest = self.compiler.compile("original-cancellation-" + label,
                    self.root / definition["source"], standalone=None, buffer_profile=definition["buffer_profile"])
                record = self.compiler.manifests[str(manifest)]
                require(record["image"] == {"bytes": size, "sha256": digest},
                        "new actual D5 compilation differs from selected current source/image")
                self.manifests[label], self.members[label] = manifest, record
                with self.compiler.open_module(manifest) as image:
                    metadata = json.loads(read(manifest))
                    require(ctypes.string_at(image._address, image._size) ==
                            read(manifest.parent / metadata["image"]), "actual RX bytes differ")
                print(json.dumps({"compiled": label, "image": record["image"]}), flush=True)
            self.install_adapter()

        def recheck(self):
            self.compiler._recheck()
            require(author() == self.author and driver.producer(DRIVER_COMMIT)[1] == old_author,
                    "new or original qualification author changed")
            require(all(read(self.root / name) == raw for name, raw in self.sources.items()),
                    "complete original source changed")
            for name, expected in self.stage_artifacts.items():
                require(pin(read(Path(name))) == expected, "registered physical construction changed")

    args.output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    report = {"schema": "hepta.runtime.original-cancellation-qualification.v1", "status": "INCOMPLETE",
        "original_hia_policy_changed": False, "original_cancel_before_queue_bound": False,
        "public_async_integrated": False, "outer_master_caller_future_integrated": False,
        "endpoint_singleflight_integrated": False, "public_route_qualified": False,
        "production_activated": False, "runtime_python_required": False, "runtime_rust_required": False}
    context = None
    try:
        context = Context()
        report.update(qualification_author=context.author, original_driver_author=old_author,
            original_driver=DRIVER_PIN, original_inputs=context.inputs,
            runtime_source=context.compiler.runtime_tuple, source_binding=pin(context.compiler.binding_raw),
            compiler=context.compiler.identity, actual_compilations=context.members,
            actual_native_compilation_count=5)
        build, relation = construct(context, author_folder, driver)
        report.update(construction=pin(read(build / "BUILD.json")), derivation=relation, legacy_stages=[])
        for label, program, extra in (
            ("legacy-passenger", "qualify_actor.py", []),
            ("legacy-passenger-read", "read_actor.py", ["--execution", args.output / "legacy-passenger"]),
            ("legacy-freeze", "qualify_freeze.py", []),
            ("legacy-freeze-read", "read_freeze.py", ["--execution", args.output / "legacy-freeze"]),
        ):
            argv = ["--runtime", args.runtime, "--build", build, "--output", args.output / label, *extra]
            report["legacy_stages"].append(context.invoke("authoring/ssh_passenger/" + program, label, argv))
        report.update(qualify_original(context, build, driver))
        context.recheck()
        report.update(status="ORIGINAL_CANCELLATION_NATIVE_PASS", original_cancel_before_queue_bound=True,
            complete_original_phase_and_token_race_observed=True, all_inputs_terminal_reread=True,
            source_transformations=context.relations, registered_build_artifacts=context.stage_artifacts,
            actual_kernel_effects_replayed=False)
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_ns"] = time.monotonic_ns() - started
        if context is not None: report["source_transformations"] = context.relations
        put(args.output / "QUALIFICATION.json", report)
        print(json.dumps({"status": report["status"], "output": str(args.output)}), flush=True)


if __name__ == "__main__":
    main()
