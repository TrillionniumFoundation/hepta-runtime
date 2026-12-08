#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run complete original SSH custody programs with explicitly admitted D5 images."""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import traceback
import types

HERE = "authoring/current_ssh_mux"
ADAPTER = "current_ssh_mux_admitted"
COMPILER_PROFILE = "native/current_hia_compiler_d5e29598.json"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def read(path):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and path.is_file() and before.st_nlink == 1,
            "canonical ordinary file required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require(all(getattr(before, k) == getattr(after, k) for k in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")),
            "input changed while reading: " + str(path))
    return raw


def put(path, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o644)


def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0"), timeout=30)


def git_file(root, commit, name):
    rows = git(root, "ls-tree", "-z", commit, "--", ":(literal)" + name)
    require(rows.count(b"\0") == 1, "exact source tree member missing: " + name)
    meta, got = rows[:-1].split(b"\t")
    mode, kind, blob = meta.split()
    require(got.decode() == name and kind == b"blob" and mode in (b"100644", b"100755"), "source member kind differs")
    raw = read(root / name)
    require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob.decode(),
            "physical source differs from exact Git blob: " + name)
    require((root / name).stat().st_mode & 0o777 == (0o755 if mode == b"100755" else 0o644),
            "physical source mode differs: " + name)
    return {**pin(raw), "git_blob": blob.decode(), "mode": mode.decode()}


def producer(commit):
    root = Path(__file__).resolve(strict=True).parents[2]
    require(git(root, "rev-parse", "HEAD").decode().strip() == commit and
            not git(root, "status", "--porcelain=v1", "--untracked-files=all"), "exact clean qualification author required")
    names = [HERE + "/" + n for n in ("qualify.py", "INPUTS.json", "OWNER.md")]
    return root, dict(commit=commit, tree=git(root, "rev-parse", "HEAD^{tree}").decode().strip(),
                      sources={n: git_file(root, commit, n) for n in names})


def derive(raw, changes, qualifier):
    text = raw.decode()
    for before, after in changes:
        require(before != after and text.count(before) == 1, "unambiguous transformation required: " + before)
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(changes):
        require(inverse.count(after) == 1, "unambiguous complete inverse required")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, "whole original program inverse differs")
    def guards(value):
        return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(value))
                if isinstance(node, (ast.Assert, ast.Raise))]
    if qualifier:
        require(guards(text) == guards(raw), "original semantic guards changed")
    else:
        require(len(guards(text)) == len(guards(raw)), "original builder guard removed or added")
    return text.encode(), dict(original=pin(raw), derived=pin(text.encode()), changes=changes,
        complete_original_inverse_exact=True, original_assert_raise_nodes_exact=qualifier,
        original_assert_raise_count=len(guards(raw)))


class Context:
    def __init__(self, args):
        self.args, self.root = args, args.runtime
        self.author_root, self.author = producer(args.producer_commit)
        self.inputs = json.loads(read(self.author_root / HERE / "INPUTS.json"))
        require(self.inputs["schema"] == "hepta.runtime.current-ssh-mux-inputs.v1", "original profile differs")
        self.sources = {}
        for name, expected in self.inputs["files"].items():
            require(git_file(self.root, args.runtime_commit, name) == expected, "complete original source differs: " + name)
            self.sources[name] = read(self.root / name)
        sys.path.insert(0, str(self.root / "scripts"))
        from public_current_member_compiler import CurrentPublicCompiler
        self.compiler = CurrentPublicCompiler(self.root, args.hepta, args.cold, args.output / "compiler",
            expected_runtime_commit=args.runtime_commit, expected_runtime_tree=args.runtime_tree,
            expected_hepta_commit=args.hepta_commit, expected_hepta_tree=args.hepta_tree,
            compiler_profile=COMPILER_PROFILE)
        self.manifests, self.members, self.calls, self.relations = {}, {}, [], {}
        self.stage_artifacts = {}
        for label, definition in self.inputs["members"].items():
            source = self.root / definition["source"]
            manifest = self.compiler.compile("current-ssh-mux-" + label, source,
                standalone=None, buffer_profile=definition["buffer_profile"])
            record = self.compiler.manifests[str(manifest)]
            self.manifests[label] = manifest
            self.members[label] = {**record, "selected_graph_member": label != "original-child-reference",
                "source_path": definition["source"], "legacy_manifest": definition["legacy_manifest"],
                "legacy_compiler_commit": definition["legacy_compiler_commit"],
                "legacy_image": definition["legacy_image"]}
            with self.compiler.open_module(manifest) as module:
                meta = json.loads(read(manifest))
                require(ctypes.string_at(module._address, module._size) == read(manifest.parent / meta["image"]),
                        "loaded current code differs from actual compilation")
            print(json.dumps(dict(stage="current-native-compiled", label=label, image=record["image"])), flush=True)
        require(len(self.manifests) == 12 and sum(r["selected_graph_member"] for r in self.members.values()) == 11,
                "complete selected graph or independent reference inventory differs")
        put(args.output / "CURRENT_IMAGE_PROFILE.json", dict(schema="hepta.runtime.current-ssh-mux-images.v1",
            runtime_source=self.compiler.runtime_tuple, source_binding=pin(self.compiler.binding_raw),
            compiler=self.compiler.identity, compiler_image=pin(read(self.compiler.compiler)),
            members=self.members, selected_graph_images=11, independent_reference_images=1,
            native_behavior_qualified=False, public_route_qualified=False, production_activated=False))
        self.install_adapter()

    def recheck(self):
        self.compiler._recheck()
        require(producer(self.args.producer_commit)[1] == self.author, "qualification author changed")
        require(all(read(self.root / name) == raw for name, raw in self.sources.items()), "original source changed")
        for name, expected in self.stage_artifacts.items():
            require(pin(read(Path(name))) == expected, "registered build artifact changed: " + name)

    def selected(self, source, profile):
        relative = Path(source).resolve(strict=True).relative_to(self.root).as_posix()
        matches = [name for name, row in self.inputs["members"].items()
                   if row["source"] == relative and row["buffer_profile"] == profile]
        require(len(matches) == 1, "source or original capacity profile is not registered")
        return matches[0]

    def image_for_source(self, name):
        matches = [label for label, row in self.inputs["members"].items()
                   if row["source"] == "native/" + name + ".hepta"]
        require(len(matches) == 1, "current image source is not registered")
        return self.members[matches[0]]["image"]

    def install_adapter(self):
        require(ADAPTER not in sys.modules, "current compiler context already loaded")
        context = self
        class NativeBuild:
            def __init__(self, hepta, area):
                require(Path(hepta).resolve(strict=True) == context.args.hepta, "builder compiler source differs")
                self.area = Path(area)
                require(self.area.is_relative_to(context.args.output), "builder output escaped current run")
            def compile(self, name, source, *, standalone=None, buffer_profile="standard"):
                require(standalone is None, "original flat member ABI changed")
                label = context.selected(source, buffer_profile)
                context.recheck()
                path = context.manifests[label]
                with context.compiler.open_module(path):
                    pass
                context.calls.append(dict(requested_name=name, source=str(source),
                    original_buffer_profile=buffer_profile, actual_current_manifest=str(path), label=label))
                return path
            def _recheck(self):
                context.recheck()
        def native_module(path, *, manifest_sha256):
            path = Path(path).absolute()
            require(path in context.manifests.values() and pin(read(path))["sha256"] == manifest_sha256,
                    "unregistered or modified current native manifest")
            return context.compiler.open_module(path)
        adapter = types.ModuleType(ADAPTER)
        adapter.NativeBuild, adapter.NativeModule = NativeBuild, native_module
        sys.modules[ADAPTER] = adapter

    def program(self, relative, builder=False):
        raw = self.sources[relative]
        text, changes = raw.decode(), []
        if builder:
            old = "from hia_native_build import NativeBuild"
            if old in text:
                changes.append((old, "from " + ADAPTER + " import NativeBuild"))
            copies = [line for line in text.splitlines(keepends=True) if "shutil.copytree(args.bootstrap," in line]
            require(len(copies) == (0 if relative.endswith("build_capsule.py") else 1), "bootstrap copy differs")
            changes += [(line, "    # The explicit current compiler already admitted its whole cold input.\n") for line in copies]
            if relative.endswith("ssh_passenger/build_child.py"):
                changes.append(('json.loads((root / selected[3]).read_bytes())["qualified_image"]',
                                'CURRENT_CONTEXT.image_for_source("ssh_original_child")'))
            if relative.endswith("ssh_passenger/build_actor.py"):
                changes += [('composition["qualified_image"]', 'CURRENT_CONTEXT.image_for_source(name)'),
                            ('original_image_unchanged=label != "child"', 'original_image_unchanged=False')]
            if relative.endswith("build_capsule.py"):
                changes.append(('reused_exact_qualified_bytes=True', 'reused_exact_compiled_bytes=True'))
            schemas = [node.value for node in ast.walk(ast.parse(raw))
                       if isinstance(node, ast.Constant) and isinstance(node.value, str)
                       and node.value.startswith("hepta.runtime.") and "build.v1" in node.value]
            require(len(schemas) == 1, "original builder declaration differs")
            changes.append(('"' + schemas[0] + '"', '"' + schemas[0].replace("hepta.runtime.", "hepta.runtime.current-") + '"'))
        else:
            old = "from hia_native_loader import NativeModule"
            if old in text:
                changes.append((old, "from " + ADAPTER + " import NativeModule"))
        derived, relation = derive(raw, changes, not builder)
        target = self.args.output / "programs" / relative
        if not target.exists():
            put(target, derived)
        else:
            require(read(target) == derived, "derived program changed")
        self.relations[relative] = relation
        module = types.ModuleType("current_ssh_" + hashlib.sha256(relative.encode()).hexdigest()[:16])
        module.__file__ = str(self.root / relative)
        module.CURRENT_CONTEXT = self
        exec(compile(derived, module.__file__, "exec", dont_inherit=True), module.__dict__)
        return module

    def invoke(self, relative, label, argv, builder=False):
        self.recheck()
        module = self.program(relative, builder)
        require(threading.active_count() == 1, "qualification parent has Python workers")
        # Original case budgets remain in the unmodified bodies. This outer
        # observer bounds a broken runner and joins its own original child.
        limit = 900
        stdout, stderr = self.args.output / (label + ".stdout"), self.args.output / (label + ".stderr")
        started = time.monotonic_ns()
        sys.stdout.flush(); sys.stderr.flush()
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()
                with open(os.devnull, "rb") as src, stdout.open("xb") as out, stderr.open("xb") as err:
                    os.dup2(src.fileno(), 0); os.dup2(out.fileno(), 1); os.dup2(err.fileno(), 2)
                    sys.argv = [module.__file__, *map(str, argv)]
                    module.main()
                    self.recheck()
                    sys.stdout.flush(); sys.stderr.flush()
                os._exit(0)
            except BaseException:
                traceback.print_exc(); sys.stdout.flush(); sys.stderr.flush(); os._exit(1)
        status, timed, waitable = None, False, True
        try:
            while True:
                # Retain the original leader until the group signal. Reaping
                # first would let a later killpg address a reused bare number.
                found = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if found is not None:
                    require(found.si_pid == pid, "observer returned another child")
                    break
                if time.monotonic_ns() - started >= limit * 1000000000:
                    timed = True
                    break
                time.sleep(0.01)
        except ChildProcessError:
            waitable = False
            raise
        finally:
            if waitable:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, status = os.waitpid(pid, 0)
        report = dict(schema="hepta.runtime.current-ssh-mux-stage.v1", label=label, original_program=relative,
            parent_pid=os.getpid(), pid=pid, pgid=pid, exit_code=os.waitstatus_to_exitcode(status),
            timed_out=timed, outer_observer_seconds=limit, original_inner_time_limits_unchanged=True,
            elapsed_ns=time.monotonic_ns() - started, stdout=pin(read(stdout)), stderr=pin(read(stderr)),
            original_pid_joined=True, source_relation=self.relations[relative])
        put(self.args.output / (label + ".process.json"), report)
        require(not timed and report["exit_code"] == 0, "original current-native stage failed: " + label)
        self.recheck()
        print(json.dumps(dict(stage=label, status="PASS", elapsed_ns=report["elapsed_ns"])), flush=True)
        return report

    def register_build(self, area):
        for path in area.rglob("*"):
            if path.is_file() and path.suffix != ".pyc":
                self.stage_artifacts[str(path)] = pin(read(path))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree", "producer-commit"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, "isolated no-bytecode interpreter required")
    for name in ("runtime", "hepta", "cold"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    require(not args.output.exists() and args.output.parent.resolve(strict=True) == args.output.parent
            and not args.output.is_relative_to(args.runtime) and not args.output.is_relative_to(args.hepta),
            "fresh independent output required")
    args.output.mkdir(mode=0o700)
    report = dict(schema="hepta.runtime.current-ssh-mux-qualification.v1", status="INCOMPLETE", stages=[],
        selected_graph_images=11, independent_reference_images=1,
        historical_pass_relabelled=False, endpoint_singleflight_integrated=False,
        original_cancel_before_queue_bound=False, outer_caller_future_integrated=False,
        public_async_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    context = None
    try:
        context = Context(args)
        report.update(qualification_author=context.author, runtime_source=context.compiler.runtime_tuple,
            source_binding=pin(context.compiler.binding_raw), compiler=context.compiler.identity,
            compiler_image=pin(read(context.compiler.compiler)), original_inputs=context.inputs)
        builds = {}
        specs = (
            ("root-wire", "authoring/ssh_master_lifecycle/build.py", []),
            ("control", "authoring/ssh_master_control/build.py", []),
            ("group", "authoring/ssh_original_group/build.py", []),
            ("master", "authoring/ssh_master_lifecycle/build_owner.py", []),
            ("child", "authoring/ssh_passenger/build_child.py", []),
            ("passenger", "authoring/ssh_passenger/build_actor.py", ["--child", "@child"]),
            ("parent", "authoring/ssh_mux_capture/build.py", []),
            ("capsule", "authoring/ssh_mux_capture/build_capsule.py", ["--parent", "@parent", "--master", "@master", "--passenger", "@passenger"]),
        )
        for label, source, extra in specs:
            area = args.output / (label + "-build")
            argv = ["--runtime", args.runtime, "--output", area]
            if label != "capsule":
                argv += ["--compiler", args.hepta, "--bootstrap", context.compiler.area]
            argv += [builds[item[1:]] if isinstance(item, str) and item.startswith("@") else item for item in extra]
            report["stages"].append(context.invoke(source, label + "-build", argv, builder=True))
            builds[label] = area
            context.register_build(area)
        cases = (
            ("root-native", "authoring/ssh_master_lifecycle/qualify_root.py", "root-wire", []),
            ("root-controls", "authoring/ssh_master_lifecycle/qualify_root_receipts.py", "root-wire", []),
            ("wire-controls", "authoring/ssh_master_lifecycle/qualify_wire.py", "root-wire", []),
            ("control-native", "authoring/ssh_master_control/qualify.py", "control", []),
            ("control-abandon", "authoring/ssh_master_control/qualify_abandon.py", "control", []),
            ("group-native", "authoring/ssh_original_group/qualify.py", "group", []),
            ("master-native", "authoring/ssh_master_lifecycle/qualify_owner.py", "master", []),
            ("master-controls", "authoring/ssh_master_lifecycle/qualify_owner_receipts.py", "master", []),
            ("master-trace", "authoring/ssh_master_lifecycle/qualify_owner_trace.py", None, ["--execution", "@master-native"]),
            ("child-controls", "authoring/ssh_passenger/qualify_child.py", "child", []),
            ("passenger-native", "authoring/ssh_passenger/qualify_actor.py", "passenger", []),
            ("passenger-read", "authoring/ssh_passenger/read_actor.py", "passenger", ["--execution", "@passenger-native"]),
            ("passenger-freeze", "authoring/ssh_passenger/qualify_freeze.py", "passenger", []),
            ("passenger-freeze-read", "authoring/ssh_passenger/read_freeze.py", "passenger", ["--execution", "@passenger-freeze"]),
            ("parent-controls", "authoring/ssh_mux_capture/qualify_controls.py", "parent", []),
            ("mux-native", "authoring/ssh_mux_capture/qualify_capsule.py", "capsule", ["--cases", "binary-stdout-stderr-exit", "cancel-original", "stop-original", "original-deadline", "original-master-exit"]),
            ("mux-read", "authoring/ssh_mux_capture/read_capsule.py", "capsule", ["--execution", "@mux-native"]),
        )
        summaries = {}
        for label, source, build, extra in cases:
            area = args.output / label
            argv = ["--runtime", args.runtime, "--output", area]
            if build is not None:
                argv += ["--build", builds[build]]
            argv += [args.output / item[1:] if isinstance(item, str) and item.startswith("@") else item for item in extra]
            report["stages"].append(context.invoke(source, label, argv))
            summary = json.loads(read(area / "report.json"))
            require(summary["status"] == "PASS" or summary["status"].endswith("_PASS"), "original case report failed")
            summaries[label] = dict(report=pin(read(area / "report.json")), status=summary["status"])
        actual_calls = {name: 0 for name in context.members if name != "original-child-reference"}
        labels = {"1": "admission", "2": "child", "3": "core", "4": "io", "5": "future", "6": "parent",
                  "7": "master", "8": "root", "9": "wire", "10": "control", "11": "group", "12": "wire"}
        for case in json.loads(read(args.output / "mux-read/report.json"))["cases"]:
            for policy, count in case["policy_calls"].items():
                actual_calls[labels[str(policy)]] += count
        for case in json.loads(read(args.output / "passenger-read/report.json"))["cases"]:
            for label, count in case["policy_calls"].items():
                actual_calls[label] += count
        require(all(count > 0 for count in actual_calls.values()), "a selected current image was never actually invoked")
        context.recheck()
        report.update(status="CURRENT_SSH_MUX_ORIGINAL_DOMAIN_PASS", current_selected_members=context.members,
            source_transformations=context.relations, registered_build_artifacts=context.stage_artifacts,
            selected_image_profile=pin(read(args.output / "CURRENT_IMAGE_PROFILE.json")),
            original_qualification_reports=summaries, newly_observed_native_calls=actual_calls,
            original_guard_nodes_and_inner_time_limits_unchanged=True,
            all_inputs_terminal_reread=True, selected_graph_current_native_qualified=True)
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        if context is not None:
            report.update(source_transformations=context.relations, current_selected_members=context.members,
                          registered_build_artifacts=context.stage_artifacts)
        put(args.output / "QUALIFICATION.json", report)
        print(json.dumps(dict(status=report["status"], output=str(args.output))), flush=True)


if __name__ == "__main__":
    os.umask(0o022)
    main()
