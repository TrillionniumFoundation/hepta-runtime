#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run original root qualification and an independent actual owned-worker domain."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback
import types

EXTRA = ("worker.h", "worker.S", "worker_observer_fixture.S", "worker_fixture.c",
         "read_worker.py", "qualify_worker.py", "WORKER_OWNER.md")
ORIGINAL = dict(bytes=17945, sha256="cfc89c1ff6824900555f59b8e44713254ba5a2135b9f3f58fcb2deb85ccbe430")


def load(path, name):
    raw = path.read_bytes()
    value = types.ModuleType(name); value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value


def construct(context, original, folder, driver, sources):
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    area = context.args.output / "worker-build"; area.mkdir()
    for name in ("worker.h", "worker.S", "worker_fixture.c", "worker_observer_fixture.S", "root.h"):
        put(area / name, sources[name])
    for name in ("root.o", "image.o", "root.bin"):
        put(area / name, read(original / name))
    commands = [["as", "--64", "--fatal-warnings", "-o", n + ".o", n + ".S"]
                for n in ("worker", "worker_observer_fixture")]
    commands.append(["ld", "-shared", "-nostdlib", "--no-undefined", "--fatal-warnings", "--build-id=none",
        "-Bsymbolic-functions", "-z", "noexecstack", "-z", "text", "-o", "root-worker.so", "root.o", "image.o", "worker.o"])
    commands.append(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-stack-protector",
        "-no-pie", "worker_fixture.c", "worker_observer_fixture.o", "-L.", "-Wl,-rpath,$ORIGIN",
        "-Wl,--build-id=none", "-Wl,--fatal-warnings", "-Wl,-z,noexecstack",
        "-l:root-worker.so", "-o", "worker-fixture"])
    commands += [["nm", "--undefined-only", "root-worker.so"], ["readelf", "-dW", "root-worker.so"],
        ["readelf", "-rW", "root-worker.so"], ["readelf", "-lW", "root-worker.so"],
        ["nm", "--defined-only", "--extern-only", "--format=posix", "root-worker.so"]]
    logs = []
    for i, argv in enumerate(commands):
        result = subprocess.run(argv, cwd=area, capture_output=True, timeout=60)
        put(area / f"command-{i}.stdout", result.stdout); put(area / f"command-{i}.stderr", result.stderr)
        logs.append(dict(argv=argv, exit_code=result.returncode, stdout=pin(result.stdout), stderr=pin(result.stderr)))
        require(result.returncode == 0 and not result.stderr, "owned worker construction refused: " + repr(argv))
    require(not read(area / "command-4.stdout"), "native owned worker imports a runtime symbol")
    require(b"NEEDED" not in read(area / "command-5.stdout") and b"TEXTREL" not in read(area / "command-5.stdout"),
            "owned worker requires an external runtime or executable patch")
    require(b"R_X86_64" not in read(area / "command-6.stdout") and b"RWE" not in read(area / "command-7.stdout"),
            "native worker relocation or memory protections differ")
    exports = {}
    for line in read(area / "command-8.stdout").decode().splitlines():
        words = line.split(); require(words[0] not in exports and words[1] == "T", "worker exports mutable or ambiguous state")
        exports[words[0]] = int(words[2], 16)
    expected = {"ssh_root_async_" + n for n in ("start", "step", "advance", "view", "retire")}
    expected |= {"ssh_root_worker_" + n for n in ("new", "queue", "poll", "view", "close", "join")} | {"ssh_root_hia"}
    require(set(exports) == expected, "actual root worker entry inventory differs")
    image = read(area / "root.bin")
    require(pin(image) == context.members["root"]["image"], "worker root code differs from fresh actual compiler output")
    library = ctypes.CDLL(str(area / "root-worker.so"), mode=os.RTLD_LOCAL | os.RTLD_NOW)
    require(ctypes.string_at(ctypes.cast(library.ssh_root_hia, ctypes.c_void_p).value, len(image)) == image,
            "loaded worker root code differs from admitted HIA")
    report = dict(schema="hepta.runtime.root-owned-worker-build.v1", status="PASS",
        original_root_build=pin(read(original / "BUILD.json")), qualification_author=context.author,
        source={name: pin(sources[name]) for name in EXTRA}, original_root_header=pin(sources["root.h"]),
        compiler=context.compiler.identity, actual_image=context.members["root"],
        complete_original_root_qualification_source=ORIGINAL,
        commands=logs, exports=exports, runtime_object=pin(read(area / "root-worker.so")),
        private_fixture=pin(read(area / "worker-fixture")), loaded_hia_matches_actual_compilation=True,
        runtime_libc_required=False, runtime_c_required=False, mutable_global_state=False,
        private_native_observer_has_no_tls_runtime=True, public_hub_integrated=False,
        master_public_async_integrated=False, production_activated=False)
    put(area / "BUILD.json", report); context.register_build(area)
    return area


def main():
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    folder = Path(__file__).resolve(strict=True).parent
    original = (folder / "qualify_root.py").read_bytes()
    assert dict(bytes=len(original), sha256=hashlib.sha256(original).hexdigest()) == ORIGINAL
    base = load(folder / "qualify_root.py", "exact_original_root_qualification")
    base.AUTHOR_FILES = (*base.AUTHOR_FILES, *EXTRA)
    original_construct = base.construct
    captured = {}
    def add_worker(context, folder, driver, sources):
        root_build, report = original_construct(context, folder, driver, sources)
        worker = construct(context, root_build, folder, driver, sources)
        captured.update(context=context, driver=driver, worker=worker)
        return root_build, report
    base.construct = add_worker
    # Every original function, semantic assertion, case and timeout stays in
    # the unchanged base program. The added constructor produces a separate
    # runtime object; the worker execution below is a distinct domain.
    base.main()
    context, driver, build = (captured[n] for n in ("context", "driver", "worker"))
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    original_report = read(context.args.output / "QUALIFICATION.json")
    require(json.loads(original_report)["status"] == "CURRENT_ROOT_CONTINUATION_NATIVE_PASS",
            "complete original root domain did not pass")
    area = context.args.output / "worker-native"; area.mkdir()
    report = dict(schema="hepta.runtime.root-owned-worker-qualification.v1", status="INCOMPLETE",
        original_root_qualification=pin(original_report), independent_worker_domain=True,
        runtime_source=context.compiler.runtime_tuple, source_binding=pin(context.compiler.binding_raw),
        compiler=context.compiler.identity, qualification_author=context.author,
        current_image=context.members["root"], construction=pin(read(build / "BUILD.json")),
        public_hub_integrated=False, master_public_async_integrated=False, production_activated=False)
    started = time.monotonic_ns()
    try:
        context.recheck()
        argv = ["/usr/bin/strace", "-f", "-s", "300", "-o", str(area / "native.trace"), "-e",
            "trace=clone,clone3,execve,exit,exit_group,rt_sigprocmask,futex,eventfd2,mmap,mprotect,munmap,close,openat,fstat,readlinkat,getrandom,mkdirat,newfstatat,unlinkat",
            str(build / "worker-fixture"), str(area)]
        result = subprocess.run(argv, capture_output=True, timeout=60, umask=0o022)
        put(area / "stdout", result.stdout); put(area / "stderr", result.stderr)
        report["process"] = dict(argv=argv, timeout_seconds=60, timed_out=False, umask=0o022,
            exit_code=result.returncode, stdout=pin(result.stdout), stderr=pin(result.stderr), original_child_joined=True)
        require(result.returncode == 0 and not result.stderr, "actual native owned worker fixture failed")
        physical = json.loads(result.stdout)
        require(physical["status"] == "ROOT_OWNED_WORKER_PASS", "actual native owned worker did not pass")
        reader = load(folder / "read_worker.py", "root_worker_complete_readback")
        root_reader = load(folder / "read_root.py", "original_root_complete_readback")
        trace_source = "authoring/ssh_original_group/qualify.py"
        require(trace_source in context.sources, "original complete trace reader is outside captured Runtime inputs")
        trace = load(context.root / trace_source, "original_worker_kernel_trace_reader")
        report["readback"] = reader.inspect(context, area, driver, root_reader, trace, physical)
        context.recheck()
        report.update(status="CURRENT_ROOT_OWNED_WORKER_NATIVE_PASS", accepted_ticket_delivery_qualified=True,
            blocking_filesystem_effects_on_owned_native_threads=True, original_clear_tid_join_qualified=True,
            original_root_retired_before_worker_close=True, physical_worker_native_qualified=True,
            native_preclone_signal_inheritance_checked=True, original_caller_signal_masks_preserved=True,
            all_source_and_artifact_bytes_terminal_reread=True)
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_ns"] = time.monotonic_ns() - started
        put(context.args.output / "WORKER_QUALIFICATION.json", report)
        print(json.dumps(dict(status=report["status"], output=str(context.args.output))), flush=True)


if __name__ == "__main__":
    main()
