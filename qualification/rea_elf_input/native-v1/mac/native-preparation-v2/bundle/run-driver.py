# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent pure ELF input component, in this caller-owned new directory only."""
from pathlib import Path
import ctypes, hashlib, json, os, resource, signal, stat, subprocess, sys, time, traceback

B3 = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
INPUT = "df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6"
JS_IMAGE = "1fc6d2108f1a25007ef5ad2eef0d05ab83ed93b8e864cb2f401d2f04012c7142"
NUMBER_IMAGE = "6d86d4d2184b415ae7284dcebab9261ded1886a1e7fe71b9f11aeb426184edbd"
SHA = lambda b: hashlib.sha256(b).hexdigest()
D = Path(sys.argv[1]).resolve()
C = Path("/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5")
V = Path("/home/qian-qi/hia-runtime-rea-value-stream-v4-20261128-2ac5")
COMPILER = Path("/home/qian-qi/hia-runtime-rea-elf-zlib-native-build-v2-20261128-2ac5/compiler")
assert D == Path("/home/qian-qi/hia-runtime-rea-pure-input-v1-20261128-2ac5")
assert D.is_dir() and not (D / "terminal.json").exists()
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
assert ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0
commands, captured, source_before, result, adopted = [], {}, {}, {}, []
started = time.monotonic()

def identity(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]
def read_bound(path):
    path = Path(path)
    before = os.lstat(path)
    assert stat.S_ISREG(before.st_mode), str(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        assert identity(os.fstat(fd)) == identity(before), str(path)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read()
        assert identity(os.fstat(fd)) == identity(before), str(path)
    finally:
        os.close(fd)
    assert len(raw) == before.st_size and identity(os.lstat(path)) == identity(before), str(path)
    return raw, {"bytes": len(raw), "sha256": SHA(raw), "mode": stat.S_IMODE(before.st_mode),
                 "identity": identity(before)}
def bind(path):
    raw, record = read_bound(path)
    key = str(path)
    if key in captured:
        assert captured[key] == record, key
    else:
        captured[key] = record
    return raw
def exclusive(path, raw, mode=0o400):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
        os.fsync(fd)
    finally:
        os.close(fd)
    assert path.read_bytes() == raw
def copy_bound(source, relative, mode=0o400):
    raw = bind(source)
    target = D / relative
    exclusive(target, raw, mode)
    bind(target)
    return raw
def save_json(path, value):
    exclusive(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
def run(label, args, budget, stdin=None, stdout=None, check=True):
    start = time.monotonic()
    with (stdin.open("rb") if stdin is not None else open(os.devnull, "rb")) as sin, \
         (stdout if stdout is not None else D / (label + ".stdout")).open("xb") as output, \
         (D / (label + ".stderr")).open("xb") as error:
        proc = subprocess.Popen(args, stdin=sin, stdout=output, stderr=error,
                                start_new_session=True, env={**os.environ, "LC_ALL": "C", "LANG": "C"})
        try:
            code = proc.wait(timeout=budget)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            code = proc.wait(timeout=3)
            commands.append({"label": label, "argv": args, "pid": proc.pid, "exit": code,
                             "timeout": budget, "timed_out": True, "elapsed": time.monotonic() - start})
            raise
    row = {"label": label, "argv": args, "pid": proc.pid, "exit": code,
           "timeout": budget, "timed_out": False, "elapsed": time.monotonic() - start}
    commands.append(row)
    print(json.dumps(row), flush=True)
    if check and code:
        raise RuntimeError(label + " failed")
    return code
def source_check(first, final_name="original-source-after.json"):
    original_map = json.loads(bind(C / "pure-original-build-v1/original-project-after.json"))
    assert len(original_map) == 5502
    checked = {}
    for relative, pin in original_map.items():
        rel = Path(relative)
        assert not rel.is_absolute() and ".." not in rel.parts
        raw, actual = read_bound(C / "original-project" / rel)
        assert len(raw) == pin["bytes"] and SHA(raw) == pin["sha256"] and actual["mode"] == pin["mode"], relative
        checked[relative] = actual
    if first:
        source_before.update(checked)
        save_json(D / "original-source-before.json", checked)
    else:
        assert checked == source_before
        save_json(D / final_name, checked)
def recheck_all():
    for path, expected in captured.items():
        unused, actual = read_bound(Path(path))
        assert actual == expected, path
def reap_owned():
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
            if pid == 0:
                raise RuntimeError("owned descendant remains")
            adopted.append([pid, status])
        except ChildProcessError:
            break
    assert not adopted, adopted

try:
    input_manifest = json.loads(bind(D / "input-manifest.json"))
    assert input_manifest["schema"] == "hepta.runtime.rea-elf-input-prepared-files.v1"
    for relative, pin in input_manifest["files"].items():
        raw = bind(D / relative)
        assert len(raw) == pin["bytes"] and SHA(raw) == pin["sha256"], relative
    assert SHA(bind(D / "rea_elf_input.hepta")) == INPUT
    plan = json.loads(bind(D / "plan.json"))
    assert plan["cases"] == 902 and plan["paused_btree_v3_included"] is False
    source_check(True)
    original_terminal = json.loads(bind(C / "pure-original-build-v1/terminal.json"))
    assert original_terminal["state"] == "PASS"
    original_binary = copy_bound(C / "full-original-target/release/hia-rea-pure-original", "original-pinned-observer", 0o500)
    assert len(original_binary) == 741320
    assert SHA(original_binary) == "92eec862a620fa5acc907545bc8a33f26a1b8babce41c2e998f1a2404d4b9c9f"
    js_receipt = json.loads(copy_bound(C / "js-number-qualification-v1/terminal.json", "dependencies/js-number-prior-qualification.json"))
    assert js_receipt["state"] == "PASS" and js_receipt["native"]["cases"] == 15060
    assert js_receipt["native"]["constructor_controls"] == 28
    compiler_inputs_raw = bind(D / "originals/compiler-inputs.json")
    assert SHA(compiler_inputs_raw) == "b2da44b11eebd63311b669506e913c83e4501b9b37d48a90234d718a012ce355"
    compiler_inputs = json.loads(compiler_inputs_raw)
    for relative in ("observer.py", "manifest.json", "hia_native_loader.py", "compiler.image.bin", "compiler.hepta"):
        compiler_raw = copy_bound(COMPILER / relative, "compiler/" + relative)
        assert len(compiler_raw) == compiler_inputs[relative]["bytes"] and SHA(compiler_raw) == compiler_inputs[relative]["sha256"], relative
    compiler_manifest = json.loads(bind(D / "compiler/manifest.json"))
    assert SHA(bind(D / "compiler/compiler.image.bin")) == B3
    assert compiler_manifest["image_sha256"] == B3
    assert compiler_manifest["source_sha256"] == SHA(bind(D / "compiler/compiler.hepta"))
    for name, source_folder, members in (
        ("decode", V / "successor-construction/decode-native-1", ("manifest.json", "decode.hepta", "module.image.bin")),
        ("finish", V / "finish-construction/finish-native-1", ("manifest.json", "finish.hepta", "module.image.bin")),
        ("number", V / "value-image", ("compiler-observation.json", "compiler-output.full.bin")),
        ("js-number", C / "native-js-number-build-v1/build-1", ("compiler-observation.json", "compiler-output.full.bin")),
    ):
        for member in members:
            copy_bound(source_folder / member, "dependencies/" + name + "/" + member)
    for name, image_sha in (("number", NUMBER_IMAGE), ("js-number", JS_IMAGE)):
        folder = D / "dependencies" / name
        observation = json.loads(bind(folder / "compiler-observation.json"))
        full = bind(folder / "compiler-output.full.bin")
        assert len(full) == 1048576 and SHA(full) == observation["output_sha256"]
        assert SHA(full[:observation["return"]]) == image_sha
        assert observation["source_unchanged"] is True and not observation["forbidden_compiler_modules_loaded"]
    save_json(D / "captured-prerequisites-before.json", captured)
    for build in (1, 2):
        output = D / ("build-" + str(build))
        output.mkdir(mode=0o700)
        run("native-build-" + str(build), ["/usr/bin/python3", "-I", "-S", "-B",
            str(D / "compiler/observer.py"), str(D / "compiler"), str(D / "compiler/manifest.json"),
            str(D / "rea_elf_input.hepta"), str(output)], 20)
        observation = json.loads((output / "compiler-observation.json").read_bytes())
        full = (output / "compiler-output.full.bin").read_bytes()
        assert len(full) == 1048576 and SHA(full) == observation["output_sha256"]
        assert observation["source_sha256"] == INPUT and observation["source_unchanged"] is True
        assert not observation["forbidden_compiler_modules_loaded"] and 0 < observation["return"] < len(full)
        image = full[:observation["return"]]
        exclusive(output / "image.bin", image)
        save_json(output / "module-manifest.json", {
            "schema": "hepta.runtime.native-module.v1", "name": "rea-elf-input",
            "abi": "hepta.runtime.borrowed-bytes.linux-x86_64.v1", "target": "linux-x86_64",
            "source_sha256": INPUT, "image_sha256": SHA(image), "image_bytes": len(image),
            "compiler_commit": "d3e2c90173cf733e42b299d0c4274df4b593a12f", "compiler_sha256": B3,
            "qualification": "independent_pure_component", "native_behavior_qualified": False,
            "complete_nativebuild_qualified": False, "public_worker_qualified": False,
            "whole_runtime_qualified": False})
        for filename in ("compiler-observation.json", "compiler-output.full.bin", "image.bin", "module-manifest.json"):
            bind(output / filename)
    assert (D / "build-1/image.bin").read_bytes() == (D / "build-2/image.bin").read_bytes()
    run("original-input", [str(D / "original-pinned-observer")], 120, D / "original.stdin", D / "original.stdout")
    reference_raw = (D / "original.stdout").read_bytes()
    reference_lines = [line for line in reference_raw.split(b"\n") if line]
    assert len(reference_lines) == 902
    for line in reference_lines:
        reply = json.loads(line)
        assert set(reply) in ({"ok"}, {"error", "wire"})
    source_check(False)
    save_json(D / "original-receipt.json", {"schema": "hepta.runtime.rea-elf-input-original-execution.v1",
        "exit": 0, "cases": 902, "binary_bytes": len(original_binary), "binary_sha256": SHA(original_binary),
        "stdin_sha256": SHA((D / "original.stdin").read_bytes()), "stdout_sha256": SHA(reference_raw),
        "source_files": len(source_before), "source_unchanged": True,
        "semantic_python_oracle": False, "original_wire_preserved": True,
        "source_build_receipt": original_terminal})
    bind(D / "original.stdout")
    bind(D / "original-receipt.json")
    native_code = run("native-input", ["/usr/bin/python3", "-I", "-S", "-B",
                      str(D / "qualify_rea_elf_input.py"), str(D), str(D / "native")], 120, check=False)
    native_terminal = json.loads((D / "native/terminal.json").read_bytes())
    if native_terminal.get("frame_capture", {}).get("closed"):
        run("complete-frame-readback", ["/usr/bin/python3", "-I", "-S", "-B",
            str(D / "readback_rea_elf_input_frames.py"), str(D), str(D / "native"), str(D / "readback")], 120)
    else:
        raise RuntimeError("native frame capture did not reach a complete terminal")
    assert native_code == 0 and native_terminal["state"] == "PASS_OBSERVATIONS_PENDING_COMPLETE_READBACK"
    readback = json.loads((D / "readback/terminal.json").read_bytes())
    assert readback["state"] == "PASS_COMPLETE_READBACK" and readback["frames"] == native_terminal["calls"]
    recheck_all()
    reap_owned()
    result = {"state": "PASS", "scope": "independent pure ELF input component only",
              "cases": 902, "native": native_terminal, "complete_readback": readback,
              "commands": commands, "elapsed": time.monotonic() - started,
              "source_unchanged": True, "source_files": len(source_before),
              "native_hia_qualified": True, "public_worker_qualified": False,
              "whole_runtime_qualified": False, "original_wire_projection_qualified": False,
              "complete_nativebuild_qualified": False, "adopted": adopted,
              "paused_btree_v3_included": False}
except BaseException:
    result = {"state": "FAIL", "scope": "independent pure ELF input component only",
              "commands": commands, "elapsed": time.monotonic() - started,
              "traceback": traceback.format_exc(), "native_hia_qualified": False,
              "public_worker_qualified": False, "whole_runtime_qualified": False,
              "paused_btree_v3_included": False, "adopted": adopted}
    raise
finally:
    try:
        if len(source_before) == 5502:
            source_check(False, "original-source-final.json")
        recheck_all()
        result["captured_prerequisites_unchanged"] = True
    except BaseException:
        result["state"] = "FAIL"
        result["native_hia_qualified"] = False
        result["captured_prerequisites_unchanged"] = False
        result["final_custody_error"] = traceback.format_exc()
    try:
        reap_owned()
    except BaseException:
        result["state"] = "FAIL"
        result["native_hia_qualified"] = False
        result["final_reap_error"] = traceback.format_exc()
    result["adopted"] = adopted
    save_json(D / "captured-prerequisites-after.json", captured)
    save_json(D / "terminal.json", result)
    print(json.dumps(result), flush=True)
    if result["state"] != "PASS":
        raise RuntimeError("pure input component failed; originals retained")
