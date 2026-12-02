"""Compile the isolated source and run only its one new public exec composition control."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import time
import traceback


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def main(core, output):
    started = time.monotonic(); cpu = time.process_time()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    core = Path(core); root = Path.cwd(); out = Path(output)
    out.mkdir(parents=True, exist_ok=False)
    receipt = dict(schema="hepta.fixed-b-native-original.build-and-exec-control.v1",
        commands=[], all_pass=False, model_calls=0, original_checkpoints=0,
        optimizer_calls=0, public_exec_controls_attempted=0, error=None)
    try:
        protocol = json.loads((core / "PROTOCOL.json").read_bytes())
        for name, expected in protocol["source_pins"].items():
            if pin((core / name).read_bytes()) != expected:
                raise ValueError("new fixed source pin mismatch: " + name)
        binary_name = "hepta-renewal-fixed-b-native-trial"
        commands = [
            ("format", ["cargo", "+1.95.0", "fmt", "--manifest-path", str(core / "Cargo.toml"), "--all", "--", "--check"]),
            ("check", ["cargo", "+1.95.0", "check", "--locked", "--manifest-path", str(core / "Cargo.toml"), "--bin", binary_name]),
            ("clippy", ["cargo", "+1.95.0", "clippy", "--locked", "--manifest-path", str(core / "Cargo.toml"), "--bin", binary_name, "--", "-D", "warnings"]),
            ("release", ["cargo", "+1.95.0", "build", "--locked", "--release", "--manifest-path", str(core / "Cargo.toml"), "--bin", binary_name]),
        ]
        for label, argv in commands:
            start = time.monotonic(); old = resource.getrusage(resource.RUSAGE_CHILDREN)
            result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            new = resource.getrusage(resource.RUSAGE_CHILDREN)
            (out / (label + ".stdout")).write_bytes(result.stdout)
            (out / (label + ".stderr")).write_bytes(result.stderr)
            receipt["commands"].append(dict(command=label, exit_code=result.returncode,
                waited_cpu_seconds=new.ru_utime + new.ru_stime - old.ru_utime - old.ru_stime,
                wall_seconds=time.monotonic() - start))
            if result.returncode:
                raise RuntimeError("native build stage failed: " + label)
        source_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        if source_commit != os.environ["EXPECTED_SOURCE"]:
            raise ValueError("exact source checkout")
        source_paths = set()
        for directory in (core, Path("qualification/renewal_fixed_b_proposal_20261130"),
                Path("qualification/renewal_fixed_b_cell_20261130"), Path("qualification/renewal_exact_envelope_20261129"),
                Path("src/mcp/weight_semantic")):
            source_paths.update(directory.rglob("*.rs"))
            for name in ("Cargo.toml", "Cargo.lock"):
                if (directory / name).is_file(): source_paths.add(directory / name)
        source_paths.update(Path(name) for name in ("src/mcp/weight_semantic.rs",
            "src/mcp/weight_renewal_q147.rs", "src/mcp/weight_renewal_q147_norm.rs",
            "qualification/renewal_q147_active_20261129/src/solver.rs",
            "qualification/renewal_q147_active_20261129/src/dependency.rs"))
        source_paths = {path for path in source_paths if "target" not in path.parts}
        repository_sources = {str(path): pin(path.read_bytes()) for path in sorted(source_paths)}
        original = core / "target/release" / binary_name
        worker = out / binary_name; shutil.copyfile(original, worker); worker.chmod(0o700)
        build = dict(schema="hepta.fixed-b-native-executable-build.v1", source_commit=source_commit,
            rust_toolchain="1.95.0", rustc_version=subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True),
            binary=pin(worker.read_bytes()), repository_sources=repository_sources,
            source_manifest_scope="selected repository source superset plus isolated Cargo.lock; dynamic libc/libm identity is separate",
            complete_dynamic_execution_closure_authenticated=False,
            compiler_commands=receipt["commands"], private_data_in_build=False)
        write(out / "BUILD.json", build)
        receipt["binary"] = build["binary"]
        receipt["build_metadata"] = pin((out / "BUILD.json").read_bytes())
        spec = importlib.util.spec_from_file_location("native_exec_control", core / "qualify_exec.py")
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        receipt["public_exec_controls_attempted"] = 1
        status = module.main(core, worker.resolve(), out / "BUILD.json", out / "exec_control")
        receipt["exec_control"] = json.loads((out / "exec_control/EXEC_CONTROL.json").read_bytes())
        if status != 0 or not receipt["exec_control"]["all_pass"]:
            raise RuntimeError("new original-API native exec composition control failed")
        receipt["all_pass"] = True
    except BaseException:
        receipt["error"] = traceback.format_exc()
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt["driver_body_cpu_seconds"] = time.process_time() - cpu
    receipt["waited_child_cpu_prefix_seconds"] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    receipt["driver_body_wall_seconds"] = time.monotonic() - started
    write(out / "BUILD_CONTROL_RESULT.json", receipt)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
