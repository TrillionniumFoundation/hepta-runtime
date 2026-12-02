"""One real public owner -> Python execve -> Rust leader -> immutable archive control."""
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import time
import traceback
import zipfile


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(raw)


def main(core, binary, build_file, output):
    started = time.monotonic(); cpu = time.process_time()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    core, binary, output = Path(core), Path(binary), Path(output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = output / "source"; source.mkdir()
    result = dict(schema="hepta.native.same-pid-public-control.v1", all_pass=False,
        controls_attempted=1, original_models=0, graphs=0, model_forwards=0, optimizer_calls=0,
        owner_process_effect_unknown=True, error=None)
    try:
        protocol = json.loads((core / "PROTOCOL.json").read_bytes())
        for name in ("run.py", "owned_process.py"):
            raw = (core / name).read_bytes(); (source / name).write_bytes(raw)
        raw_build = Path(build_file).read_bytes(); build = json.loads(raw_build)
        (source / "BUILD.json").write_bytes(raw_build)
        if pin((source / "owned_process.py").read_bytes()) != {"bytes": 11037, "sha256": "9bc0f7b69d57c948f9a05f4b87b1303016ec5897c9cfee61a377b69b664ba214"}:
            raise ValueError("original qualified owner bytes")
        protocol.update(status="FROZEN_FOR_ONE_LOCAL_STUDY", mode="public-same-pid-exec-control",
            source_files={name: pin((source / name).read_bytes()) for name in ("run.py", "owned_process.py", "BUILD.json")},
            binary=pin(binary.read_bytes()), native_source_commit=build["source_commit"],
            actual_original_study_authorized=False)
        protocol_pin = write(source / "PROTOCOL.json", protocol)
        inputs = output / "INPUTS.json"
        write(inputs, dict(binary=str(binary.resolve()), original_root=None))
        request = output / "REQUEST.json"
        request_pin = write(request, dict(schema="hepta-single-python-owned-request-v1",
            source_root=str(source.resolve()), protocol_sha256=protocol_pin["sha256"],
            inputs=str(inputs.resolve()), output=str((output / "owner").resolve())))
        try:
            completed = subprocess.run([sys.executable, "-B", str(source / "owned_process.py"),
                str(request), request_pin["sha256"]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=180, check=False)
        except subprocess.TimeoutExpired as error:
            if error.output is not None: (output / "OWNER.stdout.prefix").write_bytes(error.output)
            if error.stderr is not None: (output / "OWNER.stderr.prefix").write_bytes(error.stderr)
            result["timeout_prefix_observed"] = dict(stdout=error.output is not None, stderr=error.stderr is not None)
            raise
        (output / "OWNER.stdout").write_bytes(completed.stdout)
        (output / "OWNER.stderr").write_bytes(completed.stderr)
        result["owner_exit_code"] = completed.returncode
        final = json.loads((output / "owner/OWNED_FINAL.json").read_bytes())
        process = final["process"]
        if not process["cleanup_certain"] or not process["all_children_absent_echild"]:
            raise ValueError("unknown writer: do not inspect a live science directory")
        result["owner_process_effect_unknown"] = False
        if completed.returncode or final["terminal"] != "SUCCEEDED" or process["unexpected_descendants"]:
            raise ValueError("original real owner did not qualify")
        science = output / "owner/science"
        native = json.loads((science / "RESULT.json").read_bytes())
        preexec = json.loads((science / "PRE_EXEC.json").read_bytes())
        if not (native["status"] == "COMPLETE" and native["public_exec_control_only"]
                and native["same_pid"] and native["native_pid"] == preexec["pid"]
                and native["native_pid"] == process["waited"][0]["pid"]
                and len(process["waited"]) == 1 and native["original_checkpoints"] == 0
                and native["model_forwards"] == 0 and native["optimizer_calls"] == 0):
            raise ValueError("actual single native leader acknowledgement")
        archive = (output / "owner/RESULTS.zip").read_bytes()
        if pin(archive) != {key: final["archive"][key] for key in ("bytes", "sha256")}:
            raise ValueError("owner archive complete bytes")
        with zipfile.ZipFile(output / "owner/RESULTS.zip") as bundle:
            manifest = json.loads(bundle.read("ARTIFACT_MEMBERS.json"))
            if bundle.testzip() is not None or len(bundle.namelist()) != len(set(bundle.namelist())):
                raise ValueError("complete public archive CRC and unique members")
            if set(bundle.namelist()) != set(manifest) | {"ARTIFACT_MEMBERS.json"}:
                raise ValueError("complete archive membership")
            for name, expected in manifest.items():
                if pin(bundle.read(name)) != expected:
                    raise ValueError("complete archive member commitment")
        result.update(all_pass=True, controls_passed=1, same_science_pid=True,
            only_one_actual_science_child=True, archive=final["archive"],
            original_owner=process, owner_whole_cpu_seconds=final["whole_cpu_seconds"],
            owner_whole_wall_seconds=final["whole_wall_seconds"],
            native_numeric= dict(before=native["numeric_before"], after=native["numeric_after"]),
            actual_original_checkpoint_qualified=False, timeout_cleanup_qualified=False,
            no_repeated_old_owner_or_model_controls=True)
    except BaseException:
        result["error"] = traceback.format_exc()
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    result["wrapper_body_cpu_seconds"] = time.process_time() - cpu
    result["wrapper_waited_child_cpu_prefix_seconds"] = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
    result["wrapper_body_wall_seconds"] = time.monotonic() - started
    result["complete_wrapper_cost"] = not result["owner_process_effect_unknown"]
    write(output / "EXEC_CONTROL.json", result)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
