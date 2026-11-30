#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Public interface qualification only. Reuse one authenticated retained ELF."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import sys
import time
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OUT = Path(os.environ["RUNNER_TEMP"]) / "exp235-interface"
OUT.mkdir(mode=0o700, exist_ok=False)
START = time.monotonic()


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def save(name, raw):
    path = OUT / name
    with path.open("xb") as stream:
        if stream.write(raw) != len(raw):
            raise OSError("short interface evidence write")
        stream.flush()
        os.fsync(stream.fileno())


def cpu(who):
    value = resource.getrusage(who)
    return value.ru_utime + value.ru_stime


def budget():
    if time.monotonic() - START > 120 or cpu(resource.RUSAGE_SELF) + cpu(resource.RUSAGE_CHILDREN) > 120:
        raise TimeoutError("public interface qualification budget")


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


def main():
    result = dict(schema="hepta.exp235-public-interface-controls.v1", complete=False,
        controls=[], source_commit=os.environ["SOURCE_COMMIT"], original_array_reads=0,
        model_forwards=0, hidden_forwards=0, head_forwards=0, dp_calls=0,
        native_builds=0, old_controls_reexecuted=0, actual_2157_study_executed=False,
        whole_science_owner_qualified=False, timeout_cleanup_qualified=False)
    try:
        protocol_raw = (HERE / "INTERFACE_PROTOCOL.json").read_bytes()
        protocol = json.loads(protocol_raw)
        if protocol["status"] != "FROZEN_PUBLIC_CONTROLS_ONLY":
            raise ValueError("public-only frozen control contract")
        source = {}
        for relative, expected in protocol["source_files"].items():
            path = REPO / relative
            if path.is_symlink() or pin(path.read_bytes()) != expected:
                raise ValueError("full public source closure differs")
            source[relative] = expected
        if sys.version_info[:2] != (3, 12):
            raise ValueError("separate public CPython3.12 profile")
        save("SOURCE.json", canonical(dict(source_commit=result["source_commit"],
            protocol=pin(protocol_raw), files=source)))
        # The unchanged reader follows only GitHub's official signed artifact URL,
        # with the token confined to the approved GitHub API origin.
        artifact_reader = module("existing_exp235_artifact_reader", HERE.parent / "read_artifacts.py")
        spec = artifact_reader.SPECS[1]
        if spec["artifact_id"] != protocol["retained_artifact"]["id"]:
            raise ValueError("one exact terminal artifact")
        raw_zip = artifact_reader.download(spec)
        artifact = artifact_reader.verify(spec, raw_zip)
        if artifact["whole_zip"] != protocol["retained_artifact"]["whole_zip"]:
            raise ValueError("retained artifact whole identity")
        save("RETAINED_ARTIFACT.json", canonical(artifact))
        with zipfile.ZipFile(__import__("io").BytesIO(raw_zip)) as archive:
            binary = archive.read(spec["binary"])
        if pin(binary) != protocol["retained_artifact"]["elf"]:
            raise ValueError("retained standalone ELF")
        save("hepta-renewal-exp235-terminal", binary)
        executable = OUT / "hepta-renewal-exp235-terminal"
        executable.chmod(0o500)
        # No credential is inherited by the numerical child.
        os.environ.pop("GH_TOKEN", None)
        wheel_root = Path(os.environ["NUMPY_WHEEL_DIR"])
        wheels = list(wheel_root.glob("numpy-2.3.5-*.whl"))
        if len(wheels) != 1:
            raise ValueError("one complete exact-version public wheel")
        wheel_raw = wheels[0].read_bytes()
        if len(wheel_raw) > 32 << 20:
            raise ValueError("public wheel byte cap")
        save("NUMPY_WHEEL.json", canonical(dict(filename=wheels[0].name, **pin(wheel_raw))))
        import numpy as np
        import numpy._core._multiarray_umath as extension
        if np.__version__ != "2.3.5":
            raise ValueError("public NumPy version")
        extension_raw = Path(extension.__file__).read_bytes()
        init_raw = Path(np.__file__).read_bytes()
        with zipfile.ZipFile(__import__("io").BytesIO(wheel_raw)) as archive:
            matches = [name for name in archive.namelist()
                       if name == "numpy/_core/" + Path(extension.__file__).name]
            if len(matches) != 1 or archive.read(matches[0]) != extension_raw or archive.read("numpy/__init__.py") != init_raw:
                raise ValueError("actual imported extension and init must match complete retained wheel")
        profile = dict(python_version=sys.version, python_elf=pin(Path(sys.executable).resolve().read_bytes()),
            numpy_version=np.__version__, numpy_extension=pin(extension_raw), numpy_init=pin(init_raw),
            numpy_wheel=dict(filename=wheels[0].name, **pin(wheel_raw)),
            cpu_features=extension.__cpu_features__, exp_dispatch=np.lib.introspect.opt_func_info(func_name="exp"),
            pool_environment={key:os.environ.get(key) for key in
                ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS")},
            original_numeric_profile_qualified=False)
        save("PUBLIC_PROFILE.json", canonical(profile))
        # All modules below were whole-file authenticated before any research import.
        sys.path.insert(0, str(HERE))
        import test_interface as tests
        if [fn.__name__ for fn in tests.CONTROLS] != protocol["controls"]:
            raise ValueError("exact two new controls")
        for fn in tests.CONTROLS:
            budget()
            directory = OUT / fn.__name__
            directory.mkdir(mode=0o700)
            start, own0, child0 = time.monotonic(), cpu(resource.RUSAGE_SELF), cpu(resource.RUSAGE_CHILDREN)
            work = {}
            record = dict(name=fn.__name__, passed=False, work=work)
            try:
                record["observed"] = fn(directory, executable, work, budget)
                budget()
                record["passed"] = True
            except BaseException as exc:
                record["error"] = dict(type=type(exc).__name__,
                    message_sha256=hashlib.sha256(str(exc).encode()).hexdigest())
                raise
            finally:
                record["self_cpu_seconds"] = cpu(resource.RUSAGE_SELF) - own0
                record["waited_child_cpu_seconds"] = cpu(resource.RUSAGE_CHILDREN) - child0
                record["wall_seconds_before_receipt"] = time.monotonic() - start
                record["cost_scope"] = "Per-control process CPU plus actual waited descendants; not build or dependency provisioning. Final receipt writes excluded."
                result["controls"].append(record)
                save(fn.__name__ + ".json", canonical(record))
                print("EXP235_INTERFACE_CONTROL " + json.dumps(record, sort_keys=True), flush=True)
        result["complete"] = all(row["passed"] for row in result["controls"]) and len(result["controls"]) == 2
    except BaseException as exc:
        result["error"] = dict(type=type(exc).__name__, message_sha256=hashlib.sha256(str(exc).encode()).hexdigest())
    finally:
        result["process_cpu_seconds_before_final_receipt"] = cpu(resource.RUSAGE_SELF)
        result["waited_children_cpu_seconds_before_final_receipt"] = cpu(resource.RUSAGE_CHILDREN)
        result["body_wall_seconds_before_final_receipt"] = time.monotonic() - START
        result["cost_scope"] = "Cumulative qualifier CPU includes imports and readback; body wall starts after stdlib imports. Final receipt, workflow upload and prior wheel provisioning excluded."
        save("RESULT.json", canonical(result))
        print("EXP235_INTERFACE_RESULT " + json.dumps(result, sort_keys=True), flush=True)
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
