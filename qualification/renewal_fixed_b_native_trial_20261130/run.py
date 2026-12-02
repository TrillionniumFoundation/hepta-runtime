"""Pin a fixed source in the owned science leader, then exec the native ELF in place."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import resource
import stat
import sys
import time
import traceback


SCHEMA = "hepta.renewal.fixed-b-native-exec-study.v1"
ACTUAL = "original-fit53-gen-ordinal0-world48"
CONTROL = "public-same-pid-exec-control"
PINS = {
    "original_protocol": {"bytes": 412929, "sha256": "adca7eed0c7dc63a5d884fc44f8e8431d7dae56eb44d0566d522eb8dae405d10"},
    "model": {"bytes": 172562, "sha256": "b412cd6743563caaa57d66399c46afdd7394bfd4fe4c964a84e221b3c23ffd24"},
    "graph": {"bytes": 11560, "sha256": "34a32e555b406c9125bd274a969af280a4039744b86a177687c078bb909665a4"},
}
OWNER_PIN = {"bytes": 11037, "sha256": "9bc0f7b69d57c948f9a05f4b87b1303016ec5897c9cfee61a377b69b664ba214"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def read(path, cap):
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= cap:
        raise ValueError("bounded regular input")
    with path.open("rb") as stream:
        raw = stream.read(cap + 1)
    if len(raw) > cap:
        raise ValueError("input extent changed")
    return raw


def pinned(path, pin, cap):
    raw = read(path, cap)
    if len(raw) != pin["bytes"] or sha(raw) != pin["sha256"]:
        raise ValueError("whole-file source pin mismatch")
    return raw


def relative(root, name):
    name = PurePosixPath(name)
    if name.is_absolute() or ".." in name.parts or "\\" in str(name):
        raise ValueError("protocol relative source path")
    path = root.joinpath(*name.parts)
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("protocol source escaped original root")
    return path


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    if len(raw) > 2 << 20:
        raise ValueError("bounded pre-exec record")
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    if Path(path).read_bytes() != raw:
        raise ValueError("pre-exec record readback")
    return dict(bytes=len(raw), sha256=sha(raw))


def main(protocol_path, protocol_sha, inputs_path, output):
    started = time.monotonic()
    out = Path(output)
    work = dict(source_files_verified=0, original_files_verified=0,
                native_exec_attempted=False, python_model_forwards=0,
                hidden_forwards=0, optimizer_calls=0, neural_gradients=0)
    try:
        path = Path(protocol_path)
        raw_protocol = read(path, 128 << 10)
        if sha(raw_protocol) != protocol_sha:
            raise ValueError("frozen native-study protocol")
        protocol = decode(raw_protocol)
        if (protocol["schema"] != SCHEMA or protocol["status"] != "FROZEN_FOR_ONE_LOCAL_STUDY"
                or protocol["mode"] not in (ACTUAL, CONTROL) or protocol["original_input_pins"] != PINS
                or protocol["source_files"].get("owned_process.py") != OWNER_PIN):
            raise ValueError("fixed source and owner contract")
        for name, pin in protocol["source_files"].items():
            pinned(relative(path.parent, name), pin, 1 << 20)
            work["source_files_verified"] += 1
        out.mkdir(mode=0o700, exist_ok=False)
        inputs = decode(read(inputs_path, 16 << 10))
        if set(inputs) != {"binary", "original_root"}:
            raise ValueError("exact private input locator schema")
        binary = Path(inputs["binary"])
        pinned(binary, protocol["binary"], 32 << 20)
        if not os.access(binary, os.X_OK):
            raise ValueError("qualified native binary executable bit")
        build = decode(pinned(path.parent / "BUILD.json", protocol["source_files"]["BUILD.json"], 1 << 20))
        if (build["binary"] != protocol["binary"] or build["source_commit"] != protocol["native_source_commit"]
                or build["rust_toolchain"] != "1.95.0"):
            raise ValueError("independently sealed ELF/build-source binding")
        original_protocol = parent = graph = b""
        if protocol["mode"] == ACTUAL:
            root = Path(inputs["original_root"])
            original_protocol = pinned(root / "ORIGINAL_PROTOCOL.json", PINS["original_protocol"], 1 << 20)
            work["original_files_verified"] += 1
            original = decode(original_protocol)
            fit = original["fits"]["53"]
            item = fit["graphs"][0]
            if item["world_index"] != 48 or item["row_start"] != 21836 or item["row_end"] != 22142:
                raise ValueError("fixed original GEN ordinal0 only")
            for name, record in (("model", fit["model"]), ("graph", item["graph"])):
                if {k: record[k] for k in ("bytes", "sha256")} != PINS[name]:
                    raise ValueError("original declared source pin")
            parent = pinned(relative(root, fit["model"]["path"]), PINS["model"], 256 << 10)
            work["original_files_verified"] += 1
            graph = pinned(relative(root, item["graph"]["path"]), PINS["graph"], 256 << 10)
            work["original_files_verified"] += 1
        elif inputs["original_root"] is not None:
            raise ValueError("public control cannot access an original source")
        if time.monotonic() - started > 30:
            raise TimeoutError("pre-exec whole-source admission deadline")
        usage = resource.getrusage(resource.RUSAGE_SELF)
        preexec = write(out / "PRE_EXEC.json", dict(schema="hepta.native.same-pid.pre-exec.v1",
            pid=os.getpid(), protocol_sha256=protocol_sha, mode=protocol["mode"], work=work,
            native_binary=protocol["binary"], native_source_commit=protocol["native_source_commit"],
            python_cpu_cumulative_seconds=usage.ru_utime + usage.ru_stime,
            python_body_wall_seconds=time.monotonic() - started,
            exec_intent_is_not_native_execution_acknowledgement=True))
        request = dict(schema="hepta.renewal.fixed-b-native-exec-request.v1", mode=protocol["mode"],
            preexec_pid=os.getpid(), original_protocol_utf8=original_protocol.decode(),
            checkpoint_gzip_hex=parent.hex(), graph_gzip_hex=graph.hex(),
            preexec_receipt_sha256=preexec["sha256"])
        request_pin = write(out / "REQUEST.json", request)
        work["native_exec_attempted"] = True
        os.execve(binary, [str(binary), str(out / "REQUEST.json"), request_pin["sha256"], str(out)], dict(os.environ))
        raise AssertionError("execve returned without an error")
    except BaseException:
        failure = dict(schema="hepta.native.same-pid.pre-exec-failure.v1", status="FAILED",
            work=work, native_execution_entered=False, error=traceback.format_exc(),
            python_body_wall_seconds=time.monotonic() - started, promotion=False)
        if out.is_dir() and not (out / "RESULT.json").exists():
            write(out / "RESULT.json", failure)
        raise


if __name__ == "__main__":
    main(*sys.argv[1:])
