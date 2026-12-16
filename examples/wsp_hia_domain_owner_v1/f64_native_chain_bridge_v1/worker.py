# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exactly one qualified native byte call. No model, tensor library, planner or shell."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys

PATCH_SHA = "a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225"
GATE_SHA = "b51ae0709c8cc7b1d132ae41e15f20cee119d0a74e78be1667aa740119f9b428"
PROTOCOL = "214db76bd9443fa92df354c5eea9ecdef1d35c6f929ca8836d4743a127bda985"
CAP = 16384


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def need(value, label):
    if not value:
        raise ValueError(label)


def read(path, cap, expected=None, executable=False):
    path = Path(path)
    need(path.is_absolute(), "absolute source")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= cap and
             (executable or before.st_nlink == 1), "bounded regular source")
        data = bytearray()
        while len(data) <= cap:
            chunk = os.read(fd, min(65536, cap + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)
        need(signature(before) == signature(after) and len(data) == before.st_size, "source stable")
        raw = bytes(data)
        if expected is not None:
            need(set(expected) == {"bytes", "sha256"} and type(expected["bytes"]) is int and
                 expected == {"bytes": len(raw), "sha256": sha(raw)}, "full source pin")
        return raw
    finally:
        os.close(fd)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def retain(root, name, raw, mode=0o600):
    need(type(raw) is bytes and len(raw) <= 262144, "bounded raw child evidence")
    fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            need(n > 0, "complete write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(root)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def full_hex(value, size):
    need(type(value) is str and len(value) == size * 2 and
         all(c in "0123456789abcdef" for c in value), "exact lowercase input hex")
    return bytes.fromhex(value)


def validate(spec, spec_path):
    keys = {"schema", "ordinal", "kind", "claim_directory", "python_image_sha256", "worker_sha256",
            "image_path", "image_pin", "input0_hex", "input1_hex", "output_bytes", "context_path"}
    need(type(spec) is dict and set(spec) == keys, "closed call spec")
    need(spec["schema"] == "wsp-f64-single-native-call.v1", "call schema")
    need(spec["ordinal"] in ("1", "2", "3", "4"), "fixed four call plan")
    ordinal = int(spec["ordinal"])
    root = Path(spec["claim_directory"])
    need(root.is_absolute() and root.name == "claim_%02d" % ordinal and
         root.parent.resolve(strict=True) == root.parent, "private real claim parent")
    need(Path(spec_path) == root.parent / ("call_%02d.json" % ordinal), "fixed call basename")
    if spec["kind"] == "patch":
        need(ordinal in (1, 3) and spec["output_bytes"] == "1568" and spec["context_path"] is None,
             "forward or inverse only")
        need(spec["image_pin"] == {"bytes": 27632, "sha256": PATCH_SHA}, "qualified original patch")
        x = full_hex(spec["input0_hex"], 1568)
        need(type(spec["input1_hex"]) is str and len(spec["input1_hex"]) in (48, 96, 144), "1..3 records")
        y = full_hex(spec["input1_hex"], len(spec["input1_hex"]) // 2)
        return root, x, y, 1568, "wsp18_patch_f0"
    need(spec["kind"] == "gate" and ordinal in (2, 4) and spec["output_bytes"] == "1024" and
         spec["image_pin"] == {"bytes": 167232, "sha256": GATE_SHA} and
         spec["context_path"] == str(root.parent / ("call_%02d.context.json" % ordinal)), "qualified gate")
    return root, full_hex(spec["input0_hex"], 1024), full_hex(spec["input1_hex"], 2048), 1024, "wspdomv1_f9"


def main(argv):
    need(len(argv) == 2 and sys.flags.isolated and sys.dont_write_bytecode, "isolated -I -B two args")
    resource.setrlimit(resource.RLIMIT_CPU, (5, 6))
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("native owner 8s")))
    signal.alarm(8)
    affinity = os.sched_getaffinity(0)
    need(bool(affinity), "one permitted CPU")
    os.sched_setaffinity(0, {min(affinity)})
    raw = read(argv[0], 32768)
    need(sha(raw) == argv[1], "exact sealed call spec")
    spec = parse(raw)
    root, x, y, extent, entry = validate(spec, argv[0])
    need(sha(read(Path(__file__).resolve(), 65536)) == spec["worker_sha256"], "exact worker")
    exe = Path(sys.executable).resolve(strict=True)
    need(sha(read(exe, 33554432, executable=True)) == spec["python_image_sha256"], "pinned Python image")
    image = read(spec["image_path"], 262144, spec["image_pin"])
    context_raw = None
    if spec["kind"] == "gate":
        context_raw = read(spec["context_path"], 32768)
        context = parse(context_raw)
        need(context["source_protocol_sha256"] == PROTOCOL and
             context["qualified_image_sha256"] == GATE_SHA and
             context["before_hex"] == spec["input0_hex"] and context["event_hex"] == spec["input1_hex"],
             "context and exact native inputs")
    # This exclusive directory is the single application gate. It is never removed.
    os.mkdir(root, 0o700)
    sync_directory(root.parent)
    retain(root, "SPEC.original.json", raw)
    if context_raw is not None:
        retain(root, "CONTEXT.original.json", context_raw)
    retain(root, "INTENT.json", canonical({"native_calls_upper_bound": 1, "claim": str(root),
                                          "input0_sha256": sha(x), "input1_sha256": sha(y),
                                          "image": spec["image_pin"], "automatic_retry": False}))
    retain(root, "qualified_image.so", image, mode=0o700)
    image_path = root / "qualified_image.so"
    read(image_path, 262144, spec["image_pin"])
    import ctypes
    library = ctypes.CDLL(str(image_path))
    function = getattr(library, entry)
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    function.restype = ctypes.c_uint64
    a = ctypes.create_string_buffer(x, len(x))
    b = ctypes.create_string_buffer(y, len(y))
    out = ctypes.create_string_buffer(b"\xa5" * extent, extent)
    need(len({ctypes.addressof(a), ctypes.addressof(b), ctypes.addressof(out)}) == 3, "distinct buffers")
    status = int(function(a, len(x), b, len(y), out, extent))
    need(type(status) is int and 0 <= status < (1 << 64), "full unsigned ABI")
    observed = out.raw
    need(a.raw == x and b.raw == y, "readonly native inputs unchanged")
    if spec["kind"] == "patch":
        result = {"schema": "hepta-wsp-f64-patch-return-v1", "qualified_image_sha256": PATCH_SHA,
                  "entry": entry, "native_calls": "1", "input_payload_sha256": sha(x), "patch_sha256": sha(y),
                  "input_after_sha256": sha(a.raw), "patch_after_sha256": sha(b.raw),
                  "full_u64_return": str(status), "output_hex": observed.hex(),
                  "output_sha256": sha(observed), "call_spec_sha256": sha(raw)}
    else:
        result = {"schema": "hepta-wsp-domain-gate-return-v1", "protocol_sha256": PROTOCOL,
                  "qualified_image_sha256": GATE_SHA, "entry": entry, "before_state_sha256": sha(x),
                  "event_sha256": sha(y), "event_manifest_sha256": sha(context_raw),
                  "controller_authority_sha256": context["controller_authority_sha256"],
                  "ndu_authority_sha256": context["ndu_authority_sha256"], "native_calls": "1",
                  "full_u64_return": str(status), "state_after_hex": observed.hex(),
                  "state_after_sha256": sha(observed)}
    output = canonical(result)
    need(len(output) <= CAP, "single bounded return")
    retain(root, "RETURN.original.json", output)
    # Parent sees success only after complete original persistence.
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    signal.alarm(0)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception as exc:
        raw = canonical({"schema": "wsp-f64-native-worker-failed.v1", "kind": type(exc).__name__,
                         "message": str(exc)[:1000], "automatic_retry": False})
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
        raise SystemExit(1)

