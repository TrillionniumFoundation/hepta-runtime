import ctypes
import json
import os
from pathlib import Path
import signal
import uuid
from recovery import IMAGE_SHA256, digest, require, wire

def durable(path, body):
    path = Path(path)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex)
    with temporary.open("xb") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)

class NativeBackend:
    def __init__(self, root, image, *, crash_on=0, reject=False, quality_available=True):
        self.root = Path(root)
        self.root.mkdir(exist_ok=True, mode=0o700)
        require(digest(Path(image).read_bytes()) == IMAGE_SHA256, "E_RECOVERY_IMAGE")
        self.library = ctypes.CDLL(str(Path(image).resolve()))
        self.function = self.library.wsp_f64_words_stage_v1
        self.function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        self.function.restype = ctypes.c_uint64
        self.lease = dict(artifact=dict(sha256=IMAGE_SHA256), generation="qualification." + uuid.uuid4().hex)
        self.active, self.process = False, os.getpid()
        self.calls, self.crash_on, self.reject, self.quality_available = 0, crash_on, reject, quality_available

    def put(self, body):
        reference = dict(sha256=digest(body))
        path = self.root / reference["sha256"]
        if path.exists():
            require(path.read_bytes() == body, "E_TEST_CAS")
        else:
            durable(path, body)
        return reference

    def read(self, reference):
        name = reference["sha256"]
        require(len(name) == 64 and all(character in "0123456789abcdef" for character in name), "E_TEST_REFERENCE")
        return (self.root / name).read_bytes()

    def record(self, value):
        with (self.root / "events.jsonl").open("ab") as stream:
            stream.write(wire(dict(pid=os.getpid(), **value)) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())

    def grant(self):
        self.active = True
        return self.lease

    def validate(self, lease):
        return self.active and self.process == os.getpid() and wire(lease) == wire(self.lease)

    def quality(self, raw):
        require(self.quality_available, "E_TEST_QUALITY_UNAVAILABLE")
        self.record(dict(event="quality"))
        decision = json.loads(raw)
        return dict(decision, evaluation_complete=True)

    def invoke(self, lease, target, buffers):
        require(self.validate(lease) and target == "wsp_f64_words_stage_v1", "E_TEST_FRESH_LEASE")
        self.calls += 1
        raw = bytes.fromhex(buffers[0]["bytes_hex"])
        extent = buffers[1]["byte_length"] - int(self.reject)
        require(0 < len(raw) <= 1 << 16 and 0 < extent <= 1 << 16, "E_TEST_BOUND")
        initial = b"\xcc" * 32 + raw + b"\xcc" * 32
        source = ctypes.create_string_buffer(initial)
        output = ctypes.create_string_buffer(b"\xcc" * 32 + b"\xa5" * extent + b"\xcc" * 32)
        self.record(dict(event="native_enter", input_sha256=digest(raw), lease_generation=lease["generation"]))
        status = self.function(ctypes.addressof(source) + 32, len(raw), ctypes.addressof(output) + 32, extent)
        require(source.raw == initial + b"\0" and output.raw[:32] + output.raw[32 + extent:] == b"\xcc" * 64 + b"\0", "E_TEST_CANARY")
        body = output.raw[32:32 + extent]
        input_ref, output_ref = self.put(raw), self.put(body)
        self.record(dict(event="native_output_durable", status=status, output_sha256=output_ref["sha256"]))
        if self.calls == self.crash_on:
            os.kill(os.getpid(), signal.SIGKILL)
        return dict(termination_confirmed=True, status="returned", values=[status], artifact=lease["artifact"], generation=lease["generation"],
                    buffers=[dict(argument=0, kind="readbuf", artifact=input_ref), dict(argument=1, kind="mutbuf", artifact=output_ref)])
