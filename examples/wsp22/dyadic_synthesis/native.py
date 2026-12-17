"""Load a pinned HIA guard; Python only marshals buffers and reads its metrics."""

import ctypes as ct
from hashlib import sha256
import json
from pathlib import Path
import struct
import tempfile


ROOT = Path(__file__).resolve().parent


class Native:
    def __init__(self, expected_build_sha256):
        if (type(expected_build_sha256) is not str or len(expected_build_sha256) != 64
                or any(c not in "0123456789abcdef" for c in expected_build_sha256)):
            raise ValueError("an operator-approved build SHA-256 is required")
        record_bytes = (ROOT / "target/build.json").read_bytes()
        if sha256(record_bytes).hexdigest() != expected_build_sha256:
            raise ValueError("native build is not the approved immutable identity")
        record = json.loads(record_bytes)
        if (record["schema"] != "hepta.wsp22.dyadic-synthesis.build.v1"
                or record["compiler_commit"] != "4eb5d1242f49745f5bceb2134e2db5f189952478"
                or record["exports"] != ["w22_dyadic_synthesize"]
                or not record["claims"]["direct_machine_code"] or record["claims"]["fallback_used"]
                or not record["rebuilds_bit_identical"]):
            raise ValueError("unqualified native build record")
        fields = {"w22_dyadic.hepta": "source_sha256", "author.py": "author_sha256",
                  "kernel.author": "kernel_author_sha256", "PROFILE.json": "profile_sha256",
                  "target/dyadic.o": "object_sha256", "target/dyadic.so": "shared_sha256"}
        bodies = {}
        for name, key in fields.items():
            body = (ROOT / name).read_bytes()
            if sha256(body).hexdigest() != record[key]:
                raise ValueError("native build identity differs: " + name)
            bodies[name] = body
        self._lease = tempfile.TemporaryDirectory(prefix="hepta-wsp22-dyadic-native-")
        shared = Path(self._lease.name) / "dyadic.so"
        shared.write_bytes(bodies["target/dyadic.so"])
        shared.chmod(0o500)
        self._handle = ct.CDLL(str(shared))
        self.function = self._handle.w22_dyadic_synthesize
        self.function.argtypes = [ct.c_void_p, ct.c_uint64, ct.c_void_p, ct.c_uint64]
        self.function.restype = ct.c_uint64
        self.identity = {"build_record_sha256": sha256(record_bytes).hexdigest(),
                         "compiler_commit": record["compiler_commit"],
                         "source_sha256": record["source_sha256"],
                         "machine_text_sha256": record["machine_text_sha256"],
                         "shared_sha256": record["shared_sha256"]}

    def check(self, image):
        if not isinstance(image, bytes) or not 1 <= len(image) <= 4096:
            raise ValueError("a bounded immutable byte image is required")
        source = ct.create_string_buffer(image, len(image))
        output = (ct.c_ubyte * 64)(*([0xA5] * 64))
        status = int(self.function(ct.addressof(source), len(image), ct.addressof(output), 64))
        if source.raw != image:
            raise AssertionError("native guard modified a read-only input")
        result = bytes(output)
        if status in (1, 2, 3) or status >> 32:
            if result != bytes([0xA5] * 64):
                raise AssertionError("invalid-domain call wrote metrics")
            metrics = None
        else:
            metrics = {"metrics": list(struct.unpack("<QQQQ", result[:32])), "words": list(struct.unpack("<8I", result[32:]))}
        return status, metrics
