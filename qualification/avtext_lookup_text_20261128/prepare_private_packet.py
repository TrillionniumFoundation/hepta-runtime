"""Export one pinned existing checkpoint, without model execution or fitting."""
import os
for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[key] = "1"
import datetime as dt
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tarfile
import time

import numpy as np

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parents[2]
REFERENCE = WORK / "research_repro/hepta_full_encoder_forward_v1"
ARCHIVE = WORK / "research_repro/hepta_nov28_update/original_archives/basis-parent-137.tar"
PINS = {
    "archive": "012de46ecaf47d330e32b44ad8792b8189777cf58d2cd93c3156d0f9396ddb35",
    "parent": "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4",
    "source": "d5a046e04c1cbbcde539250c49c1a5ab83e7d4a325cd18e0c2448c98330d7c0e",
    "reader": "8c96455fd85fc387f8da47fc19eef73f0ce262f637d07d69238b7f8efcdfafae",
    "result": "8eeb2ca9c3563310e68e1ec0d17e687837d7a2beeae9be013abacdc9fdac85dd",
    "trace": "b5c2ac69d52cf6deb92bec6876dc0b8d3f70755f98d5ef24676a82e25a744032",
    "words": "b59040ed5105b9c3e74c8d16a8ca1e1f1d0fd645ed15cb912ac5a25cc2205eab",
    "tokens": "21571f8119c7b86f61a5d737a76da4fb18c6a9fc011dcb2be477fbf85cc5668e",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load_module(name, path, expected):
    require(sha(path.read_bytes()) == expected, "pinned source changed: " + str(path))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_once(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"path": str(path.relative_to(ROOT)), "bytes": len(raw), "sha256": sha(raw)}


def main():
    os.umask(0o077)
    start = time.monotonic()
    reference = load_module("pinned_numpy_reference", REFERENCE / "forward_check.py", PINS["source"])
    reader_path = WORK / "research_repro/hepta_nov28_update/restricted_checkpoint_reader.py"
    reader = load_module("pinned_restricted_reader", reader_path, PINS["reader"])
    archive = ARCHIVE.read_bytes()
    require(sha(archive) == PINS["archive"], "parent archive changed")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        require(set(tar.getnames()) == {"basis.json", "basis.npz", "held.json", "held.npz", "parent.pt"}, "archive members")
        parent_raw = tar.extractfile("parent.pt").read()
    require(sha(parent_raw) == PINS["parent"], "parent checkpoint changed")
    weights = reader.load_checkpoint(parent_raw)
    reference.validate_tensors(weights)
    require(reference.tensor_word_digest(weights)["sha256"] == PINS["words"], "decoded real parent word identity")
    trace_raw = (REFERENCE / "results/BASELINE_TRACE.npz").read_bytes()
    require(sha(trace_raw) == PINS["trace"], "actual archived baseline trace changed")
    require(sha((REFERENCE / "RESULT.json").read_bytes()) == PINS["result"], "reference result changed")
    with np.load(io.BytesIO(trace_raw), allow_pickle=False) as arrays:
        tokens = arrays["tokens"].copy()
    require(tokens.shape == (72, 12) and tokens.dtype == np.dtype("<i8")
            and sha(tokens.tobytes()) == PINS["tokens"], "fixed original tokens")
    raw = bytearray(b"AVTEXTP1")
    raw.extend(struct.pack("<IIIII", 1, 72, 12, 126, 813139))
    raw.extend(bytes.fromhex(PINS["parent"]))
    raw.extend(bytes.fromhex(PINS["source"]))
    for name in sorted(weights):
        array = weights[name]
        encoded = name.encode("ascii")
        raw.extend(struct.pack("<H", len(encoded)))
        raw.extend(encoded)
        raw.extend(struct.pack("<B", array.ndim))
        raw.extend(struct.pack("<" + "I" * array.ndim, *array.shape))
        raw.extend(struct.pack("<I", array.size))
        raw.extend(np.ascontiguousarray(array).tobytes())
    raw.extend(tokens.astype("<u2").tobytes())
    require(len(raw) <= 3400000, "fixed packet cap")
    receipt = write_once(ROOT / "private/PARENT_PACKET.bin", bytes(raw))
    result = {"schema": "hepta.avtext.rust.packet-export.v1", "status": "PASS_IDENTITY_EXPORT_ONLY",
              "created_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(), "packet": receipt,
              "input_pins": PINS, "source_sha256": sha(Path(__file__).read_bytes()),
              "tensor_count": 126, "tensor_words": 813139, "tensor_bytes": 813139 * 4,
              "parent_actual_words_sha256": reference.tensor_word_digest(weights)["sha256"],
              "restricted_checkpoint_deserializations": 1, "model_forwards": 0, "gradient_steps": 0,
              "task_label_arrays_decoded_or_used": False,
              "archive_bytes_including_label_members_read_for_identity": True,
              "wall_seconds": time.monotonic() - start}
    written = write_once(ROOT / "private/PACKET_EXPORT.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps(written))


if __name__ == "__main__":
    main()
