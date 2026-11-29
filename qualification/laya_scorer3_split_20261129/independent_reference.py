"""Independent source-pinned CPU Torch split scorer3; no encoder, fit or labels.

The actual source operation is base(x).index_add(-1, [0],
    F.linear(F.linear(x, A), B)).
Only the original fixed A3 edit is eligible for the committed prefix.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import struct
import sys
import time

ROWS, OPTIONS, WIDTH = 512, 7, 768
CHUNK_BYTES, ADAPTER_BYTES, CUSTODY_BYTES = 1378040, 9572, 2467
CONTEXT = [
    "9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204",
    "708a1840a029c7f1009d20297f2d75e4dc0d1b9cf7e4df0410d72fac8cf161d1",
    "12b62bed64b33afc5138f788c7aa8685924cbdae81753346880e5cce5711c2e1",
    "41ce2a721b4e244d93e9fc60fb38d3f7a6bc3410bec7888bf34ec84434a04071",
    "7a88ba443c14348024ef7d1e814a3579bb7be4f8b1af6fa809235274a9c19729",
    "105374c817c966a6d480de2d822eb8bbba056536a7562857f6cef7764fcb9ae5",
    "e52500864e1ec7d7981699ff88dafaee48fdfe1c9025589ca878f129915e1a2d",
    "52211b7707fe437309a07c5ada2ee13ef1fb84b7dade8362021add88d75874ac",
    "64bfa801f4d98c795f64d76fedea70c377b5b9225a26d73c426893e5338be29d",
    "cb531f2ffc75956ae165623ccd15267547aa791e97dd1eac8f386aa23c5a3da5"
]
CHUNK_SHAS = [
    "dc41a776e793e55cd5315fac872dfd9d4e057daab872af6889727e9e90b8ebc5",
    "297500fd5805f9d266265b6b05f26bf654a06889c62b0ba505af38508c0af3ca",
    "8a8f85aa8dabf553819e17b22c8faf07bcaa2f88c2740508ed17fb5e8effc0ae",
    "b1b722f7eb7c6fe14e2850864f76e61cae901eceeade3db23dfa25271d441200",
    "f06d63ddd7e4d23c053696f3b2cb70f6041147f3e388c18fc02a4ca9df085952",
    "a27257a119f9bb4f2795cf694fc42a98ac7ae31365308fa92bb50bdf454d85e6",
    "ec6f6b4fff25bc8a2813238bb5aa6e379ff25144cd1a0bfd8f7640ca5250bc18",
    "5695ba63d5dc4cf5f17881c41ddedfb3e4c2b0b0a302587d4f6f998b1ce118d1",
    "5ea11cb2aa8547e9fecf712ac98901881471178b728142e6e1063bc4e2621a35",
    "30da82d85b7b6d0b95cdf4dc2ae3c62ec9b209e92b952e58a051f19b732d131e",
    "902e199a2089059cfc444723a4e2a325b98822e9656abd0f342345c6cb069ee0",
    "c8eabe26c3f7acd2e60337e84f9bf3236fa743be135d229429170963c8d55493",
    "13a7bc09b1ea1772462d54088191ee98bf2a18d72f3cf800042a1bd4f83d424c",
    "22fccfb932b890cc08596cc01e77f77a946508739030c0334c74698b0ee2c290",
    "4bb7fd782f8973dbe3a47848832fcced2263e258dc6bb6d0d5272d72e5612d0d",
    "2d06cae69e6d324cf3ff2815d7d9743353f5e3abdeca94ac5578ad91564c9570"
]
PARENT_SHA = "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"
CANDIDATE_SHA = "ddc4dbbb17d14a33b468bb1282281455941f944d84b868a8bb49f22432e2246f"
WEIGHT_SHA = "239a0f9e248bae8a226ddacfe50d466fff87c538142f3fafdde0f8b46e3d5476"
BIAS_SHA = "913ff7834221bb7056374f12c0971fa66884577980ee4b4aae2215f32e46b354"
PACKET_BYTES = 8 + 20 + 320 + CUSTODY_BYTES + 1538 + 2 * ADAPTER_BYTES + 16 * CHUNK_BYTES
OUTPUT_BYTES = 24 + 10 * ROWS * OPTIONS * 4


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_pinned(name, expected, cap):
    path = Path(name)
    require(path.is_absolute() and path.resolve() == path, "absolute canonical file")
    require(len(expected) == 64 and all(c in "0123456789abcdef" for c in expected), "full SHA")
    before = path.stat(follow_symlinks=False)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        import stat
        require(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1 and opened.st_size <= cap,
                "regular file/link count/cap")
        chunks, total = [], 0
        while True:
            value = os.read(fd, min(1048576, cap + 1 - total))
            if not value:
                break
            chunks.append(value)
            total += len(value)
            require(total <= cap, "input exceeded cap")
        after = os.fstat(fd)
        path_after = path.stat(follow_symlinks=False)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(identity(before) == identity(opened) == identity(after) == identity(path_after),
                "input identity changed")
        raw = b"".join(chunks)
        require(len(raw) == before.st_size and sha(raw) == expected, "full source SHA")
        return raw
    finally:
        os.close(fd)


def write_new(name, raw):
    path = Path(name)
    require(path.is_absolute() and path.parent.resolve() == path.parent, "canonical output parent")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def tensors(raw, expected):
    require(len(raw) >= 8, "safetensors prefix")
    length, = struct.unpack_from("<Q", raw)
    require(0 < length < 1048576 and 8 + length <= len(raw), "safetensors header extent")
    header = json.loads(raw[8:8 + length], object_pairs_hook=unique_object,
                        parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    require(isinstance(header, dict), "tensor directory")
    if "__metadata__" in header:
        metadata = header.pop("__metadata__")
        require(isinstance(metadata, dict) and all(isinstance(v, str) for v in metadata.values()),
                "string metadata")
    require(set(header) == set(expected), "exact fixed tensor names")
    result, ranges = {}, []
    for name, (dtype, shape) in expected.items():
        entry = header[name]
        require(set(entry) == {"dtype", "shape", "data_offsets"}, "descriptor keys")
        require(entry["dtype"] == dtype and entry["shape"] == shape, "fixed dtype/shape")
        start, stop = entry["data_offsets"]
        require(type(start) is int and type(stop) is int and 0 <= start <= stop <= len(raw)-8-length,
                "descriptor extent")
        width = {"F16": 2, "F32": 4, "BOOL": 1}[dtype]
        require(stop - start == math.prod(shape) * width, "descriptor storage")
        ranges.append((start, stop))
        result[name] = raw[8 + length + start:8 + length + stop]
    cursor = 0
    for start, stop in sorted(ranges):
        require(start == cursor, "tensor overlap or gap")
        cursor = stop
    require(cursor == len(raw)-8-length, "unindexed trailing bytes")
    return result


def decode_packet(raw):
    require(len(raw) == PACKET_BYTES and raw[:8] == b"LAYAS3P1", "fixed packet bytes/magic")
    require(struct.unpack_from("<5I", raw, 8) == (1, ROWS, OPTIONS, WIDTH, 16), "fixed dimensions")
    cursor = 28
    for expected in CONTEXT:
        require(raw[cursor:cursor + 32].hex() == expected, "original context")
        cursor += 32
    def take(count):
        nonlocal cursor
        value = raw[cursor:cursor + count]
        require(len(value) == count, "truncated packet")
        cursor += count
        return value
    custody, weight, bias = take(CUSTODY_BYTES), take(1536), take(2)
    parent, candidate = take(ADAPTER_BYTES), take(ADAPTER_BYTES)
    require(sha(custody) == CONTEXT[1] and sha(weight) == WEIGHT_SHA and sha(bias) == BIAS_SHA,
            "original base derivation and payload SHA")
    require(sha(parent) == PARENT_SHA and sha(candidate) == CANDIDATE_SHA, "original adapter SHA")
    chunks = [take(CHUNK_BYTES) for _ in range(16)]
    require(cursor == len(raw), "packet trailing bytes")
    require([sha(chunk) for chunk in chunks] == CHUNK_SHAS, "all original chunks and order")
    # Every complete source hash is checked before parsing any numerical payload.
    adapter_shapes = {"model.scorer.1.A": ("F32", [2,768]), "model.scorer.1.B": ("F32", [4,2]),
                      "model.scorer.3.A": ("F32", [1,768]), "model.scorer.3.B": ("F32", [1,1])}
    adapters = [tensors(value, adapter_shapes) for value in (parent, candidate)]
    require(parent[:6496] == candidate[:6496] and parent[9568:] == candidate[9568:],
            "unchanged original prefix and B")
    require(parent[9568:] == struct.pack("<I", 0x3a815df7), "original B bits")
    changed = sum(parent[i:i+4] != candidate[i:i+4] for i in range(6496,9568,4))
    require(changed == 671, "original 671 A3 words")
    chunk_shapes = {"features": ("F32", [32,7,768]), "last_input": ("F32", [32,7,768]),
                    "marker_mask": ("BOOL", [32,7]), "parent_logits": ("F32", [32,7]),
                    "parent_action_logits": ("F32", [32,2])}
    decoded = [tensors(value, chunk_shapes) for value in chunks]
    activations = b"".join(value["last_input"] for value in decoded)
    mask = b"".join(value["marker_mask"] for value in decoded)
    cached = b"".join(value["parent_logits"] for value in decoded)
    require(all(value in (0,1) for value in mask), "canonical BOOL mask")
    for data in [activations, cached] + [v[k] for v in adapters for k in ("model.scorer.3.A","model.scorer.3.B")]:
        require(all(math.isfinite(v[0]) for v in struct.iter_unpack("<f", data)), "finite captured F32")
    require(all(math.isfinite(v[0]) for v in struct.iter_unpack("<e", weight+bias)), "finite F16 base")
    return weight, bias, adapters, activations, mask, cached


def environment(torch):
    return {"python": sys.version, "python_executable": str(Path(sys.executable).resolve()),
            "torch": str(torch.__version__), "torch_file": str(Path(torch.__file__).resolve()),
            "torch_config": torch.__config__.show(), "platform": platform.platform(),
            "dtype": "float32", "device": "cpu", "threads": torch.get_num_threads(),
            "interop_threads": torch.get_num_interop_threads(),
            "original_cache_torch": "2.15.0+cpu",
            "same_backend_as_original_cache_claimed": False}


def execute(parts, torch, counts):
    from torch.nn import functional as functional
    weight, bias, adapters, activation_raw, mask_raw, _cached = parts
    # F16 is exactly representable in F64 and F32; this is widening, not a fit.
    base = torch.tensor(struct.unpack("<768e", weight), dtype=torch.float32, device="cpu").reshape(1,768)
    base_bias = torch.tensor(struct.unpack("<e", bias), dtype=torch.float32, device="cpu")
    x_all = torch.frombuffer(bytearray(activation_raw), dtype=torch.float32).reshape(512,7,768)
    mask_all = torch.frombuffer(bytearray(mask_raw), dtype=torch.uint8).bool().reshape(512,7)
    row_index = torch.tensor([0], dtype=torch.int64, device="cpu")
    phases = []
    with torch.no_grad():
        for adapter in adapters:
            counts["cohort_attempts"] += 1
            a = torch.frombuffer(bytearray(adapter["model.scorer.3.A"]),
                                 dtype=torch.float32).reshape(1,768)
            b = torch.frombuffer(bytearray(adapter["model.scorer.3.B"]),
                                 dtype=torch.float32).reshape(1,1)
            stages = [[] for _ in range(5)]
            for index in range(512):
                counts["row_attempts"] += 1
                x = x_all[index:index+1]
                require(tuple(x.shape) == (1,7,768), "original per-row shape")
                counts["linear_attempts"] += 1
                counts["scalar_products_upper_charged"] += 7*768
                base_value = functional.linear(x, base, base_bias)
                counts["linear_completed"] += 1
                counts["linear_attempts"] += 1
                counts["scalar_products_upper_charged"] += 7*768
                inner = functional.linear(x, a)
                counts["linear_completed"] += 1
                counts["linear_attempts"] += 1
                counts["scalar_products_upper_charged"] += 7
                delta = functional.linear(inner, b)
                counts["linear_completed"] += 1
                combined = base_value.index_add(-1, row_index, delta)
                require(all(bool(torch.isfinite(v).all()) for v in (base_value,inner,delta,combined)),
                        "nonfinite split stage before masking")
                logits = combined.squeeze(-1).float().masked_fill(~mask_all[index:index+1], -1e4)
                for destination, value in zip(stages, (base_value,inner,delta,combined,logits)):
                    destination.extend(value.reshape(-1).tolist())
                counts["row_completed"] += 1
            require(all(len(value) == 3584 for value in stages), "complete phase stage extent")
            phases.extend(stages)
            counts["cohort_completed"] += 1
    require(counts["row_attempts"] == counts["row_completed"] == 1024, "fixed row census")
    require(counts["linear_attempts"] == counts["linear_completed"] == 3072, "fixed linear census")
    require(counts["scalar_products_upper_charged"] == 11017216, "fixed scalar product bound")
    raw = b"LAYAS3O1" + struct.pack("<4I", 1,512,7,10)
    for values in phases:
        require(all(math.isfinite(v) for v in values), "finite output")
        raw += struct.pack("<3584f", *values)
    require(len(raw) == OUTPUT_BYTES, "fixed output size")
    return raw


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("mode", choices=("preflight","run"))
    parser.add_argument("--expected-self-sha256", required=True)
    parser.add_argument("--expected-python-sha256", required=True)
    parser.add_argument("--expected-torch-version", required=True)
    parser.add_argument("--packet")
    parser.add_argument("--packet-sha256")
    parser.add_argument("--output")
    parser.add_argument("--receipt", required=True)
    args = parser.parse_args()
    started = time.monotonic()
    counts = {"cohort_attempts":0, "cohort_completed":0, "row_attempts":0, "row_completed":0,
              "linear_attempts":0, "linear_completed":0, "scalar_products_upper_charged":0,
              "encoder_forwards":0, "full_four_layer_scorer_forwards":0, "gradient_steps":0,
              "calibrator_fits":0, "label_decodes":0}
    result = {"schema":"hepta.laya.independent-split-reference.v1", "status":"INCOMPLETE",
              "counts":counts, "source_sha256":args.expected_self_sha256,
              "python_sha256":args.expected_python_sha256, "production_eligible":False,
              "independent_numeric_parity_verified":False, "automatic_retry":False}
    try:
        read_pinned(str(Path(__file__).resolve()), args.expected_self_sha256, 65536)
        read_pinned(str(Path(sys.executable).resolve()), args.expected_python_sha256, 16000000)
        parts = None
        if args.mode == "run":
            require(args.packet and args.packet_sha256 and args.output, "run requires fixed packet/output")
            packet = read_pinned(args.packet, args.packet_sha256, 24000000)
            parts = decode_packet(packet)
            result["packet_sha256"] = args.packet_sha256
        import torch
        torch.set_num_threads(2)
        torch.set_num_interop_threads(1)
        require(str(torch.__version__) == args.expected_torch_version, "frozen Torch version")
        require(torch.get_num_threads() == 2 and torch.get_num_interop_threads() == 1,
                "frozen CPU thread counts")
        result["environment"] = environment(torch)
        if args.mode == "preflight":
            result["status"] = "PASS_ENVIRONMENT_ONLY_ZERO_SUFFIX_CALLS"
        else:
            raw = execute(parts, torch, counts)
            write_new(args.output, raw)
            result["output"] = {"path":args.output, "bytes":len(raw), "sha256":sha(raw)}
            result["status"] = "COMPLETED_TORCH_SPLIT_FOR_EXTERNAL_COMPARISON"
    except BaseException as error:
        result["status"] = "FAIL_NO_RETRY"
        result["error"] = {"type":type(error).__name__, "message":str(error)}
        raise
    finally:
        result["wall_seconds"] = time.monotonic()-started
        write_new(args.receipt, (json.dumps(result,indent=2,sort_keys=True)+"\n").encode())
        print(json.dumps({"status":result["status"],"counts":counts,"receipt":args.receipt}))


if __name__ == "__main__":
    main()
