"""Literal BF16 input/plan contract. Stdlib only; never a model evaluator.
The author's NPZ already contains only actually changed entries.
The 884 unchanged operation-grid cells are absent, not records to filter.
"""
from array import array
from pathlib import Path
import ast, hashlib, io, json, struct, sys, zipfile

NAMES = (
    "model.language_model.layers.15.mlp.down_proj.weight",
    "model.language_model.layers.19.mlp.down_proj.weight",
)
SHAPE = (1024, 3584)
WORDS = 1024 * 3584
BLOCK_WORDS = 32768
TOTAL_WORDS = 2 * WORDS
EXPECTED_COUNTS = (65260, 64928)
MAGIC = int.from_bytes(b"HB16SC01", "little")

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()

def u16(raw):
    need(sys.byteorder == "little" and len(raw) == 2 * WORDS, "literal little-endian full tensor")
    out = array("H")
    out.frombytes(raw)
    need(out.itemsize == 2 and len(out) == WORDS, "u16 array layout")
    return out

def npy(raw, dtype, count):
    need(raw[:8] == b"\x93NUMPY\x01\x00", "pinned NPY v1")
    need(len(raw) >= 10, "NPY header extent")
    length = struct.unpack_from("<H", raw, 8)[0]
    need(0 < length <= 4096 and 10 + length <= len(raw), "bounded NPY header")
    header = ast.literal_eval(raw[10:10+length].decode("latin1"))
    need(header == {"descr": dtype, "fortran_order": False, "shape": (count,)},
         "exact author NPY type and extent")
    fmt, width = ("<i", 4) if dtype == "<i4" else ("<H", 2)
    need(len(raw) == 10 + length + width * count, "no trailing NPY bytes")
    return [x[0] for x in struct.iter_unpack(fmt, raw[10+length:])]

def sparse_records(npz):
    need(len(npz) == 387619 and sha(npz) ==
         "e92a92aafd1f1068b4fd94aa0fbe081ba3ddea2047ee7bcac7161d861be299e7",
         "original public edit NPZ")
    out = []
    with zipfile.ZipFile(io.BytesIO(npz)) as archive:
        names = [f"t{i}_{suffix}.npy" for i in range(2) for suffix in ("idx", "val")]
        need(len(archive.infolist()) == 4 and set(archive.namelist()) == set(names),
             "four unique exact NPZ members")
        need(sum(x.file_size for x in archive.infolist()) <= 2 << 20, "bounded NPZ expansion")
        for i, count in enumerate(EXPECTED_COUNTS):
            idx = npy(archive.read(f"t{i}_idx.npy"), "<i4", count)
            val = npy(archive.read(f"t{i}_val.npy"), "<u2", count)
            need(len(set(idx)) == count and all(0 <= j < WORDS for j in idx),
                 "unique in-range literal indices")
            out.append(sorted(zip(idx, val)))
    return out

def inspect_pairs(base_raw, target_raw, npz, manifest):
    """Read-only full byte-difference scan; does not construct an edited tensor."""
    need(tuple(x["name"] for x in manifest["tensors"]) == NAMES and
         manifest["changed_tensors"] == 2, "original two-tensor manifest")
    rows = sparse_records(npz)
    plan = {"schema": "hepta.bf16.qwen-two-tensor.literal-block-plan.v1",
            "block_words": BLOCK_WORDS, "total_words": TOTAL_WORDS,
            "diff_sha256": sha(npz), "header_commitment_verified_by": "host",
            "native_full_tensor_SHA_check": False, "tensors": []}
    packed = []
    for i in range(2):
        m = manifest["tensors"][i]
        need(m["form"] == "sparse" and m["dtype"] == "bfloat16" and
             m["shape"] == list(SHAPE) and m["changed_entries"] == EXPECTED_COUNTS[i],
             "author sparse layout")
        base, target = u16(base_raw[i]), u16(target_raw[i])
        need(sha(base_raw[i]) == m["base_sha256"] and sha(target_raw[i]) == m["edited_sha256"],
             "full original and published tensor pins")
        changed = [j for j, (a, b) in enumerate(zip(base, target)) if a != b]
        need(changed == [j for j, value in rows[i]], "NPZ equals all and only changed entries")
        need(all(target[j] == value and base[j] != value for j, value in rows[i]),
             "literal published replacements and zero noop records")
        need(all((base[j] & 0x7f80) != 0x7f80 and (value & 0x7f80) != 0x7f80
                 for j, value in rows[i]), "finite edited BF16 words")
        changed_rows = len({j // SHAPE[1] for j in changed})
        changed_columns = len({j % SHAPE[1] for j in changed})
        need(changed_rows == m["changed_rows"] and changed_columns == m["changed_columns"],
             "original support counts")
        raw_records = b"".join(struct.pack("<IHH", j, base[j], value) for j, value in rows[i])
        packed.append(raw_records)
        blocks = []
        position = 0
        for block in range(WORDS // BLOCK_WORDS):
            start = block * BLOCK_WORDS
            end = start + BLOCK_WORDS
            first = position
            while position < len(rows[i]) and rows[i][position][0] < end:
                position += 1
            count = position - first
            if not count:
                continue
            local = b"".join(struct.pack("<IHH", j-start, base[j], value)
                             for j, value in rows[i][first:position])
            blocks.append({"block": block, "tensor_word_start": start,
                           "global_word_start": i * WORDS + start, "words": BLOCK_WORDS,
                           "record_offset": first, "records": count,
                           "local_records_sha256": sha(local),
                           "base_block_sha256": sha(base_raw[i][2*start:2*end]),
                           "target_block_sha256": sha(target_raw[i][2*start:2*end])})
        need(position == EXPECTED_COUNTS[i] and len(blocks) <= 112, "complete block partition")
        plan["tensors"].append({"name": NAMES[i], "shape": list(SHAPE), "dtype": "BF16-raw-u16",
             "bytes": len(base_raw[i]), "base_sha256": sha(base_raw[i]),
             "published_sha256": sha(target_raw[i]), "records": EXPECTED_COUNTS[i],
             "records_sha256": sha(raw_records), "noop_records": 0,
             "changed_rows": changed_rows, "changed_columns": changed_columns,
             "operation_grid_cells": SHAPE[0] * changed_columns,
             "grid_cells_without_change": SHAPE[0] * changed_columns - EXPECTED_COUNTS[i],
             "grid_cells_are_not_NPZ_records": True, "dirty_blocks": blocks})
    plan["total_records"] = sum(EXPECTED_COUNTS)
    plan["total_noop_records"] = 0
    plan["total_operation_grid_cells"] = 131072
    plan["grid_cells_without_change"] = 884
    plan["forward_native_calls"] = sum(len(x["dirty_blocks"]) for x in plan["tensors"])
    plan["undo_native_calls"] = plan["forward_native_calls"]
    return plan, packed

def block_records(global_records, row):
    first, count, start = row["record_offset"], row["records"], row["tensor_word_start"]
    selected = global_records[8*first:8*(first+count)]
    need(len(selected) == 8*count, "block record extent")
    local = b"".join(struct.pack("<IHH", j-start, old, new)
                    for j, old, new in struct.iter_unpack("<IHH", selected))
    need(sha(local) == row["local_records_sha256"], "frozen local record bytes")
    return local

def make_packet(block, records, row, tensor, plan_sha, direction):
    need(len(block) == 2*row["words"] and len(records) == 8*row["records"], "packet extents")
    need(direction in (0, 1), "packet direction")
    header = struct.pack("<8Q", MAGIC, 1, row["words"], row["records"],
                         row["global_word_start"], TOTAL_WORDS, direction, 0)
    # Host verifies both commitments. Native code does not compute these SHA values.
    header += bytes.fromhex(tensor["base_sha256"]) + bytes.fromhex(plan_sha)
    need(len(header) == 128, "header extent")
    return header + records + block

def swap_records(records):
    return b"".join(struct.pack("<IHH", j, new, old)
                    for j, old, new in struct.iter_unpack("<IHH", records))

