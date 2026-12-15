"""Deterministic, narrow common packet. It contains no old solution or dual."""
from fractions import Fraction as F
import io
import zipfile
import numpy as np
from common import Refusal, canonical, identity, parse, sha
from exact import fraction_text, pack_words, unpack_words

NAMES = {"HEADER.json", "A.f64", "B64.f64", "B_EXACT.json", "ROWS.json", "PARENT_Q.f64"}
HEADER_KEYS = {"schema", "source_seal_sha256", "source_protocol_sha256",
               "snapshot_sha256", "parent_gzip_sha256", "parent_canonical_sha256",
               "work_box", "actual_box", "required_margin", "row_count", "width",
               "target_world_ids", "problem_identity", "files"}

def encoded(files):
    if set(files) != NAMES:
        raise Refusal("packet exact members")
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100400 << 16
            info.compress_type = zipfile.ZIP_STORED
            z.writestr(info, files[name])
    raw = stream.getvalue()
    if len(raw) > 8 * 1024 * 1024:
        raise Refusal("packet extent")
    return raw

def assemble(A, rhs, meta, parent_q, protocol, source_seal_sha256, protocol_sha256):
    data = {
        "A.f64": np.asarray(A, dtype="<f8", order="C").tobytes(),
        "B64.f64": pack_words([float(x) for x in rhs]),
        "B_EXACT.json": canonical([str(x) for x in rhs]),
        "ROWS.json": canonical(meta),
        "PARENT_Q.f64": pack_words(parent_q)
    }
    expected = protocol["input"]["current_affine_identity"]
    actual = {"A_sha256": sha(data["A.f64"]), "exact_rhs_sha256": sha(data["B_EXACT.json"]),
              "row_metadata_sha256": sha(data["ROWS.json"])}
    if any(actual[k] != expected[k] for k in actual):
        raise Refusal("assembled current-snapshot problem identity")
    header = {
        "schema": "fair-margin-common-packet-v1", "source_seal_sha256": source_seal_sha256,
        "source_protocol_sha256": protocol_sha256,
        "snapshot_sha256": protocol["input"]["snapshot_archive"]["sha256"],
        "parent_gzip_sha256": protocol["input"]["parent"]["gzip_sha256"],
        "parent_canonical_sha256": protocol["input"]["parent"]["canonical_sha256"],
        "work_box": protocol["problem"]["work_box"], "actual_box": protocol["problem"]["actual_box"],
        "required_margin": protocol["problem"]["required_exact_affine_margin"],
        "row_count": 1500, "width": 147,
        "target_world_ids": [w["world_id"] for w in protocol["input"]["worlds"]],
        "problem_identity": actual,
        "files": {name: identity(raw) for name, raw in sorted(data.items())}
    }
    data["HEADER.json"] = canonical(header)
    return encoded(data), header

def load(raw, protocol, source_seal_sha256, protocol_sha256, counters):
    if len(raw) > protocol["resources"]["packet_bytes_max"]:
        raise Refusal("packet extent")
    counters["packet_loads"] += 1
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        if len(names) != len(set(names)) or set(names) != NAMES:
            raise Refusal("packet exact member set")
        for info in z.infolist():
            if info.file_size > 4 * 1024 * 1024 or info.is_dir() or info.compress_type != zipfile.ZIP_STORED:
                raise Refusal("packet member extent/type")
        members = {name: z.read(name) for name in names}
    header = parse(members["HEADER.json"], 128 * 1024)
    if set(header) != HEADER_KEYS or header["schema"] != "fair-margin-common-packet-v1":
        raise Refusal("packet header schema")
    equal = {
        "source_seal_sha256": source_seal_sha256, "source_protocol_sha256": protocol_sha256,
        "snapshot_sha256": protocol["input"]["snapshot_archive"]["sha256"],
        "parent_gzip_sha256": protocol["input"]["parent"]["gzip_sha256"],
        "parent_canonical_sha256": protocol["input"]["parent"]["canonical_sha256"],
        "work_box": protocol["problem"]["work_box"], "actual_box": protocol["problem"]["actual_box"],
        "required_margin": protocol["problem"]["required_exact_affine_margin"],
        "row_count": 1500, "width": 147,
        "target_world_ids": [w["world_id"] for w in protocol["input"]["worlds"]]
    }
    if any(header[k] != value for k, value in equal.items()):
        raise Refusal("packet/source/problem binding")
    if set(header["files"]) != NAMES - {"HEADER.json"}:
        raise Refusal("packet manifest members")
    for name, declared in header["files"].items():
        if identity(members[name]) != declared:
            raise Refusal("packet payload hash")
    if len(members["A.f64"]) != 1500 * 147 * 8:
        raise Refusal("A byte extent")
    A = np.frombuffer(members["A.f64"], dtype="<f8").reshape(1500, 147)
    b64 = np.asarray(unpack_words(members["B64.f64"], 1500), dtype=np.float64)
    if not np.isfinite(A).all() or (abs(A) > 1).any() or (np.count_nonzero(A, axis=1) > 98).any():
        raise Refusal("coefficient structural bound")
    texts = parse(members["B_EXACT.json"], 4 * 1024 * 1024)
    if not isinstance(texts, list) or len(texts) != 1500:
        raise Refusal("exact RHS extent")
    rhs = [fraction_text(x) for x in texts]
    if pack_words([float(x) for x in rhs]) != members["B64.f64"]:
        raise Refusal("b64 is not common nearest-even exact RHS")
    meta = parse(members["ROWS.json"], 1024 * 1024)
    if not isinstance(meta, list) or len(meta) != 1500:
        raise Refusal("row metadata extent")
    for row in meta:
        if set(row) != {"world", "state", "target", "competitor", "strict"}:
            raise Refusal("row metadata keys")
        wi, si, target, rival = (row[k] for k in ("world", "state", "target", "competitor"))
        if (type(wi) is not int or wi not in (0, 1) or type(si) is not int
            or not 0 <= si < protocol["input"]["worlds"][wi]["states"]
            or type(target) is not int or type(rival) is not int
            or target not in range(6) or rival not in range(6) or target == rival
            or type(row["strict"]) is not bool or row["strict"] != (target > rival)):
            raise Refusal("row metadata domain")
    actual = {"A_sha256": sha(members["A.f64"]), "exact_rhs_sha256": sha(members["B_EXACT.json"]),
              "row_metadata_sha256": sha(members["ROWS.json"])}
    expected = protocol["input"]["current_affine_identity"]
    if actual != header["problem_identity"] or any(actual[k] != expected[k] for k in actual):
        raise Refusal("current affine identity differs")
    if sum(row["strict"] for row in meta) != 723:
        raise Refusal("strict row count")
    theta = unpack_words(members["PARENT_Q.f64"], 147)
    A.flags.writeable = False; b64.flags.writeable = False
    return {"A": A, "rhs": rhs, "b64": b64, "meta": meta, "parent_q": theta, "header": header,
            "R": F(header["work_box"]), "R0": F(header["actual_box"]), "required": F(header["required_margin"])}
