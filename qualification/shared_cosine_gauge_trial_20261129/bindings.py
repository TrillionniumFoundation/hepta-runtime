"""Authenticate reused readers before importing any framework or loading data."""
import importlib.util
from pathlib import Path
import sys
from contract import read, sha, strict_json

HERE = Path(__file__).resolve().parent
QUALIFICATION = HERE.parent


def protocol():
    p = strict_json(read(HERE/"PROTOCOL.json"))
    for name, digest in p["driver_sources"].items():
        if sha(read(HERE/name)) != digest:
            raise ValueError("frozen paired driver source differs")
    for path, digest in p["reused_local_sources"].items():
        if sha(read(QUALIFICATION/path)) != digest:
            raise ValueError("frozen reused source differs")
    return p


def modules(p):
    common_dir = QUALIFICATION/"shared_cosine_real_source_20261129"
    sys.path.insert(0, str(common_dir))
    import common
    validation_path = QUALIFICATION/"shared_cosine_full_checkpoint_20261129/validate.py"
    spec = importlib.util.spec_from_file_location("frozen_checkpoint_validation",validation_path)
    validation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validation)
    if common.P["seeds"] != p["seeds"]:
        raise ValueError("original source parent list differs")
    return common, validation


def active(p):
    if (p["status"] != "SEALED_BEFORE_SINGLE_EXECUTION" or not p["worker_source_files"]
            or p["worker_source_reference"] is None):
        raise ValueError("draft has no authority to run real inputs")


def basis(np, work, seed, source):
    raw = read(work/str(seed)/"basis.npz")
    if sha(raw) != source["member_sha256"][str(seed)]["basis"]:
        raise ValueError("original basis identity differs")
    import io
    with np.load(io.BytesIO(raw),allow_pickle=False) as z:
        return {key:z[key] for key in ("W0","text","dev","dev_y")}


def complete_seal(work, p):
    seal = strict_json(read(work/"ALL_HEADS_SEALED.json"))
    if (seal["protocol_sha256"] != sha(read(HERE/"PROTOCOL.json"))
            or set(seal["parents"]) != set(map(str,p["seeds"]))):
        raise ValueError("all three parents must be durably sealed before evaluation")
    for seed in p["seeds"]:
        row = seal["parents"][str(seed)]
        directory = work/str(seed)/"native"
        if sha(read(directory/"RESULT.json")) != row["result_sha256"]:
            raise ValueError("native source/result seal differs")
        for arm in p["arms"]:
            raw = read(directory/(arm+".f32"))
            if len(raw) != 98304 or sha(raw) != row["selected_sha256"][arm]:
                raise ValueError("one of all nine head seals changed")
    return seal
