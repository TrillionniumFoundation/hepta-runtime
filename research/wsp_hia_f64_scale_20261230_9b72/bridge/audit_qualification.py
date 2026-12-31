"""Check saved ABI observations by exact rounding cells, without loading ELF."""
from collections import Counter
from fractions import Fraction
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

SIGN = 1 << 63
ABS = SIGN - 1
FRAC = (1 << 52) - 1
ONE = 0x3ff0000000000000
MAXIMUM = 0x7fefffffffffffff
QNAN = 0x7ff8000000000000


def require(test, message):
    if not test:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def value(magnitude):
    exponent, fraction = magnitude >> 52, magnitude & FRAC
    require(exponent != 2047, "finite magnitude")
    significand = fraction if exponent == 0 else fraction + (1 << 52)
    power = (1 if exponent == 0 else exponent) - 1075
    return Fraction(significand << power, 1) if power >= 0 else Fraction(significand, 1 << -power)


def validate_rounding_cell(w, k, observed):
    require(observed & SIGN == (w ^ k) & SIGN, "product sign, including zero")
    m = observed & ABS
    require(m <= MAXIMUM, "finite observed product")
    product = value(w & ABS) * value(k & ABS)
    center, even = value(m), m % 2 == 0
    if m:
        lower = (value(m - 1) + center) / 2
        require(product > lower or (even and product == lower), "lower rounding midpoint")
    else:
        require(product >= 0, "nonnegative magnitude")
    next_value = value(m + 1) if m < MAXIMUM else Fraction(1 << 1024)
    upper = (center + next_value) / 2
    require(product < upper or (even and product == upper), "upper rounding midpoint")


def main():
    root = Path(__file__).resolve().parent.parent
    folder = root / "qualification_v1"
    report = json.loads((folder / "RESULT.json").read_bytes())
    build = json.loads((folder / "build_receipt.json").read_bytes())
    source_ids = {}
    for name, pin in report["source"].items():
        raw = (root / name).read_bytes()
        require({"bytes": len(raw), "sha256": sha(raw)} == pin, "source pin " + name)
        source_ids[name] = pin
    require(report["status"] == "passed" and report["abi_calls"] == 9408, "recorded completion")
    artifact_ids = {}
    for name, key in (("weight_f64_scale.so", "artifact_sha256"), ("weight_f64_scale.o", "object_sha256")):
        raw = (folder / name).read_bytes()
        require(sha(raw) == report["build"][key] == build[key], "artifact identity")
        artifact_ids[name] = {"bytes": len(raw), "sha256": sha(raw)}
    core = json.loads((folder / "core.json").read_bytes())
    canonical = json.dumps(core, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    require(sha(canonical) == build["core_sha256"] == build["input_sha256"], "canonical Core digest")
    # Only re-enumerate frozen public inputs. Do not evaluate the original
    # oracle's rounding function or load any candidate native library.
    sys.path.insert(0, str(root))
    from cases import all_cases
    rows = list(all_cases())
    require(len(rows) == 4704, "corpus length")
    stream = b"".join(struct.pack("<QQ", w, k) for _, _, w, k in rows)
    require(sha(stream) == report["case_stream_sha256"], "input stream")
    require(dict(Counter(r[0] for r in rows)) == report["case_counts"], "case counts")
    raw_log = gzip.decompress((folder / "observations.jsonl.gz").read_bytes())
    lines = raw_log.splitlines()
    require(len(lines) == 18816, "event count")
    named, valid, invalid = [], 0, 0
    for pair, (category, name, w, k) in enumerate(rows):
        accepted = (w & ABS) < 0x7ff0000000000000 and (k & ABS) <= ONE and ((k & SIGN) == 0 or (k & ABS) == 0)
        valid += int(accepted)
        invalid += int(not accepted)
        actual = []
        for function in (0, 1):
            index = pair * 2 + function + 1
            dispatch = json.loads(lines[(index - 1) * 2])
            returned = json.loads(lines[(index - 1) * 2 + 1])
            require(dispatch == {"event": "dispatch", "index": index, "function": function,
                "category": category, "words": [f"{w:016x}", f"{k:016x}"], "expected": dispatch["expected"]}, "dispatch original words")
            require(returned == {"event": "return", "index": index, "observed": returned["observed"]}, "return order")
            require(len(returned["observed"]) == len(dispatch["expected"]) == 16, "u64 hex width")
            observed = int(returned["observed"], 16)
            require(observed == int(dispatch["expected"], 16), "logged expected/observed")
            actual.append(observed)
            if function == 0:
                require(observed == (1 if accepted else 2), "independent admission")
            elif accepted:
                validate_rounding_cell(w, k, observed)
            else:
                require(observed == QNAN, "invalid sentinel")
        if category == "named":
            named.append({"name": name, "w": f"{w:016x}", "k": f"{k:016x}", "result": f"{actual[1]:016x}"})
    require(named == report["named_results"], "named summary backed by actual returns")
    require(valid == 4640 and invalid == 64 and report["transport_rejections"] == 14, "counts")
    out = {"schema": "hepta.weight-f64-scale.saved-log-independent-review.v1", "status": "PASSED",
        "new_abi_calls": 0, "new_model_calls": 0, "replayed_original_pairs": len(rows),
        "validated_dispatch_return_pairs": 9408, "exact_rounding_cell_checks": valid,
        "invalid_domain_sentinel_checks": invalid, "event_count": len(lines),
        "transport_rejections": {"recorded": 14, "individually_logged": False,
            "assessment": "runner source and terminal count checked; no per-case transport receipt exists"},
        "source_identities": source_ids, "artifact_identities": artifact_ids,
        "input_stream_sha256": sha(stream), "uncompressed_log_sha256": sha(raw_log),
        "compressed_log_sha256": sha((folder / "observations.jsonl.gz").read_bytes()),
        "qualification_result_sha256": sha((folder / "RESULT.json").read_bytes()),
        "core_canonical_sha256": sha(canonical),
        "method": "exact rational adjacent-value midpoint cells, parity and sign; no limb/tag logic or original oracle evaluation",
        "all_input_machine_proof": False}
    with (Path(__file__).resolve().parent / "QUALIFICATION_INDEPENDENT_REVIEW.json").open("x") as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write("\n")
    print(json.dumps({k: out[k] for k in ("status", "new_abi_calls", "replayed_original_pairs", "exact_rounding_cell_checks", "event_count")}))


if __name__ == "__main__":
    main()
