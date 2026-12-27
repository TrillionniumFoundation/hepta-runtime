"""Compare the original 21 records and the one post-discovery regression."""
import json
from pathlib import Path
import sys

from repair import (AMENDMENT, APPENDED, CASES, EARLY, HERE, HIA, LATE, MAIN, PROTOCOL,
                    cd, check, digest, summarize)

BEFORE = "3d399379f60bee93f2a6d78b0c11b66c96e81a08b57f7e02058115ecbef5915e"
BEFORE_NATIVE = "4a6604f0459d619b09e62b60a4a323c1401d301b7c23fa575dc37793a4d91c23"
BEFORE_RECORDS = "c44d5ea695bb95aa49cdb417af17537354342016e3af0a05da39742caf3824a3"
PROGRAM = "769e61235703112196599fde91c50fb797914062f00d78a42d570a8e1f461b2f"


def canonical(x):
    return digest((json.dumps(x, separators=(",", ":"), sort_keys=True)+"\n").encode())


def original(report):
    copy = dict(report)
    copy.pop("amendment")
    copy["records"] = {name: r for name, r in report["records"].items() if name not in APPENDED}
    copy["summary"] = summarize(copy["records"])
    if copy["calls"]:
        copy["calls"] = dict(report["calls"], instances=report["calls"]["instances"]-1)
    return copy


def verify(gold, native, before=None):
    check(gold["backend"] == "python" and native["backend"] == "hia-rea", "mode")
    check(native["protocol"] == PROTOCOL == digest((HERE/"PROTOCOL.md").read_bytes()), "protocol")
    check(native["amendment"] == AMENDMENT == digest((HERE/"AMENDMENT.md").read_bytes()), "amendment")
    check(canonical(original(gold)) == BEFORE, "first 21 oracle")
    same = original(native)
    check(canonical(same["records"]) == BEFORE_RECORDS, "first 21 native records")
    if before is not None:
        check(canonical(before) == BEFORE_NATIVE and before["records"] == same["records"]
              and before["calls"] == same["calls"], "first execution")
    check(native["fixture"] == cd.PIN and native["runtime"] == cd.RUNTIME, "runtime")
    check(native["hia"]["source"] == HIA == digest((HERE/"repair.hia").read_bytes())
          and native["hia"]["program"] == PROGRAM, "repair HIA")
    check(native["dispatch"]["source"] == digest((Path(cd.__file__).parent/"dispatch.hia").read_bytes())
          and native["dispatch"]["program"] == cd.PROGRAM, "dispatch HIA")
    for name in ("hia", "dispatch"):
        for k in ("source", "program", "binary"):
            check(len(bytes.fromhex(native[name][k])) == 32, "digest")
    check(native["calls"] == dict(opens=42, reads=756, patches=13, reloaded=13, restores=14,
                                  cold=1, instances=23), "Runtime counts")
    for k in ("fixture", "summary", "records", "qualification", "activated", "protocol", "amendment"):
        check(gold[k] == native[k], k)
    records = native["records"]
    check(not native["activated"] and set(records) == set(CASES), "cases")
    check(summarize(records) == native["summary"], "summary")
    for name, item in records.items():
        check(item["created"] == item["restored"] == (name not in EARLY+APPENDED), name)
        check(item["admitted"] == (name in MAIN) and len(bytes.fromhex(item["binding"])) == 32, name)
        if name in MAIN:
            check(item["clean_bytes"] and item["before"][0] > 0 and item["after"] == [0]*3, name)
    check([records[k]["status"] for k in LATE] == ["behavior_veto"]*3+["silent","interrupted"], "veto")
    check(not records["bad_pair"]["clean_bytes"] and records["bad_pair"]["after"][1] == 64,
          "wrong reference")
    check(records["score_conflict"]["after"] == [1,1,0]
          and records["action_conflict"]["after"] == [1,0,1], "isolated conflicts")
    check(records["incomplete"]["status"] == "incomplete_protection", "missing-row regression")
    return {"verified": True, "summary": native["summary"], "original_records_unchanged": True}


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE/"native.json"
    old = json.loads(Path(sys.argv[2]).read_bytes()) if len(sys.argv) > 2 else None
    print(json.dumps(verify(json.loads((HERE/"golden.json").read_bytes()), json.loads(path.read_bytes()), old),
                     sort_keys=True))
