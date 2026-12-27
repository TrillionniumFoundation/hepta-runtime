"""Validate the aggregate REA run against the pinned Python baseline."""
import json
from pathlib import Path
import sys

from run import HERE, PROGRAM, RUNTIME, PIN, digest, check


def validate(result):
    golden = json.loads((HERE/"golden.json").read_bytes())
    check(golden["fixture"] == PIN and golden["backend"] == "python", "golden")
    check(golden["trace_sha256"] == "55a16ecff4e4f6de603f6c2cdfdf48099e6b9ca0d09fed0bbaaefbf9af4262c4",
          "anonymous pair transcript")
    check(result["backend"] == "hia-rea" and result["runtime"] == RUNTIME, "backend")
    hia = result["hia"]
    check(hia["source"] == digest((HERE/"dispatch.hia").read_bytes())
          and hia["program"] == PROGRAM and len(bytes.fromhex(hia["binary"])) == 32, "program")
    check(result["counters"] == dict(golden["counters"], runtime_instances=9, opens=72, reads=606,
                                     bytes=2335344), "REA counters")
    for k in golden:
        if k not in ("backend", "counters"):
            check(result[k] == golden[k], k)
    check(result["edits"] == result["forward_calls"] == 0 and result["comparisons"] == 36
          and sum(result["qualification"].values()) == 70779, "scope")
    return dict(agreement=True, cases=result["comparisons"], trace=result["trace_sha256"])


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE/"native.json"
    print(json.dumps(validate(json.loads(path.read_bytes())), sort_keys=True))
