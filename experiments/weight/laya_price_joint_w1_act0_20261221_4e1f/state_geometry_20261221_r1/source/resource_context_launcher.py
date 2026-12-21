"""Pure-stdlib same-process guard; then exec the frozen geometry owner.

This file never changes a limit and never imports a numerical library.
A protocol, root release, and final prelaunch remain required by the owner.
"""
import hashlib, json, os, resource, sys
from pathlib import Path

def need(v, message):
    if not v:
        raise SystemExit(message)

def main():
    need(len(sys.argv) == 5, "ARGUMENTS: owner owner_sha protocol protocol_sha")
    owner, owner_sha, protocol, protocol_sha = sys.argv[1:]
    p = Path(protocol); raw = p.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == protocol_sha, "PROTOCOL_SHA")
    doc = json.loads(raw)
    contract_path = p.parent / doc["contract"]["path"]
    raw = contract_path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == doc["contract"]["sha256"], "CONTRACT_SHA")
    contract = json.loads(raw); r = contract["resources"]
    need(str(Path(sys.executable).resolve()) == contract["runtime"]["executable"], "EXECUTABLE")
    need(hashlib.sha256(Path(owner).read_bytes()).hexdigest() == owner_sha, "OWNER_SHA")
    need(Path(owner).resolve() == (p.parent/"source/state_geometry_owner.py").resolve(), "OWNER_PATH")
    targets = {
        "RLIMIT_CPU": (r["CPU_soft_seconds"], r["CPU_hard_seconds"]),
        "RLIMIT_AS": (r["AS_bytes"], r["AS_bytes"]),
        "RLIMIT_FSIZE": (r["per_file_bytes"], r["per_file_bytes"]),
        "RLIMIT_CORE": (0, 0),
    }
    observed = {}
    for name, target in targets.items():
        current = resource.getrlimit(getattr(resource, name))
        observed[name] = list(current)
        for previous, requested in zip(current, target):
            need(previous == resource.RLIM_INFINITY or requested <= previous,
                 "WOULD_RAISE_INHERITED_LIMIT:" + name)
    print(json.dumps({"status": "INHERITED_LIMITS_ALLOW_ONLY_LOWER_OR_EQUAL",
                      "limits": observed, "targets": targets,
                      "same_process_exec_follows": True,
                      "scientific_calls_before_exec": 0}, sort_keys=True), flush=True)
    os.execv(sys.executable, [sys.executable, "-I", "-B", owner,
                             "--protocol", protocol, "--protocol-sha256", protocol_sha])

if __name__ == "__main__":
    main()

