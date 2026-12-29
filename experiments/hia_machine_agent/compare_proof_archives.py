# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare two archives without discarding any solver-independent proof fields."""
from hashlib import sha256
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
TRIALS = ("proof-trial", "proved-schedule-trial", "proof-boundary")
VERSIONS = {"": "4.13.3.0", "-ryzen": "4.15.4.0"}


def require(cond, what):
    if not cond:
        raise ValueError(what)


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("ascii")).hexdigest()


def read(trial, suffix):
    path = HERE / (trial + suffix + ".json")
    raw = path.read_bytes()
    data = json.loads(raw)
    if trial == "proof-boundary":
        proof = data["proof"]
        sessions = data.pop("transport")
        require(set(sessions) == {"json", "mcp"} and sessions["json"] == sessions["mcp"],
                "boundary transport")
        transcripts = sessions["json"]
        require(len(transcripts) == 2 and len(set(transcripts)) == 2, "boundary receipts")
    else:
        proof = data["per_session"]["example"]
        transcripts = [data["per_session"].pop("transcript")]
        require(data["identical_after_restart"] is True and data["sessions"] == 4, "restart")
    require(all(re.fullmatch("[0-9a-f]{64}", x) for x in transcripts), "transcript digest")
    require(proof["status"] == "proved" and proof["counterexample"] == "unsat", "result")
    seal = proof.pop("proof_sha256")
    require(digest(proof) == seal, "proof envelope")
    identity = proof["identity"]
    require(identity["service_sha256"] == sha256((HERE/"proof_server.py").read_bytes()).hexdigest(),
            "service identity")
    config = identity["solver"]
    require(identity.pop("solver_config_sha256") == digest(config), "configuration")
    require(config.pop("version") == VERSIONS[suffix], "version")
    return data, proof["query_sha256"], sha256(raw).hexdigest(), transcripts


def compare():
    results = []
    for trial in TRIALS:
        l, q, left, tx = read(trial, "")
        r, other, right, ty = read(trial, "-ryzen")
        require(l == r and q == other and digest(l) == digest(r), "non-identity difference")
        require(left != right and all(a != b for a,b in zip(tx, ty, strict=True)), "digest change")
        results.append(dict(trial=trial, query=q, shared_fields=digest(l), xeon=left, ryzen=right))
    return dict(schema="hepta.runtime.hia-proof-archives.v1", versions=list(VERSIONS.values()),
                trials=results, solver_run=False)


if __name__ == "__main__":
    print(json.dumps(compare(), indent=2, sort_keys=True))
