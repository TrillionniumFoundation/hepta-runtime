#!/usr/bin/env python3
"""Read-only checks for the original single-executor discovery capture.

This checks retained bytes and their complete inline observation. It never
runs the probe, rewrites evidence, generates a ledger or establishes parity.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

PREFIX = "docs/qualification/rea-original-discovery-20261225/"
PROBE = "scripts/rea_dependency_probe.py"
PROBE_SHA256 = "14fc3a083965574393a9808c83a8533c88609e76973ce3a29a819795e604c5a9"
SOURCE_COMMIT = "b3803bdc092258d40752a53c3edcd9d8bc028fe4"
HOST = "isolated-public-linux-executor"
MAX_BYTES = 1024 * 1024

class CaptureError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise CaptureError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def read(root, relative):
    path = root
    for part in Path(relative).parts:
        path /= part
        require(not path.is_symlink(), "symlink in retained capture path")
    require(path.is_file() and path.stat().st_size <= MAX_BYTES, "missing or oversized capture input")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "oversized capture input")
    return raw

def parse(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON member")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda token: (_ for _ in ()).throw(CaptureError("non-finite JSON")))

def check(root):
    root = Path(root).resolve()
    env = parse(read(root, PREFIX + "ENVIRONMENT.json"))
    require(env["schema"] == "hepta.rea.compatibility-environment.v1"
            and env["source_commit"] == SOURCE_COMMIT, "capture source/schema differs")
    require(env["probe"] == {"path": PROBE, "sha256": PROBE_SHA256}
            and sha(read(root, PROBE)) == PROBE_SHA256, "original probe source differs")
    require(len(env["observations"]) == 1, "capture scope must remain one executor")
    item = env["observations"][0]
    require(item["host"] == HOST and type(item["exit_code"]) is int and item["exit_code"] == 0
            and item["output_complete"] is True and item["output_durable"] is True,
            "capture is not an original complete successful observation")
    require(item["stdout_path"] == PREFIX + "original-probe.stdout"
            and item["process_receipt"] == PREFIX + "original-probe.process.json",
            "capture references differ from the selected original files")
    stdout = read(root, PREFIX + "original-probe.stdout")
    stderr = read(root, PREFIX + "original-probe.stderr")
    require(sha(stdout) == item["stdout_sha256"], "original stdout digest differs")
    observation = parse(stdout)
    require(observation == item["observation"]
            and (json.dumps(item["observation"], sort_keys=True) + "\n").encode() == stdout,
            "complete original stdout value differs from the inline observation")
    require(observation["schema"] == "hepta.rea.dependency-observation.v1"
            and observation["qualification"] == "DISCOVERY_ONLY"
            and observation["adb_existing_server"] == {"status": "not_requested"},
            "discovery scope changed")
    receipt = parse(read(root, PREFIX + "original-probe.process.json"))
    require(type(receipt["exit_code"]) is int and receipt["exit_code"] == 0
            and receipt["output_complete"] is True and receipt["output_durable"] is True,
            "original process receipt is incomplete")
    for name, raw in (("stdout", stdout), ("stderr", stderr)):
        record = receipt[name]
        require(record == {"path": "original-probe." + name, "bytes": len(raw), "sha256": sha(raw)}
                and type(record["bytes"]) is int, "original process output binding differs")
    require(stderr == b"", "original probe stderr is not empty")
    argv = receipt["argv"]
    require(len(argv) == 3 and argv[1] == "-B"
            and Path(argv[2]) == Path(receipt["cwd"]) / PROBE,
            "original process argv differs from the frozen probe")
    for component in env["components"].values():
        require(component["qualification"] == "NOT_ESTABLISHED"
                and set(component["observed_hosts"]) <= {HOST}, "component exceeds the one-executor discovery")
    return {"capture_check": "PASS", "source_commit": SOURCE_COMMIT,
            "original_stdout_sha256": sha(stdout), "original_stdout_bytes": len(stdout),
            "complete_inline_value_equal": True, "post_capture_redaction_applied": False,
            "observed_executors": 1, "provider_parity_established": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.root), sort_keys=True))
    except (CaptureError, OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"capture_check": "FAIL", "error": str(error)}, sort_keys=True), file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
