"""Read and alias selected complete original cold/keyword records; no execution.

The native artifact retains every original report, raw stage and archive.
This reader never substitutes its summary for an original qualifier result.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import stat
import sys
import time

ALIASES = {
    "cold-report.json": "hia-cold.json",
    "cold-request.json": "hia-cold.cold/request.json",
    "cold-owner.json": "hia-cold.cold/process-owner.json",
    "cold-owner-request.json": "hia-cold.cold/process-owner.json.request.json",
    "cold-owner.stdout": "hia-cold.cold/process-owner.json.stdout.log",
    "cold-owner.stderr": "hia-cold.cold/process-owner.json.stderr.log",
    "cold-qualification.stdout": "hia-cold.cold/stdout.log",
    "cold-qualification.stderr": "hia-cold.cold/stderr.log",
    "cold-phase-index.json": "hia-cold.cold/qualification.evidence/phase-index.json",
    "keyword-report.json": "hia-keyword-bundle.json",
    "keyword-request.json": "hia-keyword-bundle.evidence/request.json",
    "keyword-owner.json": "hia-keyword-bundle.evidence/process-owner.json",
    "keyword-owner-request.json": "hia-keyword-bundle.evidence/process-owner.json.request.json",
    "keyword-owner.stdout": "hia-keyword-bundle.evidence/process-owner.json.stdout.log",
    "keyword-owner.stderr": "hia-keyword-bundle.evidence/process-owner.json.stderr.log",
    "keyword-qualification.stdout": "hia-keyword-bundle.evidence/stdout.log",
    "keyword-qualification.stderr": "hia-keyword-bundle.evidence/stderr.log",
    "keyword-phase-index.json": "hia-keyword-bundle.evidence/phase-index.json",
}
FAMILIES = ("capacity", "cfg", "elf", "chain", "owned", "bulk", "loan", "resource", "tail",
            "select", "effects", "multi", "keyword", "signed", "scalar-casts", "explicit-traps", "cli", "names", "exports")
SUPERVISOR_GIT = "edb13a84224a58f2d79bca5b95eba22dd8b19573"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def save(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def observe_tool(path):
    """Observe external host bytes; do not chmod or claim sealed-input custody."""
    actual = path.resolve(strict=True)
    descriptor = os.open(actual, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 64 << 20:
            raise ValueError("bounded regular host tool required")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read((64 << 20) + 1)
        if (len(raw) != before.st_size or metadata(before) != metadata(os.fstat(descriptor))
                or metadata(before) != metadata(actual.stat(follow_symlinks=False))
                or path.resolve(strict=True) != actual):
            raise ValueError("host tool changed during observation")
        return {"requested_path": str(path), "actual_path": str(actual), "metadata": list(metadata(before)), **pin(raw)}
    finally:
        os.close(descriptor)


def main():
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.version_info[:3] != (3, 14, 10):
        raise ValueError("exact isolated bytecode-free Python required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("tools-before", "tools-after", "originals"))
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--method-sha256", required=True)
    args = parser.parse_args()
    began = time.monotonic()
    deadline = began + 30
    root = args.root
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("canonical task root required")
    capture = root / "capture"
    evidence = capture / "evidence"
    result = {"schema": "hia.audit.same-source-native-readback.v1", "mode": args.mode,
              "status": "HOLD", "product_imports": False, "execution_by_this_reader": False}
    failure = None
    def left():
        if time.monotonic() >= deadline:
            raise TimeoutError("unchanged 30-second evidence-read bound exhausted")
    try:
        sp = capture / "control/supervisor.py"
        sr = sp.read_bytes()
        if pin(sr)["git_blob"] != SUPERVISOR_GIT:
            raise ValueError("fixed source reader differs")
        spec = importlib.util.spec_from_file_location("fixed_native_readback_reader", sp)
        sup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sup)
        controls = [(sp, sr)]
        method = Path(__file__).resolve(strict=True)
        mr, _ = sup.read_stable(method, 1 << 20)
        if pin(mr)["sha256"] != args.method_sha256:
            raise ValueError("fixed readback method differs")
        controls.append((method, mr))
        pp = capture / "control/plan.json"
        pr, _ = sup.read_stable(pp, 1 << 20)
        if pin(pr)["sha256"] != args.plan_sha256:
            raise ValueError("fixed active plan differs")
        plan = json.loads(pr)
        if plan.get("schema") != "hia.audit.same-source-cold-keyword-plan.v1" or plan.get("enabled") is not True:
            raise ValueError("exact active Native plan required")
        controls.append((pp, pr))
        if args.mode.startswith("tools-"):
            value = {"python": observe_tool(Path(sys.executable)), "ld": observe_tool(Path("/usr/bin/ld")),
                     "cc": observe_tool(Path("/usr/bin/cc")), "python_version": sys.version,
                     "platform": platform.system(), "machine": platform.machine(),
                     "scope": "Complete executable observations; shared libraries, kernel and host remain trusted."}
            if value["platform"] != "Linux" or value["machine"].lower() not in ("x86_64", "amd64"):
                raise ValueError("original Linux x86-64 profile required")
            raw = wire(value)
            if args.mode == "tools-after":
                sup.read_pinned(evidence / "tools-before.json", pin(raw), 1 << 20)
            save(evidence / (args.mode + ".json"), raw)
            result["complete_tools"] = pin(raw)
        else:
            aliases, missing, errors = [], [], []
            for name, relative in ALIASES.items():
                left()
                path = root / "native" / relative
                try:
                    if path.resolve(strict=True) != path:
                        raise ValueError("original path is not canonical")
                    raw, _ = sup.read_stable(path, 4 << 20)
                    save(evidence / name, raw)
                    aliases.append({"name": name, "original_relative_path": relative, **pin(raw)})
                except FileNotFoundError:
                    missing.append({"name": name, "original_relative_path": relative})
                except Exception as error:
                    errors.append({"name": name, "type": type(error).__name__, "message": str(error)})
            result.update(complete_raw_aliases=aliases, missing=missing, read_errors=errors,
                          complete_large_native_evidence="Retained without truncation in the original artifact; not emitted in this small log.")
            if missing or errors:
                raise ValueError("complete required small originals unavailable")
            observed_maps = []
            for stage in ("before", "after-cold", "after-keyword", "final"):
                left()
                raw, _ = sup.read_stable(evidence / ("source-" + stage + ".json"), 2 << 20)
                observed_maps.append(pin(raw))
            if len({row["sha256"] for row in observed_maps}) != 1:
                raise ValueError("complete source snapshots differ")
            sm = json.loads((evidence / "source-before.json").read_bytes())
            bypath = {row["path"]: row for row in sm["files"]}
            support_raw = sup.read_pinned(root / "source/docs/HIA_SELFHOST_CORE_SUPPORT.json",
                                          {key: bypath["docs/HIA_SELFHOST_CORE_SUPPORT.json"][key] for key in ("bytes", "sha256", "git_blob")}, 1 << 20)
            authority = json.loads(support_raw)["source_identity"]["files"]
            if (len(authority) != plan["source"]["authority_files"]
                    or any(bypath.get(path, {}).get("sha256") != digest for path, digest in authority.items())):
                raise ValueError("actual declared source authority differs")
            expected_sources = {**authority, "docs/HIA_SELFHOST_CORE_SUPPORT.json": pin(support_raw)["sha256"]}
            observations = {}
            for label, status, schema in (("cold", "COLD_SELFHOST_REPLAY_PASS", "hepta.hia.selfhost-cold-replay.v1"),
                                           ("keyword", "KEYWORD_MODULE_QUALIFICATION_PASS", "hepta.hia.keyword-bundle-owned-qualification.v1")):
                left()
                r = json.loads((evidence / (label + "-report.json")).read_bytes())
                terminal = json.loads((evidence / (label + ".terminal.json")).read_bytes())
                owner = r.get("process_owner", {})
                checks = r.get("checks")
                if (r.get("schema") != schema or r.get("status") != status
                        or type(checks) is not dict or not checks
                        or any(type(v) is not bool or not v for v in checks.values())
                        or r.get("source_manifest") != expected_sources
                        or r.get("qualification_wall_limit_seconds") != 180 or r.get("cleanup_wall_limit_seconds") != 3
                        or terminal.get("observed_exit_code") != 0 or terminal.get("command_attempts") != 1
                        or owner.get("status") != "OWNED_PROCESS_COMPLETED" or owner.get("returncode") != 0
                        or owner.get("timed_out") is not False or owner.get("exit_observed_before_deadline") is not True
                        or owner.get("cleanup", {}).get("complete") is not True
                        or owner.get("cleanup", {}).get("observed_echild") is not True):
                    raise ValueError("original " + label + " qualification was not complete success")
                phase = json.loads((evidence / (label + "-phase-index.json")).read_bytes())
                entries = phase.get("phases", [])
                if (phase.get("schema") != "hepta.hia.selfhost-phase-index.v1" or len(entries) != 38
                        or {(x.get("family"), x.get("compiler_label")) for x in entries}
                            != {(family, compiler) for family in FAMILIES for compiler in ("original", "modified")}
                        or phase.get("completed") != 38 or phase.get("exceptions") != 0
                        or any(x.get("state") != "completed" or x.get("report_status") != "PASS" for x in entries)):
                    raise ValueError("original " + label + " phase index is incomplete")
                observations[label] = {"original_status": status, "original_check_count": len(checks), "complete_phases": 38}
            result.update(original_report_observations=observations, same_source_maps=observed_maps,
                          full_native_artifact_semantic_review=False,
                          scope="Original terminal/owner/same-source/phase-index observations. Full original reports and archives remain separate review authority.")
        for path, raw in controls:
            sup.read_pinned(path, pin(raw), 1 << 20)
        left()
        result["status"] = "READBACK_COMPLETE"
    except BaseException as error:
        failure = error
        result["failure"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        result["seconds"] = time.monotonic() - began
        if time.monotonic() >= deadline:
            result["status"] = "HOLD"
            result.setdefault("failure", {"type": "TimeoutError", "message": "evidence read expired"})
        save(evidence / (args.mode + ".readback.json"), wire(result))
    print(json.dumps({"mode": args.mode, "status": result["status"], "seconds": result["seconds"]}), flush=True)
    if failure is not None and not isinstance(failure, Exception):
        raise failure
    return 0 if result["status"] == "READBACK_COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
