"""Create-only source/host-request metadata, without importing the adapter."""
import ast
import hashlib
import json
import os
from pathlib import Path
import sys

FILES = (
    "adapter.py", "backend.py", "freeze_source.py", "journal.py", "launch_host_qualification.py",
    "pipeline.py", "prepare_profile.py", "registry.py", "request_contract.py",
    "support.py", "README.zh-CN.md", "finalization.py",
    "qualify_finalization_host.py", "qualify_precomplete_real.py",
)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def document(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def save(path, raw):
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    return {"bytes": len(raw), "sha256": sha(raw)}


def main():
    here = Path(__file__).resolve().parent
    files, trees = {}, {}
    for name in FILES:
        raw = (here / name).read_bytes()
        files[name] = {"bytes": len(raw), "sha256": sha(raw)}
        if name.endswith(".py"):
            trees[name] = ast.parse(raw, filename=name)
    fixed = next(ast.literal_eval(node.value) for node in trees["registry.py"].body
                 if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "FIXED" for t in node.targets))
    protocol = {"schema": "wsp-local-hia-adapter-source-protocol-v1", "files": files,
                "fixed_dependencies": fixed, "native_hard_cap": {"controller": 11, "patch": 2},
                "production_eligible": False}
    protocol_spec = save(here / "SOURCE_PROTOCOL.json", document(protocol))
    executable = Path(sys.executable).resolve(strict=True)
    python_sha = sha(executable.read_bytes())
    attempt = here.parent / "finalization_host_qualification_attempt_v2"
    request = {"schema": "wsp-local-hia-finalization-host-request-v2", "source_root": str(here),
        "source_protocol": protocol_spec, "python": {"path": str(executable), "sha256": python_sha},
        "attempt": str(attempt), "child_output": str(attempt / "host_control"),
        "idempotency_key": "wsp-local-hia-finalization-host-20261214-5177-v2",
        "cpu": min(os.sched_getaffinity(0)), "qualification_entry": {"name": "qualify_finalization_host.py", **files["qualify_finalization_host.py"]},
        "budgets": {"processes": 1, "cpu_seconds": 30, "wall_seconds": 60,
            "address_space_bytes": 268435456, "checks": 8, "native_calls": 0, "model_solver_DP_calls": 0, "retry": 0},
        "requires_published_source_and_root_go": True}
    request_spec = save(here / "HOST_QUALIFICATION_REQUEST_UNEXECUTED.json", document(request))
    receipt = {"schema": "wsp-local-hia-source-preparation-v2", "source_protocol": protocol_spec,
        "host_request": request_spec, "source_files": len(files), "python_AST_parses": len(trees),
        "executed_qualification": False, "adapter_imports": 0, "native_calls": 0,
        "actual_checkpoint_json_or_arrays_decoded": 0, "model_solver_DP_calls": 0,
        "source_code_only_freezing": True, "requires_root_review_before_execution": True}
    save(here / "SOURCE_PREPARATION.json", document(receipt))
    fd = os.open(here, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
