# SPDX-License-Identifier: Apache-2.0
"""Create isolated diagnostic source patch; never import the runtime or call a provider."""
import ast
import difflib
import hashlib
import json
import os
from pathlib import Path
import py_compile
import runpy
import sys
import time

ROOT = Path(sys.argv[1]).absolute()
SOURCE = Path(sys.argv[2]).absolute()
PIN = "b689d8888c2eea536d8aa28a5c5bac86869f4dfed4c1996121cdb607ac9f47e8"

def main():
    os.umask(0o077)
    start_cpu, start_wall = time.process_time(), time.monotonic()
    package = json.loads((ROOT / "SAFE_DIAGNOSTICS_PATCH_INPUT_v1.json").read_bytes())
    raw = SOURCE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    source = raw.decode()
    patched = source
    replacements = [
        ("class Launcher:\n", package["helper"] + "class Launcher:\n"),
        ('                details = {}\n                cursor = (error.get("details") or {}).get("next_cursor")',
         '                details = safe_provider_error_details(error.get("details"))\n                raw_details = error.get("details")\n                cursor = raw_details.get("next_cursor") if isinstance(raw_details, dict) else None'),
        ('record["effects"][stage].update(status="unknown", error_code=exc.code)',
         'record["effects"][stage].update(status="unknown", error_code=exc.code,\n                                                   error_details=safe_provider_error_details(exc.details))'),
        ('            record.pop("observation_error", None)\n',
         '            record.pop("observation_error", None)\n            record.pop("observation_error_details", None)\n'),
        ('            record["observation_error"] = exc.code\n',
         '            record["observation_error"] = exc.code\n            record["observation_error_details"] = safe_provider_error_details(exc.details)\n'),
    ]
    for before, after in replacements:
        assert patched.count(before) == 1, before
        patched = patched.replace(before, after, 1)
    ast.parse(patched)
    output = ROOT / "diagnostic_patch_v1"
    output.mkdir(exist_ok=False)
    def put(name, data):
        with (output / name).open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    put("hepta_compute_base.original.py", raw)
    put("hepta_compute_base.patched.py", patched.encode())
    put("test_safe_diagnostics.py", package["controls"].encode())
    diff = "".join(difflib.unified_diff(source.splitlines(True), patched.splitlines(True), fromfile="hepta_compute_base.original.py", tofile="hepta_compute_base.patched.py"))
    put("SOURCE.diff", diff.encode())
    protocol = {"schema": "hepta-isolated-safe-error-diagnostics-v1", "source_sha256": PIN,
                "allowed_scope": "Typed existing HTTP diagnostic passthrough only. No credentials, provider API, request state or deployed files are changed.",
                "actual_403_example": {"rpc_action": "get", "http_status": 403, "api_error_status": "PERMISSION_DENIED", "denied_permission": "kernels.get"},
                "qualification_CPU_seconds": 5, "qualification_wall_seconds": 15,
                "runtime_permission_repair_claim": False, "original_unknown_submit_preserved": True,
                "files": {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in [("hepta_compute_base.patched.py", patched.encode()), ("test_safe_diagnostics.py", package["controls"].encode()), ("SOURCE.diff", diff.encode())]}}
    put("PROTOCOL.json", (json.dumps(protocol, sort_keys=True, indent=2) + "\n").encode())
    report = runpy.run_path(str(output / "test_safe_diagnostics.py"), run_name="__main__")
    assert SOURCE.read_bytes() == raw
    result = {"schema": "hepta-isolated-safe-error-diagnostics-owner-v1", "status": "COMPLETE", "live_source_unchanged": True,
              "CPU_seconds": time.process_time() - start_cpu, "wall_seconds": time.monotonic() - start_wall,
              "actual_provider_API_calls": 0, "actual_model_calls": 0,
              "files": {p.name: {"bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in output.iterdir() if p.is_file()}}
    put("OWNER_RESULT.json", (json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
    descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)
    print(json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
