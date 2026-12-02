# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Lower inherited limits, admit all source, call the exact two-argument API."""
import hashlib
import importlib.util
import json
from pathlib import Path
import resource
import sys


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (60, 65))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 << 20, 32 << 20))
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    if len(sys.argv) != 4:
        raise ValueError("fixed three entry arguments")
    request_path, request_sha, owner_sha = sys.argv[1:]
    here = Path(__file__).resolve().parent
    raw = (here / "OWNER_PROTOCOL.json").read_bytes()
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != owner_sha:
        raise ValueError("entry protocol before any research import")
    owner = json.loads(raw)
    # No authentication fallback: whole closure is checked before loading owner helpers.
    for name, expected in owner["source_files"].items():
        path = here / name
        if path.is_symlink():
            raise ValueError("source symlink")
        with path.open("rb") as stream:
            body = stream.read(131073)
        if len(body) > 131072 or dict(bytes=len(body), sha256=hashlib.sha256(body).hexdigest()) != expected:
            raise ValueError("entry source closure")
    spec = importlib.util.spec_from_file_location("_combined_v2_entry_owner", here / "owner.py")
    api = importlib.util.module_from_spec(spec); spec.loader.exec_module(api)
    here, owner, study, request, _, study_raw, _ = api.admit(request_path, request_sha, owner_sha)
    archive = api.load(here / "artifacts.py", "_combined_v2_entry_archive", owner["source_files"]["artifacts.py"])
    root = Path(request["owned_root"])
    program_name = study["program"]
    program = api.load(here / program_name, "_combined_v2_science_program", owner["source_files"][program_name])
    config = dict(request, output=str(root / "attempt"), study_protocol=str(here / "STUDY_PROTOCOL.json"))
    archive.put(root / "CONFIG.json", archive.encoded(config))
    returned = error = None
    try:
        if api.wall_upper() >= 5:
            raise TimeoutError("initial science reserve")
        returned = program.execute(config, api.sha(study_raw))
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=api.sha(str(exc).encode()))
    own, child = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    cost = dict(cpu_seconds=own.ru_utime + own.ru_stime + child.ru_utime + child.ru_stime,
                wall_seconds_upper=api.wall_upper())
    archive.put(root / "ENTRY.json", archive.encoded(dict(schema="hepta.combined-v2.owned-entry.v1",
        study_protocol_sha256=api.sha(study_raw), error=error, measured_after_program=cost,
        returned_complete=None if not isinstance(returned, dict) else returned.get("complete_diagnostic"),
        actual_api="execute(config, study_protocol_sha256)",
        archive_written_only_by_outer_after_group_reap=True)))
    if error is not None or not isinstance(returned, dict) or returned.get("complete_diagnostic") is not True:
        return 1
    if cost["cpu_seconds"] > 60 or cost["wall_seconds_upper"] > 85:
        raise TimeoutError("science body60CPU/85wall")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
