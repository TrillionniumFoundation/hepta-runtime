# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One create-only byte builder. Never imports scientific modules or dispatches a job."""
from pathlib import Path
import base64, io, json, os, sys, tarfile, time, traceback
from transport_io import need, read, put, mkdir, parse, ident, canonical, safe, version, no_links

def main():
    start = time.monotonic()
    here = Path(__file__).resolve().parent
    seal_raw, _ = read(here / "TRANSPORT_SOURCE_SEAL.json", 1024**2)
    seal = parse(seal_raw)
    actual = set(p.name for p in here.iterdir() if p.is_file())
    need(actual == set(seal["files"]) | {"TRANSPORT_SOURCE_SEAL.json"}, "exact prepared source closure")
    for name, pin in seal["files"].items():
        safe(name)
        read(here / name, 2 * 1024**2, pin)
    spec_raw, _ = read(here / "INPUT_SPEC.json", 1024**2)
    spec = parse(spec_raw)
    need(spec["schema"] == "fresh-freeze-managed-byte-input-spec-v1", "fixed builder spec")
    stage = Path(spec["stage_root"])
    need(here == stage / "source", "fixed task-owned builder directory")
    root = stage / "products"
    need(not root.exists(), "products create-only")
    entry_raw, _ = read(spec["managed_entry"], 1024, spec["managed_entry_pin"])
    packet_raw, _ = read(here / "STATIC_INPUTS.json", 2 * 1024**2, spec["static_packet"])
    packet = parse(packet_raw)
    need(packet["schema"] == "fresh-freeze-static-original-bytes-v1"
         and len(packet["files"]) == 112, "exact original static source/history/profile packet")
    members = {}
    for row in packet["files"]:
        need(set(row) == {"path", "content", "encoding", "bytes", "sha256"}, "static original record schema")
        name = safe(row["path"])
        need(name not in members and name in spec["static_files"], "unique fixed static input")
        need(row["encoding"] in ("utf-8", "base64"), "explicit original byte encoding")
        raw = row["content"].encode() if row["encoding"] == "utf-8" else base64.b64decode(row["content"], validate=True)
        if row["encoding"] == "base64":
            need(base64.b64encode(raw).decode("ascii") == row["content"], "canonical byte carrier, no NPZ decode")
        pin = {k: row[k] for k in ("bytes", "sha256")}
        need(ident(raw) == pin == spec["static_files"][name], "original bytes, not reserialized evidence")
        members[name] = raw
    need(set(members) == set(spec["static_files"]), "complete112 original static input rows")
    paths_raw, _ = read(here / "ROLE_PATHS.json", 1024**2)
    paths = parse(paths_raw)
    need(paths["schema"] == "fresh-freeze-exact-existing-role-paths-v1"
         and paths["request_id"] == spec["request_id"]
         and set(paths["roles"]) == set(spec["host_role_members"]), "fixed three existing-host role sections")
    receipts = {}
    for section, mapping in spec["host_role_members"].items():
        need(set(paths["roles"][section]) == set(mapping), "fixed role keys")
        for role, member in mapping.items():
            path = paths["roles"][section][role]
            need(type(path) is str and Path(path).is_absolute(), "concrete original role path")
            pin = spec["role_pins"][member]
            raw, ver = read(path, 4 * 1024**2, pin)
            need(member not in members, "unique existing role")
            members[member] = raw
            receipts[member] = {"path": path, "identity": pin, "version_before": ver}
    need(len(members) == spec["expected_input_members"] == 123
         and sum(map(len, members.values())) == spec["expected_input_logical_bytes"],
         "complete123 pinned source/history/profile/model/report/catalogue/original-source roles")
    template_raw, _ = read(here / "cloud_freeze.in.py", 128 * 1024)
    template = template_raw.decode()
    marker = "CONFIG = __FROZEN_CONFIG__\n"
    need(template.count(marker) == 1, "single configuration substitution site")
    mkdir(root)
    tar_path = root / spec["input_name"]
    with tar_path.open("xb") as stream:
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, raw in sorted(members.items()):
                safe(name)
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = 0
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(raw))
        stream.flush()
        os.fsync(stream.fileno())
    from transport_io import syncdir
    syncdir(root)
    tar_raw, _ = read(tar_path, spec["input_TAR_cap"])
    input_pin = ident(tar_raw)
    need(input_pin["bytes"] == spec["expected_USTAR_bytes"], "exact standard USTAR framing length")
    # Second independent archive read proves the generated file holds every unchanged original member.
    tar_members = {}
    with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as archive:
        for m in archive.getmembers():
            need(m.isreg() and m.name in members and m.name not in tar_members, "exact output TAR members")
            b = archive.extractfile(m).read(m.size + 1)
            need(b == members[m.name], "all output member bytes unchanged")
            tar_members[m.name] = ident(b)
    need(set(tar_members) == set(members), "all123 TAR readback members")
    config_keys = ("request_id", "managed_entry", "managed_release", "input_name",
                   "archive_name", "receipt_name", "work_name", "account_identity_sha256",
                   "python", "runtime_binding", "qualification_original_root",
                   "qualification_binding", "science_files", "science_seal", "science_protocol",
                   "role_members", "thread_environment", "qualification_root_review")
    config = {key: spec[key] for key in config_keys}
    config.update(input_pin=input_pin, members=tar_members,
                  byte_builder_source_seal=ident(seal_raw))
    config_pin = put(root / "CLOUD_CONFIG.json", canonical(config))
    cloud = template.replace(marker, "CONFIG = " + repr(config) + "\n").encode()
    need(cloud.count(b"CONFIG = __FROZEN_CONFIG__") == 0 and len(cloud) <= 128 * 1024,
         "bounded single exact generated cloud entry")
    cloud_path = root / "cloud_freeze.py"
    cloud_pin = put(cloud_path, cloud)
    private_manifest = {
        "schema": "hepta-private-input-manifest-v1", "is_private": True,
        "license_name": "LicenseRef-Hepta-Private", "owning_task": spec["request_id"],
        "total_bytes": input_pin["bytes"],
        "files": [{"name": spec["input_name"], "path": str(tar_path), **input_pin}]}
    private_path = root / "PRIVATE_INPUT_MANIFEST.json"
    private_pin = put(private_path, canonical(private_manifest))
    plan = {
        "host": "rog", "executable": spec["managed_entry"],
        "args": ["plan", "--provider", "colab", "--account", "qiqian", "--accelerator", "cpu",
                 "--timeout", "600", "--request-id", spec["request_id"],
                 "--source", str(cloud_path), "--private-input-manifest", str(private_path),
                 "--colab-job-release", spec["managed_release"],
                 "--artifact", spec["archive_name"], "--artifact", spec["receipt_name"]],
        "cwd": "/home/qian-qi", "cpu_quota_percent": 100,
        "memory_max_bytes": 1024**3, "timeout_seconds": 120,
        "idempotency_key": "wsp-fresh32-colab-freeze-plan-20261215-5177-v2"}
    execute = {
        "host": "rog", "executable": spec["managed_entry"],
        "args": ["execute", "--request-id", spec["request_id"]],
        "cwd": "/home/qian-qi", "cpu_quota_percent": 100,
        "memory_max_bytes": 1024**3, "timeout_seconds": 900,
        "idempotency_key": "wsp-fresh32-colab-freeze-execute-20261215-5177-v2"}
    outputs = {
        spec["input_name"]: input_pin, "cloud_freeze.py": cloud_pin,
        "CLOUD_CONFIG.json": config_pin, "PRIVATE_INPUT_MANIFEST.json": private_pin,
        "UNEXECUTED_PLAN_REQUEST.json": put(root / "UNEXECUTED_PLAN_REQUEST.json", canonical(plan)),
        "UNEXECUTED_EXECUTE_REQUEST.json": put(root / "UNEXECUTED_EXECUTE_REQUEST.json", canonical(execute))}
    for member, row in receipts.items():
        now = version(no_links(row["path"]).lstat())
        need(now == row["version_before"], "source version unchanged during byte build")
        row["version_after"] = now
    result = {
        "schema": "fresh-freeze-managed-input-build-result-v1",
        "status": "COMPLETE_BYTE_STAGE_REQUIRES_ROOT_READBACK",
        "request_id": spec["request_id"], "source_seal": ident(seal_raw),
        "input_spec": ident(spec_raw), "static_packet": spec["static_packet"],
        "role_paths": ident(paths_raw), "managed_entry": ident(entry_raw),
        "products": outputs, "TAR_members": tar_members,
        "input_member_count": len(members), "input_logical_bytes": sum(map(len, members.values())),
        "existing_role_reads": receipts, "elapsed_seconds": time.monotonic() - start,
        "original_qualification": spec["qualification_binding"],
        "new_model_decode_forward_DP_native": 0, "new_seed": 0,
        "qualification_repeated": False, "provider_calls": 0, "original_bytes_changed": False,
        "future_plan_execute_automatically_called": False, "production_adoption": False}
    result_pin = put(root / "BUILD_RESULT.json", canonical(result))
    print(json.dumps({"status": result["status"], "result": result_pin, "products": outputs},
                     sort_keys=True), flush=True)
if __name__ == "__main__":
    main()
