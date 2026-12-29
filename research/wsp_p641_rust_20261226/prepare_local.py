"""Seal small P641 MCP inputs; no remote operation or native execution."""
import ast
import hashlib
import json
from pathlib import Path
import sys
import zipfile

HERE = Path(__file__).resolve().parent
ROUND = HERE.parents[1]
ROOT = ROUND.parent
REMOTE = Path("/home/qian-qi/hepta-wsp-3b67/native_route_v1/e044_p641_rust_v1")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    payload = HERE / "payload"
    payload.mkdir(mode=0o700, exist_ok=False)
    def put(name, raw):
        path = payload / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {"path": str(REMOTE / name), **pin(raw)}
    old = ROOT / "rust_actual_transaction_v3/payload"
    old_protocol = json.loads((old / "PROTOCOL.json").read_bytes())
    for name in ("DRIVER.py", "rust_route.py", "AUDIT.py"):
        put(name, (HERE / name).read_bytes())
    for name in ("qualify_native_route_mcp.py", "original_quality_driver.py"):
        put("source_refs/" + name, (old / "source_refs" / name).read_bytes())
    for path in sorted((ROUND / "candidate/workers/weight/weight_runtime").glob("*.py")):
        put("worker/weight_runtime/" + path.name, path.read_bytes())
    entry = (old / "worker/worker_transaction.py").read_text()
    entry = entry.replace('"""Pinned private entry for the published v3 transaction controller."""',
                          '"""Pinned private entry for the original-E6 P641 Rust route."""')
    entry = entry.replace("/e044_rust_transaction_v3/run_q1/worker_tmp", "/e044_p641_rust_v1/run_q1/worker_tmp")
    assert '/e044_rust_transaction_v3/dependencies' in entry and '/e044_rust_transaction_v3/run_q1/' not in entry
    put("worker/worker_p641.py", entry.encode())
    put("worker/python_isolated", (old / "worker/python_isolated").read_bytes())
    with zipfile.ZipFile(ROOT / "rust_actual_transaction_v3/download/E044_RUST_TRANSACTION_Q3_RAW.private.zip") as archive:
        source_raw = archive.read("q3/run_q1/SOURCE_CLOSURE_BEFORE.json")
        closure = json.loads(source_raw)
    source, dependencies = Path(old_protocol["hepta_source"]), Path(old_protocol["dependencies"])
    support = {str(Path(name).relative_to(source)): identity for name, identity in closure["support_files"].items()
               if Path(name).is_relative_to(source)}
    deps = {str(Path(name).relative_to(dependencies)): identity for name, identity in closure["support_files"].items()
            if Path(name).is_relative_to(dependencies)}
    assert len(support) == 203 and len(deps) == 121
    source_desc = put("SOURCE_BINDINGS.json", encoded({"hepta_package_sha256": closure["hepta_package_sha256"],
        "support_files": support, "dependencies": deps, "origin": {
            "prior_raw_archive": "E044_RUST_TRANSACTION_Q3_RAW.private.zip",
            "prior_raw_archive_sha256": "7d78c5ef8cc68db7608a98f0347c5bd023448a313e7ead404eb3bf94c550043f",
            "prior_member": "q3/run_q1/SOURCE_CLOSURE_BEFORE.json", "member_pin": pin(source_raw)}}))
    sci_root = ROOT / "f64_v3_bridge_v1/prepared"
    science_files = {key: put("science/" + filename, (sci_root / filename).read_bytes()) for key, filename in {
        "before": "before.private.json.gz", "candidate": "candidate.private.json.gz", "learner": "learner.private.json.gz",
        "recipe": "recipe.f64le", "seal": "seal.json", "materialization": "materialization.json",
        "result": "result.json", "rollback": "rollback.json"}.items()}
    old_desc = put("science/BEFORE.f64le", (sci_root / "BEFORE.f64le").read_bytes())
    stage_desc = put("science/STAGE.f64le", (sci_root / "STAGE.f64le").read_bytes())
    workload_desc = put("WORKLOAD.json", (sci_root / "WORKLOAD.json").read_bytes())
    kernel_desc = put("patch_head147_f64.hia", (ROOT / "f64_patch_v1/patch_head147_f64.hia").read_bytes())
    readiness_root = ROOT.parent / "continuation_20261226/pocket4_and_compute"
    readiness = {}
    for provider in ("colab", "kaggle"):
        for kind in ("launch", "status", "read"):
            name = provider + "_readiness_" + kind + ".raw.private.json"
            readiness[provider + "_" + kind] = put("readiness/" + name, (readiness_root / name).read_bytes())
    implementation = {path.relative_to(payload).as_posix(): {"path": str(REMOTE / path.relative_to(payload)), **pin(path.read_bytes())}
                      for path in payload.rglob("*") if path.is_file() and path.suffix == ".py"}
    implementation["worker/python_isolated"] = {"path": str(REMOTE / "worker/python_isolated"), **pin((payload / "worker/python_isolated").read_bytes())}
    for name in implementation:
        if name.endswith(".py"): ast.parse((payload / name).read_bytes())
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(payload / "worker"))
    from weight_runtime.transport import package_identity
    worker_identity = package_identity(payload / "worker/worker_p641.py")
    p = json.loads((HERE / "PROTOCOL_BASE.json").read_bytes())
    p.update(driver=implementation["DRIVER.py"], implementation_files=implementation,
        worker_files={name: desc for name, desc in implementation.items() if name.startswith("worker/") and name.endswith(".py")},
        worker_source=str(REMOTE / "worker"), worker_entry=implementation["worker/worker_p641.py"],
        python_isolated=implementation["worker/python_isolated"], worker_package_identity=worker_identity,
        hepta_source=old_protocol["hepta_source"], source_pin=closure["hepta_package_sha256"], source_bindings=source_desc,
        dependencies=old_protocol["dependencies"], runtime_binary=old_protocol["runtime_binary"],
        rust_runtime_commit=old_protocol["rust_runtime_commit"], kernel_source=kernel_desc, workload=workload_desc,
        science_files=science_files, science_binding=json.loads((sci_root / "SCIENCE_BINDING.json").read_bytes()),
        before_network=old_desc, stage_network=stage_desc)
    p["fallback"]["official_readiness"] = readiness
    put("PROTOCOL.json", encoded(p))
    manifest = {"target": str(REMOTE), "files": {path.relative_to(payload).as_posix(): pin(path.read_bytes())
                for path in sorted(payload.rglob("*")) if path.is_file()}}
    archive = HERE / "PAYLOAD.private.zip"
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in manifest["files"]: z.write(payload / name, name)
        z.writestr("PAYLOAD_MANIFEST.json", encoded(manifest))
    assert archive.stat().st_size <= 1048576
    closure = {"protocol": pin((payload / "PROTOCOL.json").read_bytes()), "payload": pin(archive.read_bytes()),
        "files": len(manifest["files"]), "payload_bytes_uncompressed": sum(x["bytes"] for x in manifest["files"].values()),
        "worker_package_identity": worker_identity, "real_execution_dispatched": False,
        "prepare_remote": pin((HERE / "PREPARE_REMOTE.py").read_bytes())}
    (HERE / "FROZEN_INPUTS.json").write_bytes(encoded(closure))
    print(json.dumps(closure, sort_keys=True))


if __name__ == "__main__": main()
