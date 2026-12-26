"""Freeze the admission-reusing continuation; no network or native work."""
import ast
import difflib
import hashlib
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parent
OLD = Path("/workspace/scratch/e04463665915/hia_wsp_runtime/continuation_20261226/qualification/p641_rust")
REMOTE = Path("/home/qian-qi/hepta-wsp-3b67/native_route_v1/e044_p641_rust_v2")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    payload = ROOT / "payload"
    assert not (payload / "PROTOCOL.json").exists()
    def put(name, raw):
        path = payload / name; path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream: stream.write(raw)
        return {"path": str(REMOTE / name), **pin(raw)}
    def desc(name):
        return {"path": str(REMOTE / name), **pin((payload / name).read_bytes())}
    receipts = json.loads((ROOT / "Q1_DURABLE_RAW_RECEIPTS.private.json").read_bytes())
    terminal_raw = receipts["actual_observation"]["results"][0]["value"]["content"][0]["text"].encode()
    terminal = put("evidence/Q1_TERMINAL.json", terminal_raw)
    readonly = put("evidence/Q1_READONLY_RESULT.json", (ROOT / "Q1_READONLY_RESULT.json").read_bytes())
    qualification = put("evidence/HELPER_QUALIFICATION.json", (ROOT / "helper_qualification_v2/RESULT.json").read_bytes())
    helper_source = put("qualify_helper_closure.py", (ROOT / "qualify_helper_closure.py").read_bytes())
    observed = json.loads((ROOT / "Q1_RECOVERY_FILE_RECEIPTS.private.json").read_bytes())
    prior_files = {Path(f["path"]).name: {"path": f["path"], "bytes": f["size"], "sha256": f["sha256"]}
                   for f in observed["files"]}
    for name, identity in prior_files.items():
        assert pin((ROOT / "q1_observed" / name).read_bytes()) == {k: identity[k] for k in ("bytes", "sha256")}
    q1_raw = (OLD / "payload/PROTOCOL.json").read_bytes()
    assert pin(q1_raw)["sha256"] == "97cdba36ecc9d99c6c3bfed11ca7a123b91f6440f82e031dd4103bd33909d0c2"
    q1 = json.loads(q1_raw)
    report = json.loads((ROOT / "Q1_READONLY_RESULT.json").read_bytes())
    word = json.loads((ROOT / "q1_observed/WORD_PROFILE.json").read_bytes())
    p = dict(q1)
    implementation = {path.relative_to(payload).as_posix(): desc(path.relative_to(payload).as_posix())
        for path in sorted(payload.rglob("*.py"))}
    implementation["worker/python_isolated"] = desc("worker/python_isolated")
    for name in implementation:
        if name.endswith(".py"): ast.parse((payload / name).read_bytes())
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(payload / "worker"))
    from weight_runtime.transport import package_identity
    package = package_identity(payload / "worker/worker_p641.py")
    p.update(schema="hepta.weight.original-e6-p641-rust-continuation.v2",
        output=str(REMOTE / "run_q1"), process_key="wsp-20261226-e044-p641-rust-v2",
        max_admission_Core_calls=0, max_admission_native_calls=0, max_owned_calls=2,
        total_native_call_budget=4, cumulative_prior_calls={"Core": 2, "native": 2, "owned": 0},
        max_new_native_calls=2, reused_service_root=str(Path(q1["output"]) / "service"),
        compiler_scope="reuse completed q1 b704-source admission of the exact bd832 u64 word image; zero new Core/codegen/admission",
        publication_parent="fe07e799a34d6af1c3c4f9414c079ad546c3685c",
        driver=implementation["DRIVER.py"], implementation_files=implementation,
        worker_files={name: d for name, d in implementation.items() if name.startswith("worker/") and name.endswith(".py")},
        worker_source=str(REMOTE / "worker"), worker_entry=implementation["worker/worker_p641.py"],
        python_isolated=implementation["worker/python_isolated"], worker_package_identity=package,
        source_bindings=desc("SOURCE_BINDINGS.json"), helper_qualification=qualification,
        helper_qualification_source=helper_source,
        prior_admission={"original_job": "1a2b27f605d-d253-2f9df",
            "original_process_key": q1["process_key"], "protocol": {"path": str(Path(q1["output"]).parent / "PROTOCOL.json"), **pin(q1_raw)},
            "terminal": terminal, "readonly_result": readonly, "frozen_files": prior_files,
            "database_preimage": report["database_pins"], "service_root": str(Path(q1["output"]) / "service"),
            "service_identity": word["service_identity"]},
        recovery_scope="known pre-MCP NameError only; original owner/request unused, generation 1 preserved; frozen q1 source and output receipts untouched",
        mutation_scope="new private q2 files and the explicitly reused private service's owned records/buffer artifacts only; original q1 receipt/source files unchanged",
        qualification_reason="complete the previously unattempted two owned calls through Rust MCP after full extracted globals/fake helper qualification")
    assert p["sessions_root"] == q1["sessions_root"] and p["rust_open_key"] == q1["rust_open_key"]
    assert p["owner"] == q1["owner"] and p["slot"] == q1["slot"]
    final_helper = json.loads((payload / "evidence/HELPER_QUALIFICATION.json").read_bytes())
    assert final_helper["passed"] and final_helper["route_source"] == pin((payload / "rust_route.py").read_bytes())
    assert final_helper["qualification_source"] == pin((payload / "qualify_helper_closure.py").read_bytes())
    for path in (payload / "worker/weight_runtime").glob("*.py"):
        assert path.read_bytes() == (OLD / "payload/worker/weight_runtime" / path.name).read_bytes()
    put("PROTOCOL.json", encoded(p))
    manifest = {"target": str(REMOTE), "files": {path.relative_to(payload).as_posix(): pin(path.read_bytes())
        for path in sorted(payload.rglob("*")) if path.is_file()}}
    archive = ROOT / "PAYLOAD.private.zip"
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in manifest["files"]: z.write(payload / name, name)
        z.writestr("PAYLOAD_MANIFEST.json", encoded(manifest))
    freeze = {"schema": "hepta.weight.p641-q2-freeze.v1", "protocol": pin((payload / "PROTOCOL.json").read_bytes()),
        "payload": pin(archive.read_bytes()), "prepare_remote": pin((ROOT / "PREPARE_REMOTE.py").read_bytes()),
        "files": len(manifest["files"]), "worker_package_identity": package,
        "prior_calls": {"Core": 2, "native": 2, "owned": 0}, "new_call_budget": {"Core": 0, "admission_native": 0, "owned_native": 2},
        "cumulative_native_budget": 4, "real_execution_dispatched": False,
        "production_worker_modules_changed": 0, "actual_147_quality_still_prior_Python_Actor": True}
    (ROOT / "FROZEN_INPUTS.json").write_bytes(encoded(freeze))
    for name in ("DRIVER.py", "rust_route.py", "AUDIT.py", "worker/worker_p641.py"):
        diff = "".join(difflib.unified_diff((OLD / "payload" / name).read_text().splitlines(True),
            (payload / name).read_text().splitlines(True), fromfile="q1/" + name, tofile="q2/" + name))
        target = ROOT / "diffs" / (name.replace("/", "_") + ".diff")
        target.parent.mkdir(exist_ok=True); target.write_text(diff)
    print(json.dumps(freeze, sort_keys=True))


if __name__ == "__main__": main()
