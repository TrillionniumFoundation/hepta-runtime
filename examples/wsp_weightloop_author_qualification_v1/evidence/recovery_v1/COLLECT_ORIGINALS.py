# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Preserve existing qualification files; no NumPy import, rerun or array decoding."""
import base64
import hashlib
import json
import os
from pathlib import Path
import zipfile

BASE = Path("/workspace/scratch/51771058d29e/wsp_weightloop_author_qualification_5177_v1")
ATTEMPT = BASE/"attempt_v1"
OUT = BASE/"evidence_export_v1"
OUT.mkdir(exist_ok=False)
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
manifest_raw = (ATTEMPT/"EVIDENCE_MANIFEST.json").read_bytes()
manifest = json.loads(manifest_raw)
files = {}
for row in manifest["files"]:
    path = Path(row["path"])
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("invalid original member")
    raw = (ATTEMPT/path).read_bytes()
    if len(raw)!=row["bytes"] or sha(raw)!=row["sha256"]:
        raise ValueError("original identity mismatch: "+row["path"])
    files[row["path"]] = raw
files["EVIDENCE_MANIFEST.json"] = manifest_raw
observed = {str(p.relative_to(ATTEMPT)) for p in ATTEMPT.rglob("*") if p.is_file()}
if observed != set(files):
    raise ValueError("unexpected original file set")
tests = json.loads(files["TEST_RESULTS.json"])
demo = json.loads(files["DEMO_RESULTS.json"])
result = json.loads(files["RESULTS.json"])
outer = json.loads(files["SUPERVISOR_RECEIPT.json"])
profile = json.loads(files["DEPENDENCY_PROFILE.json"])
assert outer["child_exit_code"]==0 and outer["status"]=="PASS"
assert outer["child_launch_count"]==1 and outer["source_after_equal"]
assert tests["testsRun"]==18 and tests["skipped"]==0
assert len(tests["records"])==18 and all(r["outcomes"]==["PASS"] for r in tests["records"])
assert tests["calls"]["numpy_linalg_solve"]==146
assert tests["calls"]["ridge_step_calls"]==145
assert tests["calls"]["reported_analytic_linear_solves"]==1
assert tests["calls"]["reported_adam_steps"]==80
assert tests["calls"]["static_objective_evaluations"]==tests["calls"]["reported_objective_evaluations"]==87
assert demo["calls"]["numpy_linalg_solve"]==demo["calls"]["ridge_step_calls"]==55
assert demo["calls"]["weightloop/functional.py::propose"]==37
assert demo["report"]["selection"]["recipe"]=="output_lambda0.1_radius1.0"
assert demo["report"]["selection"]["changed_parameters"]==128
assert demo["report"]["native_reload_max_error"]==0
assert profile["affinity"]==[0]
assert profile["rlimit_as"]==[536870912,536870912]
assert profile["rlimit_cpu"]==[60,60]
source_manifest = json.loads((BASE/"source/SOURCE_MANIFEST.json").read_text())
for entry in source_manifest["files"]:
    raw = (BASE/"source"/entry["path"]).read_bytes()
    if len(raw)!=entry["bytes"] or sha(raw)!=entry["sha256"]:
        raise ValueError("post-recovery source changed")
zip_path = OUT/"AUTHOR_SOFTWARE_EVIDENCE.zip"
with zipfile.ZipFile(zip_path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for name,raw in sorted(files.items()):
        info=zipfile.ZipInfo(name, date_time=(1980,1,1,0,0,0))
        info.compress_type=zipfile.ZIP_DEFLATED
        info.external_attr=0o100644<<16
        z.writestr(info,raw)
with zipfile.ZipFile(zip_path) as z:
    assert z.testzip() is None
    assert set(z.namelist())==set(files)
    for name,raw in files.items():
        assert z.read(name)==raw
archive=zip_path.read_bytes()
receipt={
    "schema":"weightloop-author-qualification-recovery-v1",
    "status":"PASS_ORIGINAL_FILE_IDENTITIES_AND_RESULTS",
    "qualification_reexecuted":False,
    "numeric_imports":0,"arrays_decoded":0,"new_model_or_solver_calls":0,
    "original_files":len(files),"original_bytes":sum(map(len,files.values())),
    "source_files_rehashed":len(source_manifest["files"]),
    "archive":{"path":str(zip_path),"bytes":len(archive),"sha256":sha(archive),
               "git_blob_sha1":hashlib.sha1(b"blob "+str(len(archive)).encode()+b"\0"+archive).hexdigest(),
               "members":len(files),"all_member_bytes_equal":True},
    "files":[{"path":k,"bytes":len(v),"sha256":sha(v)} for k,v in sorted(files.items())],
    "source_package_blob":"b0a27ea1170ee3032ab735f4e70f099ec0c09822",
    "observed_exit_partial_package_blob":"6a6444a9d5cb908871b4903962accdd3781cc2ed",
    "prior_failed_read_preserved":True,
    "scientific_scope":"Author18 tests and seed17 planted synthetic demo only",
    "independent_algorithm_reproduction_claim":False
}
raw=(json.dumps(receipt,indent=2,sort_keys=True)+"\n").encode()
with (OUT/"RECOVERY_AUDIT.json").open("xb") as f:
    f.write(raw);f.flush();os.fsync(f.fileno())
textfiles={k:v.decode("utf-8") for k,v in files.items() if not k.endswith(".npz")}
textfiles["RECOVERY_AUDIT.json"]=raw.decode()
textfiles["COLLECT_ORIGINALS.py"]=Path(__file__).read_text()
with zip_path.open("rb") as f:
    os.fsync(f.fileno())
fd=os.open(OUT,os.O_RDONLY|os.O_DIRECTORY)
try:os.fsync(fd)
finally:os.close(fd)
print(json.dumps({"receipt":receipt,"textfiles":textfiles,
                  "archive_base64":base64.b64encode(archive).decode()},sort_keys=True))
