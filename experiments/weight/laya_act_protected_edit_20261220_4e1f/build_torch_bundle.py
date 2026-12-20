# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze one bounded private bootstrap; this builder performs no host action."""
from __future__ import annotations
import argparse
import base64
import io
import json
from pathlib import Path
import zipfile
from act_contract import Capture, canonical, unique_json
from act_numeric import sha

MODULES = ("act_numeric.py", "act_contract.py", "act_preflight.py", "deployed_oracles.py",
           "test_act_preflight.py", "run_torch_validation.py")
ARMS = ("direct_unprotected", "direct_protected", "permuted_labels_unprotected")


def build(audit_root, destination, config_path, snapshot_directory):
    here = Path(__file__).resolve().parent
    binding_raw = (audit_root / "deployed_source_binding.private.json").read_bytes()
    binding = unique_json(binding_raw)
    capture_raw = (audit_root / "action_inputs.private.json.gz").read_bytes()
    capture = Capture.from_bytes(capture_raw, sha(capture_raw))
    if capture.input_sha256 != "36a9e6392fcd43c58085844f5991295555178e153f9bfb454023597dc41cdae2":
        raise ValueError("Unexpected fixed capture; freeze a separately reviewed manifest")
    candidate_metadata, = binding["candidate_metadata"]
    profile = candidate_metadata["selected"]["action_training_profile"]
    sources = {Path(item["path"]).name: item["sha256"] for item in binding["files"]}
    sources.update({"integrity.py": "85b038abf31b281a6972d48ac2ed96c2124353f47c17316dcdb10b331de01694",
                    "tokenizer.py": "23c270172ffa944060cce3bd0b3cda343da119ee16990d938b99b38f49e34770"})
    files = {name: (here / name).read_bytes() for name in MODULES}
    files["inputs/action_inputs.private.json.gz"] = capture_raw
    files["inputs/source.safetensors"] = capture.adapter.raw
    files["inputs/source_binding_receipt.private.json"] = canonical({
        "source_binding_file_sha256": sha(binding_raw), "sources": sources,
        "candidate_metadata_path": candidate_metadata["path"],
        "candidate_metadata_sha256": candidate_metadata["sha256"],
        "action_training_profile": profile, "actual_config_sha256": binding["original_config_sha256"],
        "profile": binding["profile"], "objective": binding["objective"]})
    arms = [{"name": "noop"}]
    for name in ARMS:
        candidate_raw = (audit_root / "local_results" / (name + ".safetensors")).read_bytes()
        rollback_raw = (audit_root / "local_results" / (name + ".rollback.safetensors")).read_bytes()
        if rollback_raw != capture.adapter.raw:
            raise ValueError("Rollback is not the exact complete source adapter: " + name)
        files["inputs/" + name + ".safetensors"] = candidate_raw
        arms.append({"name": name, "candidate": "inputs/" + name + ".safetensors",
                     "rollback": "inputs/source.safetensors"})
    manifest = {"schema": "hepta.laya-act.frozen-torch-validation-inputs.v1",
                "files": {name: {"bytes": len(raw), "sha256": sha(raw)} for name, raw in sorted(files.items())},
                "capture": "inputs/action_inputs.private.json.gz", "arms": arms,
                "decision_contract": {"act_index": 0, "escalate_index": 1,
                                      "temperature": profile["action_temperature_training_only"],
                                      "probability_threshold": 5 / 6,
                                      "ood_margin_temperature_multiplier": 10.0,
                                      "costs": {"correct_accept": 0.0, "incorrect_accept": 3.0, "escalate": 0.5}},
                "decision_contract_provenance": "ACTUAL_CANDIDATE_PROFILE_AND_SHA_PINNED_ORIGINAL_INFERENCE_SOURCE",
                "original_runtime": {"source_directory": str(Path(binding["root"]) / "learn/laya_cell"),
                                     "sources": sources,
                                     "candidate_manifest": {"path": candidate_metadata["path"],
                                                            "sha256": candidate_metadata["sha256"]},
                                     "config": {"path": str(config_path), "sha256": binding["original_config_sha256"]},
                                     "action_profile_id": profile["profile_id"],
                                     "snapshot_directory": str(snapshot_directory)},
                "execution_scope": {"device": "cpu", "torch_threads": 1, "encoder_calls": 0,
                                    "optimizer_steps": 0, "native_owner_calls": 0,
                                    "production_service_changes": 0, "quality_admission": False}}
    files["FROZEN_INPUTS.json"] = canonical(manifest)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, raw in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 20, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            archive.writestr(info, raw)
    packed = buffer.getvalue()
    bootstrap = '''# Frozen private CPU-only original-source ACT verification.
import argparse,base64,hashlib,io,json,os,pathlib,sys,zipfile
os.umask(0o077)
os.environ.update(OMP_NUM_THREADS="1",MKL_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1",HF_HUB_OFFLINE="1",TRANSFORMERS_OFFLINE="1",HIP_VISIBLE_DEVICES="",CUDA_VISIBLE_DEVICES="")
PAYLOAD_SHA = {payload_sha!r}
PAYLOAD = {payload!r}
ap=argparse.ArgumentParser();ap.add_argument("--directory",required=True);a=ap.parse_args()
root=pathlib.Path(a.directory).resolve();root.mkdir(parents=True,exist_ok=False)
raw=base64.b64decode(PAYLOAD,validate=True)
if hashlib.sha256(raw).hexdigest()!=PAYLOAD_SHA:raise RuntimeError("PAYLOAD_SHA")
with zipfile.ZipFile(io.BytesIO(raw)) as archive:
 for item in archive.infolist():
  relative=pathlib.PurePosixPath(item.filename)
  if relative.is_absolute() or ".." in relative.parts or not relative.parts or item.file_size>1024*1024:raise RuntimeError("ARCHIVE_PATH_OR_SIZE")
  path=root.joinpath(*relative.parts);path.parent.mkdir(parents=True,exist_ok=True)
  with path.open("xb") as stream:stream.write(archive.read(item))
sys.path.insert(0,str(root))
from run_torch_validation import run
result=run(root,root/"results")
print(json.dumps(result,sort_keys=True))
'''.format(payload_sha=sha(packed), payload=base64.b64encode(packed).decode())
    raw_bootstrap = bootstrap.encode()
    if len(raw_bootstrap) > 262144:
        raise ValueError("Bootstrap exceeds agreed 262144-byte transport ceiling")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as stream:
        stream.write(raw_bootstrap)
    receipt = {"path": str(destination.resolve()), "bytes": len(raw_bootstrap), "sha256": sha(raw_bootstrap),
               "archive_bytes": len(packed), "archive_sha256": sha(packed),
               "frozen_manifest_sha256": sha(files["FROZEN_INPUTS.json"]),
               "capture_sha256": capture.input_sha256, "arm_count": len(arms),
               "interpreter": binding["python"], "executed": False,
               "source_modules": {name: sha(files[name]) for name in MODULES}}
    with destination.with_suffix(".receipt.json").open("xb") as stream:
        stream.write(canonical(receipt))
    return receipt


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--config-path", required=True, type=Path)
    parser.add_argument("--snapshot-directory", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.audit_root, args.output, args.config_path, args.snapshot_directory), sort_keys=True))


if __name__ == "__main__":
    main()
