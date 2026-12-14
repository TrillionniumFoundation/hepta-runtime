"""Public-code-only transport for one frozen Kaggle holdout invocation.

This transport never contains checkpoint arrays. Scientific success and transport
completion are separate: failure receipts are still zipped for collection.
"""
from pathlib import Path
import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.request
import zipfile

RUNNER_COMMIT = "deea1b45c3930ed3193e161ccb83dbfdaf64ed74"
RUNTIME_COMMIT = "01487bc6076a23e72d5a447d37a15752ef4efe8b"
ENTRY_SHA256 = "13e551991a459d6cb42345a31c7b15a3d8139217a71b318465d440441db3ab4f"
PROTOCOL_SHA256 = "509148b4455b71b0178119812a3087121ac975fe0a02013fed06d9794c662d3d"
ARTIFACT = "fit53_q98_holdout_evidence.zip"
URL = ("https://raw.githubusercontent.com/TrillionniumFoundation/hepta-runtime/"
       + RUNNER_COMMIT
       + "/examples/wsp19_checkpoint_research/neuron/fresh_compile_holdout/kaggle_entry.py")


def main():
    started = time.perf_counter()
    working = Path.cwd().resolve()
    artifact = working / ARTIFACT
    if artifact.exists() or artifact.is_symlink():
        raise RuntimeError("create-only transport artifact already exists")
    with tempfile.TemporaryDirectory(prefix="fit53_frozen_transport_", dir="/tmp") as temporary:
        root = Path(temporary)
        evidence = root / "evidence"
        evidence.mkdir()
        receipt = {
            "schema": "fit53-frozen-kaggle-transport-v1",
            "utc_started": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "python": sys.version,
            "platform": platform.platform(),
            "runner_commit": RUNNER_COMMIT,
            "research_source_commit": RUNTIME_COMMIT,
            "protocol_sha256": PROTOCOL_SHA256,
            "expected_entry_sha256": ENTRY_SHA256,
            "payload_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "artifact": ARTIFACT,
            "model_arrays_uploaded": False,
            "local_holdout_scoring": False,
            "child_started": False,
            "scientific_status": "incomplete_fail_closed",
            "stage": "public_launcher_download",
        }
        try:
            request = urllib.request.Request(URL, headers={"User-Agent": "Hepta-fit53-cloud-transport/1"})
            with urllib.request.urlopen(request, timeout=30) as response:
                data = response.read(1048577)
            if len(data) > 1048576:
                raise RuntimeError("public launcher exceeded size bound")
            digest = hashlib.sha256(data).hexdigest()
            receipt["entry_sha256"] = digest
            if digest != ENTRY_SHA256:
                raise RuntimeError("public launcher SHA256 mismatch")
            launcher = root / "kaggle_entry.py"
            launcher.write_bytes(data)
            receipt["stage"] = "pinned_launcher"
            command = [sys.executable, str(launcher), "--runner-commit", RUNNER_COMMIT,
                       "--runtime-commit", RUNTIME_COMMIT, "--output", str(evidence / "launcher")]
            receipt["command"] = [sys.executable, "<verified-public-kaggle_entry.py>"] + command[2:]
            receipt["child_started"] = True
            environment = dict(os.environ)
            for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
                environment[key] = "1"
            with (evidence / "launcher.stdout.log").open("x") as stdout, (evidence / "launcher.stderr.log").open("x") as stderr:
                result = subprocess.run(command, stdout=stdout, stderr=stderr, env=environment,
                                        timeout=max(1, 1740 - (time.perf_counter() - started)))
            receipt["child_return_code"] = result.returncode
            result_file = evidence / "launcher" / "run" / "RESULTS.json"
            receipt["result_file_present"] = result_file.is_file()
            if result.returncode == 0 and result_file.is_file():
                receipt["scientific_status"] = "completed_check_result_receipt"
            elif result.returncode == 0:
                receipt["scientific_status"] = "incomplete_missing_result_receipt"
        except BaseException as error:
            receipt["error_type"] = type(error).__name__
            receipt["message"] = str(error)
            receipt["traceback"] = traceback.format_exc()
        finally:
            receipt["elapsed_wall_seconds"] = time.perf_counter() - started
            receipt["utc_completed"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            receipt["transport_timeout_seconds"] = 1740
            receipt["scientific_protocol_unchanged"] = True
            omitted = []
            files = []
            prohibited = {".npy", ".npz", ".pkl", ".pickle", ".pt", ".pth", ".safetensors", ".gz"}
            for path in sorted(evidence.rglob("*")):
                if path.is_symlink():
                    omitted.append({"path": str(path.relative_to(evidence)), "reason": "symlink"})
                elif path.is_file():
                    if path.suffix.lower() in prohibited:
                        omitted.append({"path": str(path.relative_to(evidence)), "reason": "model_or_binary_array_suffix"})
                    else:
                        files.append(path)
            receipt["omitted_files"] = omitted
            if omitted:
                receipt["scientific_status"] = "incomplete_output_boundary_violation"
            receipt_path = evidence / "TRANSPORT_RECEIPT.json"
            receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
            files.append(receipt_path)
            with zipfile.ZipFile(artifact, "x", compression=zipfile.ZIP_DEFLATED) as archive:
                for path in files:
                    archive.write(path, path.relative_to(evidence).as_posix())
            print(json.dumps({"transport_status": "artifact_created", "scientific_status": receipt["scientific_status"],
                              "artifact": ARTIFACT, "bytes": artifact.stat().st_size,
                              "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
