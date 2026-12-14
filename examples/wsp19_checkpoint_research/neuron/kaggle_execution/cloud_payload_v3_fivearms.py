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
import tarfile
import time
import traceback
import urllib.request
import zipfile

RUNNER_COMMIT = "e7b6e4118dc8368cc3f9156e3312fe7ab3119791"
RUNTIME_COMMIT = "01487bc6076a23e72d5a447d37a15752ef4efe8b"
ENTRY_SHA256 = "02ccdb887ab3fb3b1a8318cfc5422d527c063a8184b6008d4e68359acd059948"
PROTOCOL_SHA256 = "64b3fb61eed3c1e04a295f5f461847e8c73cf28a7f93bfdd3b60d62518a09ce1"
ARTIFACT = "fit53_q98_holdout_evidence.zip"
URL = ("https://raw.githubusercontent.com/TrillionniumFoundation/hepta-runtime/"
       + RUNNER_COMMIT
       + "/examples/wsp19_checkpoint_research/neuron/fresh_compile_holdout_v3/kaggle_entry_v3.py")


PYTHON_RELEASE = '20261211'
PYTHON_ASSET = 'cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz'
PYTHON_ARCHIVE_SHA256 = 'cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56'
PYTHON_URL = 'https://github.com/astral-sh/python-build-standalone/releases/download/' + PYTHON_RELEASE + '/' + PYTHON_ASSET


def pinned_python(root, evidence, receipt):
    receipt['stage'] = 'verified_python312_install'
    receipt['python_distribution'] = dict(source='astral-sh/python-build-standalone',
        release=PYTHON_RELEASE, asset=PYTHON_ASSET, archive_sha256=PYTHON_ARCHIVE_SHA256,
        release_page='https://github.com/astral-sh/python-build-standalone/releases/tag/20261211',
        checksum_page='https://github.com/astral-sh/python-build-standalone/releases/expanded_assets/20261211')
    archive_path = root / PYTHON_ASSET
    digest = hashlib.sha256(); size = 0
    request = urllib.request.Request(PYTHON_URL, headers={'User-Agent':'Hepta-fit53-python312/1'})
    with urllib.request.urlopen(request, timeout=60) as response, archive_path.open('xb') as output:
        while True:
            chunk = response.read(1048576)
            if not chunk: break
            size += len(chunk)
            if size > 67108864: raise RuntimeError('Python distribution size bound exceeded')
            output.write(chunk); digest.update(chunk)
    if digest.hexdigest() != PYTHON_ARCHIVE_SHA256:
        raise RuntimeError('Python distribution SHA256 mismatch')
    receipt['python_distribution']['downloaded_bytes'] = size
    install = root / 'python_install'; install.mkdir()
    with tarfile.open(archive_path, 'r:gz') as archive:
        archive.extractall(install, filter='data')
    interpreter = install / 'python' / 'bin' / 'python3.12'
    code = "import json,sys;print(json.dumps({'version':list(sys.version_info[:3]),'full':sys.version}))"
    result = subprocess.run([str(interpreter), '-I', '-c', code], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    observed = json.loads(result.stdout)
    if observed['version'] != [3,12,16]: raise RuntimeError('Python distribution version mismatch')
    receipt['python_distribution']['observed'] = observed
    receipt['python_distribution']['executable_sha256'] = hashlib.sha256(interpreter.read_bytes()).hexdigest()
    (evidence/'PYTHON312_RECEIPT.json').write_text(json.dumps(receipt['python_distribution'], indent=2, sort_keys=True)+'\n')
    return str(interpreter)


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
            "schema": "fit53-frozen-kaggle-transport-v3-fivearms",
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
            "full_checkpoint_upload": False,
            "public_derived_sparse_weight_programs_used": True,
            "amended_scientific_protocol_v3": True,
            "original_v1_v2_remain_failed": True,
            "local_holdout_scoring": False,
            "child_started": False,
            "scientific_status": "incomplete_fail_closed",
            "stage": "public_launcher_download",
        }
        try:
            interpreter = pinned_python(root, evidence, receipt)
            receipt["stage"] = "public_launcher_download"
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
            command = [interpreter, "-I", str(launcher), "--runner-commit", RUNNER_COMMIT,
                       "--runtime-commit", RUNTIME_COMMIT, "--output", str(evidence / "launcher")]
            receipt["command"] = [interpreter, "-I", "<verified-public-kaggle_entry.py>"] + command[3:]
            receipt["child_started"] = True
            environment = dict(os.environ)
            environment.pop("PYTHONHOME", None)
            environment.pop("PYTHONPATH", None)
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
