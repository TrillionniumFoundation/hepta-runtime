"""Recover one lost historical image; no native loading or qualification.

This emits shared once from the already generated, exactly pinned HIA source.
The emitted image must equal the original qualified bytes. The original build
receipt remains historical; RECOVERY_BUILD.json records this separate emission.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

PINS = {
    "word_patch.hepta": "9ce705488ea9c2701b91b73695c66d9fbfc1f816729d1fdaaa30488fe2f4665d",
    "evidence/build.json": "97d92c0033eff970b614749edf4ced101b036a71a7418089c0b986450b14013c",
    "evidence/qualification.json": "06b181bccae74e40e00e56345733d10b1058ad7d4e22880bd533040911d0bcf2",
}
COMMIT = "4eb5d1242f49745f5bceb2134e2db5f189952478"
OLD_IMAGE = "a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225"
DRIVER = Path("/usr/bin/x86_64-linux-gnu-gcc-14")
DRIVER_SHA = "a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def read(path, expected, maximum=16777216):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum:
        raise ValueError("bounded regular input required")
    raw = path.read_bytes()
    if sha(raw) != expected:
        raise ValueError("input identity differs: " + str(path))
    return raw

def write(path, value):
    with path.open("x") as f:
        json.dump(value, f, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", type=Path, required=True)
    ap.add_argument("--compiler", type=Path, required=True)
    ap.add_argument("--target", type=Path, required=True)
    a = ap.parse_args()
    os.umask(0o077)
    a.target.mkdir(parents=False, exist_ok=False)
    started = time.monotonic()
    counts = {"shared_build_attempts": 0, "shared_build_returned": 0,
              "separate_object_build_API_calls": 0, "native_calls": 0,
              "model_calls": 0, "solver_calls": 0, "qualification_calls": 0}
    write(a.target / "RECOVERY_INTENT.json", {
        "schema": "wsp18-lost-image-recovery-intent-v1", "counts": counts,
        "expected_image": OLD_IMAGE, "expected_bytes": 27632,
        "source_pins": PINS, "compiler_commit": COMMIT,
        "historical_image_lost_from_transient_filesystem": True,
        "one_emission_only": True, "no_retry": True})
    try:
        data = {n: read(a.source / n, d) for n, d in PINS.items()}
        prior = json.loads(data["evidence/build.json"])
        qual = json.loads(data["evidence/qualification.json"])
        if prior["build"]["artifact_sha256"] != OLD_IMAGE:
            raise ValueError("historical build image differs")
        if prior["compiler_commit"] != COMMIT or prior["source_sha256"] != PINS["word_patch.hepta"]:
            raise ValueError("historical source/compiler differs")
        if OLD_IMAGE not in data["evidence/qualification.json"].decode():
            raise ValueError("qualification does not identify the original image")
        read(DRIVER, DRIVER_SHA, 67108864)
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=a.compiler, text=True).strip()
        if commit != COMMIT:
            raise ValueError("compiler commit differs")
        subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", "hepta", "tools", "docs", "pyproject.toml"],
                       cwd=a.compiler, check=True, stdout=subprocess.DEVNULL)
        sys.path.insert(0, str(a.compiler.resolve(strict=True)))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import build_program_machine
        program = assemble_program(data["word_patch.hepta"])
        with (a.target / "word_patch.hepta").open("xb") as f:
            f.write(data["word_patch.hepta"])
        write(a.target / "BEFORE_EMISSION.json", {"shared_build_attempts_upper_bound": 1,
              "new_parameter_or_model_execution": 0})
        counts["shared_build_attempts"] = 1
        result = build_program_machine(program, a.target / "word_patch.so", kind="shared",
                    foreign_buffer_exports=(("wsp18_patch_f0", 1 << 20),))
        counts["shared_build_returned"] = 1
        raw = (a.target / "word_patch.so").read_bytes()
        same = (len(raw) == 27632 and sha(raw) == OLD_IMAGE)
        identity_checks = {
            "exact_original_image": same,
            "direct_machine_code": result["claims"]["direct_machine_code"] is True,
            "no_fallback": result["claims"]["fallback_used"] is False,
            "original_flags": result["flags"] == prior["build"]["flags"],
            "original_entry": result["foreign_buffer_exports"] == prior["build"]["foreign_buffer_exports"],
            "original_linker_driver": result["toolchain"]["sha256"] == DRIVER_SHA,
        }
        write(a.target / "RECOVERY_BUILD.json", {
            "schema": "wsp18-separate-original-image-recovery-build-v1",
            "build": result, "counts": counts, "checks": identity_checks,
            "image_bytes": len(raw), "image_sha256": sha(raw),
            "historical_build_receipt_sha256": PINS["evidence/build.json"],
            "historical_qualification_sha256": PINS["evidence/qualification.json"],
            "qualification_reused_only_on_exact_original_image": True,
            "historical_build_receipt_is_not_this_emission_receipt": True,
            "elapsed_seconds": time.monotonic() - started})
        if not all(identity_checks.values()):
            raise ValueError("recovery differs; new image is not accepted under original qualification")
        # Preserved original receipt used by the frozen patch backend. It is not
        # relabeled as this recovery's build record; both records are retained.
        with (a.target / "build.json").open("xb") as f:
            f.write(data["evidence/build.json"])
        with (a.target / "ORIGINAL_QUALIFICATION.json").open("xb") as f:
            f.write(data["evidence/qualification.json"])
        write(a.target / "RECOVERY_COMPLETE.json", {
            "status": "exact_original_image_recovered_not_executed",
            "counts": counts, "original_image_sha256": OLD_IMAGE,
            "original_receipt_bytes_preserved": True,
            "new_shared_emission_record": "RECOVERY_BUILD.json"})
    except BaseException as e:
        write(a.target / "RECOVERY_FAILURE.json", {"counts": counts,
              "error_type": type(e).__name__, "error": str(e)[:4096],
              "no_retry": True, "native_calls": 0})
        raise

if __name__ == "__main__":
    main()
