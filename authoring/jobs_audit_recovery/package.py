#!/usr/bin/env python3
"""Package an admitted recovery image with the fixed Linux syscall boundary."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent

def digest(data):
    return sha256(data).hexdigest()

def load_pinned(path, expected):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected an ordinary recovery input: {path}")
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError(f"recovery input identity differs: {path}")
    return data

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authored", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    manifest_path = args.manifest.absolute()
    manifest = json.loads(load_pinned(manifest_path, args.manifest_sha256))
    if (manifest.get("schema"), manifest.get("abi"), manifest.get("buffer_profile"),
        manifest.get("qualification"), manifest.get("image"), manifest.get("standalone")) != (
            "hepta.runtime.native-module.v1", "hepta.runtime.borrowed-bytes.linux-x86_64.v1",
            "history.v1", "original_native_cold_admission", "module.image.bin", None):
        raise ValueError("requires an admitted Linux x86-64 native callable module")
    source = load_pinned(args.authored / "jobs_audit_recovery.hepta", manifest["source_sha256"])
    image = load_pinned(manifest_path.parent / "module.image.bin", manifest["image_sha256"])
    author = json.loads((args.authored / "AUTHOR.json").read_bytes())
    kernel = HERE / "kernel.S"
    expected = author["source_inputs"]["authoring/jobs_audit_recovery/kernel.S"]["sha256"]
    if author["source"]["sha256"] != digest(source):
        raise ValueError("compiler source does not match the recovery author")
    kernel_bytes = load_pinned(kernel, expected)

    output = args.output.absolute()
    output.mkdir(mode=0o700)
    (output / "module.image.bin").write_bytes(image)
    (output / "kernel.S").write_bytes(kernel_bytes)
    commands = []

    def run(argv):
        proc = subprocess.run(argv, cwd=output, capture_output=True, timeout=30, check=False)
        name = argv[0]
        (output / f"{name}.stdout").write_bytes(proc.stdout)
        (output / f"{name}.stderr").write_bytes(proc.stderr)
        commands.append({"argv": argv, "returncode": proc.returncode})
        proc.check_returncode()
        return proc.stdout

    run(["as", "--64", "-o", "boundary.o", "kernel.S"])
    run(["ld", "-nostdlib", "-z", "noexecstack", "--build-id=none",
         "-o", "hia-audit-recover", "boundary.o"])
    executable = output / "hia-audit-recover"
    executable.chmod(0o500)
    segments = run(["readelf", "-lW", "hia-audit-recover"])
    if b"INTERP" in segments or b"RWE" in segments:
        raise ValueError("unexpected dynamic interpreter or writable executable segment")
    report = {
        "schema": "hepta.runtime.jobs-audit-recovery-executable.v1",
        "compiler_commit": manifest["compiler_commit"], "compiler_sha256": manifest["compiler_sha256"],
        "compiler_manifest_sha256": args.manifest_sha256, "source_sha256": digest(source),
        "image_sha256": digest(image), "kernel_sha256": digest(kernel_bytes),
        "elf_bytes": executable.stat().st_size, "elf_sha256": digest(executable.read_bytes()),
        "commands": commands, "installed": False,
    }
    (output / "PACKAGE.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
