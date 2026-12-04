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
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--inspect", action="store_true", help="link the read-only intent diagnostic")
    modes.add_argument("--export", action="store_true", help="link the sealed offline evidence exporter")
    modes.add_argument("--persist", action="store_true", help="link the durable custody publisher")
    args = parser.parse_args()
    manifest_path = args.manifest.absolute()
    manifest = json.loads(load_pinned(manifest_path, args.manifest_sha256))
    if (manifest.get("schema"), manifest.get("abi"), manifest.get("buffer_profile"),
        manifest.get("qualification"), manifest.get("image"), manifest.get("standalone")) != (
            "hepta.runtime.native-module.v1", "hepta.runtime.borrowed-bytes.linux-x86_64.v1",
            "history.v1", "original_native_cold_admission", "module.image.bin", None):
        raise ValueError("requires an admitted Linux x86-64 native callable module")
    if args.persist:
        target, executable_name = "jobs_audit_persist", "hia-audit-persist"
    elif args.export:
        target, executable_name = "jobs_audit_export", "hia-audit-export"
    elif args.inspect:
        target, executable_name = "jobs_audit_inspection", "hia-audit-inspect"
    else:
        target, executable_name = "jobs_audit_recovery", "hia-audit-recover"
    source = load_pinned(args.authored / f"{target}.hepta", manifest["source_sha256"])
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
    assembler = ["as", "--64"]
    if args.inspect or args.export or args.persist:
        effect = "persist_effect.S" if args.persist else "inspect_effect.S"
        effect_hash = author["source_inputs"][f"authoring/jobs_audit_recovery/{effect}"]["sha256"]
        (output / effect).write_bytes(load_pinned(HERE / effect, effect_hash))
    if args.persist:
        assembler += ["--defsym", "AUDIT_PERSIST=1"]
    elif args.inspect or args.export:
        assembler += ["--defsym", "AUDIT_INSPECTION=1"]
        if args.export:
            assembler += ["--defsym", "AUDIT_EXPORT=1"]
    commands = []

    def run(argv):
        proc = subprocess.run(argv, cwd=output, capture_output=True, timeout=30, check=False)
        name = argv[0]
        (output / f"{name}.stdout").write_bytes(proc.stdout)
        (output / f"{name}.stderr").write_bytes(proc.stderr)
        commands.append({"argv": argv, "returncode": proc.returncode})
        proc.check_returncode()
        return proc.stdout

    run([*assembler, "-o", "boundary.o", "kernel.S"])
    run(["ld", "-nostdlib", "-z", "noexecstack", "--build-id=none",
         "-o", executable_name, "boundary.o"])
    executable = output / executable_name
    executable.chmod(0o500)
    segments = run(["readelf", "-lW", executable_name])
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
    if args.inspect:
        report["read_only_intent_inspection"] = True
        report["effect_sha256"] = effect_hash
    if args.export:
        report["sealed_intent_evidence_export"] = True
        report["effect_sha256"] = effect_hash
    if args.persist:
        report["durable_evidence_publication"] = True
        report["effect_sha256"] = effect_hash
    (output / "PACKAGE.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
