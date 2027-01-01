# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Rebuild the independent v8 compatibility artifact using the fixed toolchain."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
COMMIT = "f33d8da316de8fdf27b504371f1a5310997ff548"
SOURCE_SHA = "b139300e4ac021a6c215145cbe20cd5de9db450bd82f7aadd3d4462ce01a35b9"


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--toolchain", type=Path, required=True)
    args = parser.parse_args()
    toolchain = args.toolchain.resolve()
    head = subprocess.check_output(["git", "-C", str(toolchain), "rev-parse", "HEAD"], text=True).strip()
    assert head == COMMIT
    assert not subprocess.check_output(["git", "-C", str(toolchain), "status", "--porcelain", "--untracked-files=no"], text=True)
    source = (ROOT / "ndu128_q16_buffers_v8.hepta").read_bytes()
    assert sha256(source).hexdigest() == SOURCE_SHA
    for name in ("OFFLINE_V8_BUILD.json", "ndu128_q16_buffers_v8.so",
                 "ndu128_q16_buffers_v8.o", "ndu128_q16_buffers_v8.core.json"):
        if (ROOT / name).exists():
            raise FileExistsError("retain existing evidence and rebuild in a fresh directory: " + name)
    sys.path.insert(0, str(toolchain))
    report = {"schema": "hepta.ndu128.offline-v8-intake.v1",
              "scope": "independent offline v8 byte compatibility; installed v9 request remains UNKNOWN",
              "toolchain_root": str(toolchain), "toolchain_head": head,
              "source_sha256": SOURCE_SHA, "changed_profiles": False,
              "changed_environment_selectors": False, "native_calls": 0}
    try:
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        program = assemble_program(source)
        report.update(core_admission="passed", core_sha256=program.sha256)
        image = emit_program_machine(program, foreign_buffer_exports=(("ndu128_q16_buffers", 2049),))
        report.update(emit="passed", object_sha256=image.sha256)
        commands = []
        report["build"] = compile_program_machine(image, program=program,
            output=ROOT / "ndu128_q16_buffers_v8.so", kind="shared",
            command_log=commands, timeout_seconds=30)
        report["commands"] = commands
        (ROOT / "ndu128_q16_buffers_v8.o").write_bytes(image.object_bytes)
        (ROOT / "ndu128_q16_buffers_v8.core.json").write_bytes(program.canonical_bytes)
    except Exception as exc:
        report.update(error_type=type(exc).__name__, error=str(exc), traceback=traceback.format_exc())
        raise
    finally:
        with (ROOT / "OFFLINE_V8_BUILD.json").open("x") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
    print(json.dumps({"status": "built_not_executed", "artifact_sha256": report["build"]["artifact_sha256"]}))


if __name__ == "__main__":
    main()
