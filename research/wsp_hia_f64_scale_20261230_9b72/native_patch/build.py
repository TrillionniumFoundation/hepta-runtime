"""Build a bounded HIA sparse replacement kernel; no native invocation."""
import argparse
import hashlib
import json
from pathlib import Path
import resource
import signal
import sys
import time


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 70))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.alarm(120)
    sys.dont_write_bytecode = True
    here = Path(__file__).resolve().parent
    args.output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    result = {"schema": "hepta.weight-f64-replace.build.v1", "status": "failed",
        "native_calls": 0, "model_calls": 0, "existing_native_kernel_modified": False}
    try:
        source = (here / "weight_f64_replace_buffer.hepta").read_bytes()
        (args.output / "weight_f64_replace_buffer.hepta").write_bytes(source)
        compiler = args.compiler.resolve(strict=True)
        expected = "6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c"
        assert hashlib.sha256((compiler / "hepta/hia_program_native.py").read_bytes()).hexdigest() == expected
        sys.path.insert(0, str(compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        core = assemble_program(source)
        (args.output / "core.json").write_text(json.dumps(core.as_dict(), sort_keys=True, indent=2) + "\n")
        image = emit_program_machine(core, foreign_buffer_exports=(("weight_f64_replace_buffer", 524288),))
        (args.output / "weight_f64_replace_buffer.o").write_bytes(image.object_bytes)
        library = args.output / "weight_f64_replace_buffer.so"
        receipt = compile_program_machine(image, program=core, output=library, linker="ld", timeout_seconds=30)
        (args.output / "build_receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        result.update(status="built_not_executed", source_sha256=hashlib.sha256(source).hexdigest(),
            core_sha256=core.sha256, artifact_sha256=hashlib.sha256(library.read_bytes()).hexdigest(),
            object_sha256=hashlib.sha256(image.object_bytes).hexdigest(), backend_sha256=image.implementation_sha256,
            compiler_entry_sha256=expected, maximum_buffer_bytes=524288, maximum_patches=1024,
            patch_record_bytes=24, borrowed_profile="hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1",
            exports=receipt["exports"], all_input_machine_proof=False)
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        result["wall_seconds"] = time.monotonic() - started
        (args.output / "BUILD_RESULT.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
