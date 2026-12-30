"""Build the bounded native buffer adapter; no model or native invocation."""
import argparse
import hashlib
import json
from pathlib import Path
import resource
import signal
import sys
import time

BASE_SHA = "82edaccd1905daa0d8c17b32405377af2b01a5315b327e5efae7730622a411e6"
COMPILER_SHA = "6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c"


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
    result = {"schema": "hepta.weight-f64-scale.bulk-build.v1", "status": "failed",
              "native_calls": 0, "model_calls": 0, "original_scalar_source_modified": False}
    try:
        scalar = (here.parent / "weight_f64_scale.hepta").read_bytes()
        assert hashlib.sha256(scalar).hexdigest() == BASE_SHA
        header, exports, body = scalar.split(b"\n", 2)
        assert header == b"hia-asm.v1 hepta.hia.program.v8 weight_f64_scale"
        assert exports == b"exports(weight_f64_scale_admit,weight_f64_scale_rne)"
        adapter = (here / "bulk_function.hepta").read_bytes()
        source = b"hia-asm.v1 hepta.hia.program.v9 weight_f64_scale_bulk\n" + body + adapter
        source_path = args.output / "weight_f64_scale_bulk.hepta"
        source_path.write_bytes(source)
        compiler = args.compiler.resolve(strict=True)
        assert hashlib.sha256((compiler / "hepta/hia_program_native.py").read_bytes()).hexdigest() == COMPILER_SHA
        sys.path.insert(0, str(compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        core = assemble_program(source)
        (args.output / "core.json").write_text(json.dumps(core.as_dict(), sort_keys=True, indent=2) + "\n")
        exports = (("weight_f64_scale_buffer", 524288),)
        image = emit_program_machine(core, foreign_buffer_exports=exports)
        (args.output / "weight_f64_scale_bulk.o").write_bytes(image.object_bytes)
        library = args.output / "weight_f64_scale_bulk.so"
        receipt = compile_program_machine(image, program=core, output=library, linker="ld", timeout_seconds=30)
        (args.output / "build_receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        assert "weight_f64_scale_buffer" in receipt["exports"]
        result.update(status="built_not_executed", scalar_source_sha256=BASE_SHA,
                      adapter_source_sha256=hashlib.sha256(adapter).hexdigest(),
                      combined_source_sha256=hashlib.sha256(source).hexdigest(),
                      core_sha256=core.sha256,
                      artifact_sha256=hashlib.sha256(library.read_bytes()).hexdigest(),
                      object_sha256=hashlib.sha256(image.object_bytes).hexdigest(),
                      backend_sha256=image.implementation_sha256,
                      maximum_buffer_bytes=524288, maximum_words_per_call=65536,
                      borrowed_profile="hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1",
                      explicit_scalar_export_contract=False,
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
