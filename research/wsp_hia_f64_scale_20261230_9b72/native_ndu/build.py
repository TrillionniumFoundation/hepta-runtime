"""Build the read-only fixed-law NDU order kernel without executing it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

ENTRY_SHA = "6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c"
BACKEND_SHA = "b657c65daaf6932af8847853e0952514b5ea973421d827917ef54504b2f52e98"


def save(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    signal.alarm(120)
    sys.dont_write_bytecode = True
    here = Path(__file__).resolve().parent
    args.output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    result = {"schema": "hepta.ndu-y128-order.build.v1", "status": "FAILED_RETAINED", "native_calls": 0,
              "model_calls": 0, "production_adoptions": 0}
    try:
        source = (here / "ndu_y128_order.hepta").read_bytes()
        save(args.output / "ndu_y128_order.hepta", source)
        compiler = args.compiler.resolve(strict=True)
        assert hashlib.sha256((compiler / "hepta/hia_program_native.py").read_bytes()).hexdigest() == ENTRY_SHA
        sys.path.insert(0, str(compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        core = assemble_program(source)
        save(args.output / "core.json", encoded(core.as_dict()))
        image = emit_program_machine(core, foreign_buffer_exports=(("ndu_y128_order", 1024),))
        assert image.implementation_sha256 == BACKEND_SHA
        save(args.output / "ndu_y128_order.o", image.object_bytes)
        library = args.output / "ndu_y128_order.so"
        receipt = compile_program_machine(image, program=core, output=library, linker="ld", timeout_seconds=30)
        save(args.output / "build_receipt.json", encoded(receipt))
        assert receipt["exports"] == ["ndu_y128_order"]
        result.update(status="BUILT_NOT_EXECUTED", source_sha256=hashlib.sha256(source).hexdigest(),
                      core_sha256=core.sha256, artifact_sha256=hashlib.sha256(library.read_bytes()).hexdigest(),
                      object_sha256=hashlib.sha256(image.object_bytes).hexdigest(),
                      backend_sha256=image.implementation_sha256, compiler_entry_sha256=ENTRY_SHA,
                      exports=receipt["exports"], maximum_buffer_bytes=1024,
                      borrowed_profile=receipt["profile"], all_input_machine_proof=False)
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        result["wall_seconds"] = time.monotonic() - started
        save(args.output / "BUILD_RESULT.json", encoded(result))
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
