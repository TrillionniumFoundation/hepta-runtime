"""Recheck the complete previously captured B3-to-ledger compilation relation."""
from live_input_common import decode, digest, pin, require


def policy_relation(policy, core_source, compiler, runner):
    build = decode(policy["build.json"].raw)
    receipt = decode(policy["installed-release-ledger.receipt.json"].raw)
    request = decode(policy["installed-release-ledger.request.json"].raw)
    manifest = decode(policy["manifest.json"].raw)
    image = policy["installed-release-ledger.image.bin"].raw
    source = policy["installed-release-ledger.input.bin"].raw
    output = policy["installed-release-ledger.output.bin"].raw
    require(source == core_source.raw and build["native_compile_receipt"] == receipt
            and build["manifest"] == manifest
            and build["status"] == "NATIVE_CANDIDATE_BUILT", "original ledger source/build relation differs")
    require(receipt["format"] == "flat-x86-64" and receipt["status"] == "returned"
            and type(receipt["abi_status"]) is int and receipt["abi_status"] == 0
            and receipt["artifact_sha256"] == receipt["image_sha256"] == digest(compiler.raw)
            and receipt["source_sha256"] == receipt["input_sha256"] == digest(source)
            and receipt["input_bytes"] == len(source)
            and receipt["produced_sha256"] == digest(image)
            and all(type(receipt[key]) is int and receipt[key] == len(image)
                    for key in ("produced_bytes", "result_u64", "core_u32"))
            and receipt["source_unchanged"] is True
            and receipt["forbidden_compiler_modules_loaded"] == []
            and receipt["runner_sha256"] == digest(runner.raw), "original compilation receipt differs")
    require(len(output) == 1 << 20 and digest(output) == receipt["output_sha256"]
            and output[:len(image)] == image and output[len(image):] == b"\xa5" * ((1 << 20)-len(image)),
            "original complete compile output differs")
    require(request == {"capacity": 1 << 20, "format": "flat-x86-64",
        "image": compiler.path, "image_sha256": digest(compiler.raw),
        "output": policy["installed-release-ledger.output.bin"].path,
        "source": policy["installed-release-ledger.input.bin"].path,
        "source_sha256": digest(source), "workspace_fill": 0, "workspace_size": 1 << 20},
        "original compiler request differs")
    require(manifest == {"compiler_sha256": digest(compiler.raw), "image_bytes": len(image),
        "image_path": "installed-release-ledger.image.bin", "image_sha256": digest(image),
        "schema": "hepta.hia.installed-release-ledger-candidate.v1", "source_sha256": digest(source)},
        "original flat policy manifest differs")
    require(policy["installed-release-ledger.stderr.log"].raw == b"", "original compiler stderr differs")
    stdout = decode(policy["installed-release-ledger.stdout.log"].raw)
    require(all(receipt.get(key) == value for key, value in stdout.items()), "original compiler stdout differs")
    return {"source": pin(source), "image": pin(image), "compiler": pin(compiler.raw),
            "request": pin(policy["installed-release-ledger.request.json"].raw),
            "receipt": pin(policy["installed-release-ledger.receipt.json"].raw),
            "full_output": pin(output), "new_compiler_execution": False}
