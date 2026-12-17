"""Build and execute the new e-process arithmetic through the real HIA backend.

All observations here are synthetic arithmetic fixtures. Differential random
cases test implementation parity; they are not statistical validity evidence.
Python orchestrates the direct x86-64 emitter and GNU ld. No self-hosting,
public MCP handler, production deployment or model quality is claimed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import random
import subprocess
import sys
import time
import zipfile

sys.dont_write_bytecode = True

from eprocess_native import NativeKernel
from eprocess_reference import (
    Config, DomainError, INVALID, U64_MAX, initial_code, layout,
    status_code, step_encoded, step_fraction,
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def current_loaded_sources(root):
    result = {}
    for name, module in tuple(sys.modules.items()):
        path = getattr(module, "__file__", None)
        if path and (name == "hepta" or name.startswith("hepta.")):
            path = Path(path).resolve(strict=True)
            result[str(path.relative_to(root))] = digest(path.read_bytes())
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--previous-qualification-zip", type=Path, required=True)
    args = parser.parse_args()
    root = args.hepta.resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    own_root = Path(__file__).parent.resolve()
    started = time.monotonic()
    sys.path.insert(0, str(root))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine

    previous_raw = args.previous_qualification_zip.read_bytes()
    with zipfile.ZipFile(args.previous_qualification_zip) as archive:
        names = [n for n in archive.namelist() if n.endswith("native-release/qualification.json")]
        if len(names) != 1:
            raise RuntimeError("ambiguous previous compiler qualification")
        previous_bytes = archive.read(names[0])
        previous = json.loads(previous_bytes)
    loaded_before = current_loaded_sources(root)
    baseline_loaded = previous["compiler_loaded_sources"]
    if not set(loaded_before).issubset(baseline_loaded):
        raise RuntimeError("initial compiler imports exceed the reviewed source closure")
    if any(loaded_before[name] != baseline_loaded[name] for name in loaded_before):
        raise RuntimeError("initial compiler source hashes differ from previous qualification")
    baseline_on_disk = {name: digest((root / name).read_bytes()) for name in baseline_loaded}
    if baseline_on_disk != baseline_loaded:
        raise RuntimeError("reviewed compiler source closure changed on disk")

    source_path = own_root / "ndu_eprocess.hepta"
    source = source_path.read_bytes()
    checked = assemble_program(source)
    machine = emit_program_machine(checked)
    artifact = output / "ndu_eprocess.so"
    build_receipt = compile_program_machine(
        machine, program=checked, output=artifact, linker="ld", timeout_seconds=30)
    (output / "BUILD_RECEIPT.json").write_text(
        json.dumps(build_receipt, sort_keys=True, indent=2) + "\n")
    artifact_bytes = artifact.read_bytes()
    artifact_sha = digest(artifact_bytes)
    kernel = NativeKernel(artifact, artifact_sha)

    records_path = output / "native_cases.jsonl"
    counts = {"initial": 0, "step": 0, "status": 0}
    expected_invalid = {"initial": 0, "step": 0, "status": 0}
    case_digest = hashlib.sha256()
    record_file = records_path.open("wb")

    def check(kind, args, oracle=None):
        assert all(type(value) is int and 0 <= value <= U64_MAX for value in args)
        reference = {"initial": initial_code, "step": step_encoded, "status": status_code}[kind]
        function = {"initial": kernel.raw_initial, "step": kernel.raw_step, "status": kernel.raw_status}[kind]
        expected = reference(*args)
        if oracle is not None:
            assert expected == oracle
        actual = int(function(*args))
        raw = (json.dumps([kind, list(args), expected, actual], separators=(",", ":")) + "\n").encode()
        record_file.write(raw)
        case_digest.update(raw)
        counts[kind] += 1
        if expected == (2 if kind == "status" else INVALID):
            expected_invalid[kind] += 1
        if actual != expected:
            raise AssertionError("native/reference mismatch: " + raw.decode())
        return actual

    # Exhaustive small-state arithmetic, independently compared with Fraction.
    for bound in range(1, 5):
        for gain in range(bound + 1):
            for precision in range(4):
                for bits in range(1, 5):
                    initial, threshold, cap = layout(bound, gain, precision, bits)
                    check("initial", (bound, gain, precision, bits), initial)
                    for capital in range(cap + 1):
                        check("status", (capital, bound, gain, precision, bits))
                        for q in range(-bound, bound + 1):
                            exact = step_fraction(capital, q, bound, gain, precision, bits)
                            check("step", (capital, bound + q, bound, gain, precision, bits), exact)
    small_counts = dict(counts)

    # All critical numerical edges, including maximal intermediate product.
    for bound in (1, 2, 3, 4095, 4096):
        for gain in sorted({0, 1, bound // 2, bound}):
            for precision, bits in ((0, 1), (0, 49), (1, 48), (24, 25), (48, 1)):
                initial, threshold, cap = layout(bound, gain, precision, bits)
                check("initial", (bound, gain, precision, bits), initial)
                for capital in sorted({0, 1, initial, threshold - 1, threshold, cap}):
                    check("status", (capital, bound, gain, precision, bits))
                    for q in sorted({-bound, -bound + 1, 0, bound - 1, bound}):
                        exact = step_fraction(capital, q, bound, gain, precision, bits)
                        check("step", (capital, bound + q, bound, gain, precision, bits), exact)
                check("status", (cap + 1, bound, gain, precision, bits), 2)
                check("step", (cap + 1, bound, bound, gain, precision, bits), INVALID)
                check("step", (cap, 2 * bound + 1, bound, gain, precision, bits), INVALID)

    # Invalid-domain fields go through native entry points, not just the wrapper.
    invalid_parameters = [
        (0, 0, 0, 1), (4097, 0, 0, 1), (1, 2, 0, 1),
        (1, 0, 0, 0), (1, 0, 0, 50), (1, 0, 50, 1),
        (1, 0, 49, 1), (1, 0, U64_MAX, U64_MAX),
        (U64_MAX, U64_MAX, 0, 1), (4096, 4097, 0, 1),
    ]
    for parameters in invalid_parameters:
        check("initial", parameters, INVALID)
        check("status", (0, *parameters), 2)
        check("step", (0, 0, *parameters), INVALID)
    edges = (0, 1, 2, 49, 50, 4096, 4097, 1 << 49, 1 << 63, U64_MAX)
    for kind, baseline in (("initial", [1, 0, 0, 1]),
                           ("step", [1, 1, 1, 0, 0, 1]),
                           ("status", [1, 1, 0, 0, 1])):
        for position in range(len(baseline)):
            for edge in edges:
                case = list(baseline)
                case[position] = edge
                check(kind, tuple(case))

    rng = random.Random(77015844017)
    for _ in range(10000):
        bound = rng.randint(1, 4096)
        gain = rng.randint(0, bound)
        bits = rng.randint(1, 49)
        precision = rng.randint(0, 49 - bits)
        _, _, cap = layout(bound, gain, precision, bits)
        capital = rng.randrange(cap + 1)
        q = rng.randint(-bound, bound)
        exact = step_fraction(capital, q, bound, gain, precision, bits)
        check("step", (capital, bound + q, bound, gain, precision, bits), exact)
    for _ in range(1000):
        check("step", tuple(rng.getrandbits(64) for _ in range(6)))
        check("initial", tuple(rng.getrandbits(64) for _ in range(4)))
        check("status", tuple(rng.getrandbits(64) for _ in range(5)))

    # Actual strict Python -> native sequence calls, including native cap.
    wrapper_sequences = []
    for config, observations in (
        (Config(1, 0, 12, 6), [1] * 6),
        (Config(1, 0, 12, 6), [1, -1]),
        (Config(2, 1, 0, 1), [2] * 8),
        (Config(4096, 0, 48, 1), [4096]),
    ):
        capital = kernel.initial(config)
        trail = [capital]
        for q in observations:
            capital = kernel.step(capital, q, config)
            trail.append(capital)
        wrapper_sequences.append({"config": list(config.arguments), "q": observations,
                                  "capital": trail, "status": kernel.status(capital, config)})
    assert wrapper_sequences[0]["status"] == 1
    assert wrapper_sequences[1]["capital"][-1] == 0
    assert set(wrapper_sequences[2]["capital"]) == {1}
    assert wrapper_sequences[3]["status"] == 1

    wrapper_rejections = 0
    for capital, q in ((True, 0), (-1, 0), (4, 0), (1, True), (1, -2), (1, 2),
                       (1, 0.0), (1, None), (U64_MAX + 1, 0)):
        try:
            kernel.step(capital, q, Config(1, 0, 0, 1))
        except DomainError:
            wrapper_rejections += 1
        else:
            raise AssertionError("wrapper silently coerced invalid observation")
    try:
        NativeKernel(artifact, "0" * 64)
    except DomainError:
        wrapper_rejections += 1
    else:
        raise AssertionError("wrong artifact hash accepted")
    assert wrapper_rejections == 10
    record_file.close()

    loaded_after = current_loaded_sources(root)
    assert loaded_after == baseline_loaded
    assert all(loaded_after[name] == value for name, value in loaded_before.items())
    assert digest(artifact.read_bytes()) == artifact_sha
    git = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                         capture_output=True, text=True, timeout=5)
    linker = subprocess.run(["ld", "--version"], capture_output=True, text=True, timeout=5)
    own_names = ("eprocess_reference.py", "eprocess_native.py",
                 "ndu_eprocess.hepta", "build_eprocess_native.py")
    result = {
        "schema": "hepta.ndu.paired-mean-eprocess.native-qualification.v1",
        "ok": True, "platform": platform.platform(), "machine": platform.machine(),
        "python_version": platform.python_version(),
        "compiler_git_head_observed": git.stdout.strip(),
        "previous_compiler_head_recorded": previous["compiler_git_head_observed"],
        "loaded_compiler_source_hashes_match_previous": True,
        "compiler_loaded_sources": loaded_after,
        "previous_qualification_zip_sha256": digest(previous_raw),
        "previous_qualification_json_sha256": digest(previous_bytes),
        "linker_version": linker.stdout.splitlines()[0],
        "source_sha256": {name: digest((own_root / name).read_bytes()) for name in own_names},
        "artifact": {"name": artifact.name, "sha256": artifact_sha, "bytes": len(artifact_bytes),
                     "actually_loaded_and_executed": True, "production_executed": False},
        "native_call_counts": counts, "expected_native_invalid_result_counts": expected_invalid,
        "small_exhaustive_counts": small_counts,
        "wrapper_sequences": wrapper_sequences,
        "wrapper_rejections": wrapper_rejections,
        "case_sha256": case_digest.hexdigest(), "case_file": records_path.name,
        "case_bytes": records_path.stat().st_size,
        "build_receipt": build_receipt,
        "wall_seconds": time.monotonic() - started,
        "claims": {"HIA_source_executed_as_native_machine_code": True,
                   "self_hosted_compiler_executed": False, "public_MCP_handler_implemented": False,
                   "statistical_validity_proved_by_random_cases": False,
                   "real_checkpoint_quality_tested": False,
                   "historical_protocol_modified": False,
                   "production_deployed": False},
    }
    (output / "NATIVE_QUALIFICATION.json").write_text(
        json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"ok": True, "native_call_counts": counts,
                      "artifact_sha256": artifact_sha,
                      "wrapper_rejections": wrapper_rejections,
                      "wall_seconds": result["wall_seconds"]}))


if __name__ == "__main__":
    main()

