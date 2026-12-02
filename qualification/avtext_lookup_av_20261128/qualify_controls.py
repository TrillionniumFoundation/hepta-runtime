"""Fixed pre-forward scalar, digest and parser controls for the Rust binary."""
import os
for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[key] = "1"
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import time

import numpy as np
from scipy.special import erf

ROOT = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write_once(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"path": str(path.relative_to(ROOT)), "bytes": len(raw), "sha256": sha(raw)}


def call(binary, args):
    started = time.monotonic()
    child = subprocess.run([str(binary), *map(str, args)], capture_output=True, check=False, timeout=20)
    return {"exit_code": child.returncode, "stdout": child.stdout.decode(), "stderr": child.stderr.decode(),
            "wall_seconds": time.monotonic() - started}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--protocol-sha256", required=True)
    args = parser.parse_args()
    raw_protocol = (ROOT / "CONTROL_PROTOCOL_V1.json").read_bytes()
    require(sha(raw_protocol) == args.protocol_sha256, "control protocol changed")
    protocol = json.loads(raw_protocol)
    require(protocol["status"] == "SEALED_SCALAR_AND_PROFILE_ONLY", "not sealed")
    require(sha(Path(__file__).read_bytes()) == protocol["control_source_sha256"], "control source changed")
    binary = ROOT / protocol["binary"]["path"]
    require(sha(binary.read_bytes()) == protocol["binary"]["sha256"], "actual binary changed")
    directory = ROOT / "private/controls_v1"
    directory.mkdir(mode=0o700, exist_ok=False)
    start = time.monotonic()
    result = {"schema": "hepta.avtext.rust.preforward-controls.v1", "status": "INCOMPLETE",
              "protocol_sha256": args.protocol_sha256, "created_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
              "binary": protocol["binary"], "hashlib_controls": [], "parser_controls": [],
              "model_forwards": 0, "fits": 0, "reference_backend": {"numpy": np.__version__, "erf": "SciPy float32"}}
    try:
        for length in protocol["digest_lengths"]:
            body = bytes((i * 73 + i // 7 + 19) & 255 for i in range(length))
            path = directory / f"digest_{length}.bin"
            write_once(path, body)
            observed = call(binary, ["digest", path])
            require(observed["exit_code"] == 0 and observed["stdout"].strip() == sha(body), "independent hashlib mismatch")
            result["hashlib_controls"].append({"length": length, "sha256": sha(body), **observed})
        values = list(np.arange(-32768, 32769, dtype=np.float32) / np.float32(2048))
        for threshold in [0.0, 2**-28, 0.84375, 1.25, 1/0.35, 6.0]:
            x = np.float32(threshold)
            for y in [np.nextafter(x, np.float32(-np.inf)), x, np.nextafter(x, np.float32(np.inf))]:
                values.extend([y, -y])
        values.extend([np.float32(1e20), np.float32(-1e20)])
        x = np.array(values, dtype="<f4")
        input_path, output_path = directory / "SCALAR_INPUT.bin", directory / "SCALAR_OUTPUT.bin"
        input_pin = write_once(input_path, x.tobytes())
        observed = call(binary, ["math", input_path, input_pin["sha256"], output_path])
        require(observed["exit_code"] == 0, "native scalar evaluator failed")
        raw = output_path.read_bytes()
        require(len(raw) == len(x) * 4 * 4, "scalar output shape")
        actual = np.frombuffer(raw, dtype="<f4").reshape(-1, 4)
        t = np.tanh(x)
        expected = np.stack((erf(x), (np.float32(.5)*x)*(np.float32(1)+erf(x*np.float32(2**-.5))),
                             t, np.log1p(np.float32(.3)*t)), axis=1)
        require(np.isfinite(actual).all() and np.isfinite(expected).all(), "nonfinite scalar control")
        errors = np.abs(actual.astype(np.float64) - expected.astype(np.float64)).max(axis=0)
        names = ["erf", "gelu_exact_erf_formula", "tanh", "log1p_of_point3_tanh"]
        result["scalar_controls"] = {"rows": len(x), "input": input_pin, "native": observed,
                                     "output_sha256": sha(raw), "errors": dict(zip(names, map(float, errors))),
                                     "bounds": protocol["scalar_max_abs_bounds"],
                                     "interpretation": "Finite-grid/backend qualification; not a global correctly-rounded proof."}
        require(all(error <= protocol["scalar_max_abs_bounds"][name] for error, name in zip(errors, names)), "fixed scalar bound failed")
        packet_path = ROOT / "private/PARENT_PACKET.bin"
        packet = packet_path.read_bytes()
        require(sha(packet) == protocol["packet_sha256"], "actual parent packet changed")
        unused = directory / "MUST_NOT_BE_CREATED.bin"
        valid = call(binary, ["validate", packet_path, sha(packet), unused])
        require(valid["exit_code"] == 0 and json.loads(valid["stdout"])["model_forwards"] == 0, "actual profile-only qualification")
        result["valid_profile"] = valid
        pos = 92
        name_length = struct.unpack_from("<H", packet, pos)[0]
        rank_offset = pos + 2 + name_length
        rank = packet[rank_offset]
        word_count_offset = rank_offset + 1 + rank * 4
        data_offset = word_count_offset + 4
        mutation_specs = [
            ("wrong_magic", 0, b"BADMAGIC", "packet magic"),
            ("wrong_clock", 16, struct.pack("<I", 13), "packet fixed dimensions"),
            ("wrong_tensor_count", 20, struct.pack("<I", 127), "packet fixed dimensions"),
            ("wrong_parent_source", 28, bytes(32), "bound parent or reference identity"),
            ("wrong_evaluator_source", 60, bytes(32), "bound parent or reference identity"),
            ("wrong_first_name", pos + 2, b"X", "tensor name/order"),
            ("wrong_rank", rank_offset, b"\x08", "tensor rank"),
            ("wrong_dimension", rank_offset + 1, struct.pack("<I", 999), "tensor dimension"),
            ("wrong_word_count", word_count_offset, struct.pack("<I", 999), "tensor word count"),
            ("nonfinite_tensor", data_offset, struct.pack("<I", 0x7fc00000), "fixed tensor schema or finite words"),
            ("changed_finite_parent_word", data_offset, struct.pack("<f", 123.5), "actual126 parent tensor words"),
            ("wrong_original_token", len(packet) - 2, struct.pack("<H", 2), "fixed cohort identity"),
            ("token_outside_vocabulary", len(packet) - 2, struct.pack("<H", 60), "token vocabulary range"),
        ]
        fixture = directory / "MUTANT_WORKING.bin"
        for name, offset, replacement, error in mutation_specs:
            mutated = bytearray(packet)
            mutated[offset:offset + len(replacement)] = replacement
            fixture.write_bytes(mutated)
            observed = call(binary, ["validate", fixture, sha(mutated), unused])
            require(observed["exit_code"] == 1 and error in observed["stderr"] and not unused.exists(), "typed parser control failed: " + name)
            result["parser_controls"].append({"name": name, "offset": offset, "replacement_hex": replacement.hex(),
                                              "mutated_packet_sha256": sha(mutated), "expected_error": error, **observed})
        for name, mutated, error in [
            ("truncated_body", packet[:-2], "truncated packet"),
            ("trailing_byte", packet + b"\0", "extra packet bytes"),
        ]:
            fixture.write_bytes(mutated)
            observed = call(binary, ["validate", fixture, sha(mutated), unused])
            require(observed["exit_code"] == 1 and error in observed["stderr"] and not unused.exists(), name)
            result["parser_controls"].append({"name": name, "mutated_packet_sha256": sha(mutated), "expected_error": error, **observed})
        observed = call(binary, ["validate", packet_path, "0" * 64, unused])
        require(observed["exit_code"] == 1 and "SHA mismatch" in observed["stderr"] and not unused.exists(), "outer SHA gate")
        result["parser_controls"].append({"name": "wrong_outer_sha", **observed})
        result["status"] = "PASS_FIXED_SCALARS_HASHLIB_AND_CLOSED_PROFILE"
    except BaseException as error:
        result["status"] = "FAIL"
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        result["wall_seconds"] = time.monotonic() - start
        receipt = write_once(directory / "RESULT.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
        print(json.dumps(receipt))


if __name__ == "__main__":
    main()
