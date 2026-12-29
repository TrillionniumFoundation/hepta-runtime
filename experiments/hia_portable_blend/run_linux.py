# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Opt-in Linux x86-64 execution of five fixed sources via Hepta's public build_core."""
import argparse
from collections import Counter
import ctypes
from hashlib import sha256
import json
import platform
from pathlib import Path
import runpy
import sys
import tempfile


STAGES = "9c4762194d503491cf6cd7b8fd28f9037697796585e3144d57ff9f586816f7d6"
TARGET = "x86_64-unknown-linux-gnu"
U8, U32, U64 = ctypes.c_uint8, ctypes.c_uint32, ctypes.c_uint64
ABI = {
    "blend": ("gray_num", [U32]*5, U32),
    "opaque": ("gray_num", [U32]*5, U32),
    "gray8": ("gray8", [U32], U8),
    "gray_word": ("gray_word", [U64]*4, U64),
    "gray_sat": ("gray_sat", [U8]*2, U8),
}


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def load_fixed(directory, review):
    from hepta.hia_core_api import build_core
    cores = {**review.base.cores, **review.cores}
    inventory = {**review.base.targets[TARGET]["objects"], **review.objects[TARGET]["objects"]}
    need(cores.keys() == inventory.keys() == ABI.keys(), "fixed manifest")
    checked = review.api["checked"]
    functions, files, receipts = {}, {}, {}
    calls = Counter()

    def bind(key, name, args, result, library):
        function = getattr(library, name)
        function.argtypes = args
        function.restype = result

        def invoke(*values):
            need(len(values) == len(args) and all(type(v) is int and 0 <= v < 1 << (8*ctypes.sizeof(t))
                 for v, t in zip(values, args, strict=True)), "argument width")
            if key in ("blend", "opaque", "gray_word"):
                need(max(values) <= 255, "byte source")
            if key == "opaque":
                need(values[4] == 255, "opaque condition")
            if key == "gray_sat":
                need(values[1] in (0, 1), "flag")
            answer = function(*values)
            calls[key] += 1
            return answer

        return invoke

    for key, (name, args, result) in ABI.items():
        path = directory / (key + ".so")
        core = cores[key]
        obj = inventory[key]
        report = build_core(core.canonical_bytes, path, target=TARGET, backend="native",
                            kind="shared", linker="ld")
        need(report["ok"] and report["kind"] == "shared" and report["target"] == TARGET and
             report["exports"] == [name] and report["toolchain"]["mode"] == "gnu-ld" and
             report["claims"]["direct_machine_code"] and not report["claims"]["fallback_used"] and
             report["core_sha256"] == core.sha256 == obj["core_sha256"] and
             report["object_sha256"] == obj["object_sha256"] and
             report["machine_text_sha256"] == obj["text_sha256"], "build receipt")
        files[path] = report["artifact_sha256"]
        checked(path, files[path])
        library = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
        functions[key] = bind(key, name, args, result, library)
        receipts[key] = dict(export=name, core_sha256=core.sha256, text_sha256=obj["text_sha256"],
                             object_sha256=obj["object_sha256"], shared_sha256=files[path],
                             linker_sha256=report["toolchain"]["sha256"],
                             implementation_sha256=report["implementation_sha256"])
    return functions, receipts, files, calls


def extended(parts, review, functions):
    trace = bytearray()
    denominator = parts["D"]

    def verify(n):
        packet, result = parts["finish"](n, functions["gray_word"], functions["gray_sat"])
        direct = functions["gray8"](n)
        need(result == direct == review.api["finish"](n), "native byte result")
        octets = packet.to_bytes(8, "little")
        quotient, remainder = divmod(n, 2**24)
        expected = (remainder + 32640)//denominator
        need(octets[5] == expected % 256 and octets[7] == int(quotient != 0 or expected >= 256),
             "native packet fields")
        trace.append(result)

    # All foreground opacity and background gray byte pairs. The RGB
    # channels vary deterministically, without using image files.
    for alpha in range(256):
        for background in range(256):
            pixel = [(3*alpha+29*background) % 256, (alpha+3*background) % 256,
                     (77*alpha+31*background) % 256, background, alpha]
            value = functions["blend"](*pixel)
            need(value == review.api["reference"](pixel), "native blend")
            if alpha == 255:
                need(functions["opaque"](*pixel) == value, "native specialization")
            verify(value)
    # One concrete u32 for every high byte and achievable rounded low quotient.
    for high in range(256):
        for q in range(258):
            low = max(0, denominator*q-32640)
            verify(high*2**24 + low)
    pin = sha256(trace).hexdigest()
    need(pin == "7df9369809418b2e1848fef94f8bfcd527ca63dc9718caa5f2a9f04cabc05f80", "extended trace")
    return dict(alpha_background_pairs=65536, representative_numerators=66048,
                bytes=len(trace), sha256=pin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    args = parser.parse_args()
    need(platform.system() == "Linux" and platform.machine() == "x86_64" and
         sys.byteorder == "little" and ctypes.sizeof(ctypes.c_long) == 8, "Linux x86-64 only")
    stages = Path(__file__).resolve().with_name("stages.py")
    need(not stages.is_symlink() and sha256(stages.read_bytes()).hexdigest() == STAGES, "stage driver")
    parts = runpy.run_path(str(stages))
    review = parts["Stages"](args.hepta.resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="hia-gray-") as temporary:
        directory = Path(temporary).resolve(strict=True)
        functions, receipts, files, calls = load_fixed(directory, review)
        summary, _ = parts["compare_stages"](review.api, functions)
        domain = parts["domain"](functions["gray_sat"], review.identity)
        more = extended(parts, review, functions)
        need(calls == dict(blend=65664, opaque=384, gray8=133126, gray_word=133126, gray_sat=133638),
             "native invocation counts")
        for file, pin in files.items():
            review.api["checked"](file, pin)
    return dict(schema="hepta.runtime.gray-native-replay.v1", target=TARGET, receipts=receipts,
                manifest_sha256=review.manifest, abi=parts["ABI"], stage_driver_sha256=STAGES,
                replay=summary, domain=domain, extended=more, calls=dict(calls),
                native_calls=sum(calls.values()), native_execution=True,
                deployment_authorized=False, speedup_measured=False, linked_image_proved=False,
                all_u32_executed_natively=False, other_targets_executed=False)


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True, indent=2))
