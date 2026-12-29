# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline, in-memory cross-build and exact-context review for HIA pixel batches."""
import argparse
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
HEPTA = "a3b05d17d91020620cb13b0b07c62a414d56752e"
FILES = {
    "hepta/hia_agent_assembly.py": "2c7c2a62ec3a118f7118bc586adc6dd53ce38c9a51f7997548a0f887c9b6f2a7",
    "hepta/hia_program.py": "be01d89f00518a23ebd229a6fa906fec9fac00607f4b451b501a37c8b61ede11",
    "hepta/hia_program_runtime.py": "db118314608168799a0d2c1210cec04ba38981a329e8da6cf4debcd07b267aa0",
    "hepta/hia_opcodes.py": "89b65445d62f2b2c1476a8b70bb7dddf432aedba9bc021793c66cdcb5e705a75",
    "hepta/hia_core_api.py": "f607aa142b76ea2ade97893ec30c83a3d2b1cba16f61b4a2d27e39648d158a10",
    "hepta/hia_program_native.py": "fe115d2a21eedb410a16d9f674d4f63320256ef4259cf4ecbc798bfd76f068bc",
    "hepta/hia_program_aarch64_direct.py": "e4283dc9937e15277240e7d3787e9ae4da01de5a1d04f29ba9c2b1e88025d14c",
    "hepta/hia_arm64_scalar.py": "5df2a9028b9657e118225c056be8ba28abf064391d4dfc15efe77da4814df8c4",
    "hepta/hia_android_arm64_scalar.py": "d6509a26e58a873d8397f67613af8fa1d6361ba7634cd46d80033c348bf9cf1b",
    "hepta/hia_ios_arm64_scalar.py": "2fac727290636131c08e9abbce1ae51b6cb106c0a8c5c0dce7fb5682530fd93e",
    "hepta/object_symbols.py": "aff81d724d08ed4a8c3189e3370f75e234daa010ec9e9855aedc1019d55a693f",
    "experiments/hia_scalar_windows/scalar_coff.py": "82607f83194ced7b87916f1785f20d52ac3c0365130610fc1a285ebbaea8cae9"
}
SOURCES = {
    "blend.hepta": [
        "cec898416f5ab5b1245e69b188d559ad8c90db62eb92fa2f318f93474fe8e6ba",
        "35f963153b872327f71c5a7d3e97591d92687f33b837f3ee5fe9313ecda996c6"
    ],
    "opaque.hepta": [
        "0403823ab0a262d5c7811da1d0e4f93dab4280326a5835bb66579b80f3308b8a",
        "c0d406bcc8a870c87f2401a69aa9cf1110802e043f4854e35b25216f4827798e"
    ],
    "gray8.hepta": [
        "e90042bde9ee139248f6617b0eb8d9a5a9a2eb9ed23a1f3929fd6897bfde7e04",
        "596523437d08f8d7ef07d9c98d88515195cef48015c71d6183fe03e5c0265a87"
    ]
}
FIELDS = ["red", "green", "blue", "background", "alpha"]
STEP = 65280
LIMIT = 255 * STEP
QUERY = "hepta.runtime.gray-batch.v1"
POLICY = dict(offline=True, emitted_code_executed=False, active_version_changed=False,
              machine_refinement_proved=False, deployment_authorized=False,
              device_accessed=False, speedup_measured=False, auto_adoption=False)


def need(value, reason):
    if not value:
        raise ValueError(reason)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return sha256(data).hexdigest()


def identity(value):
    return digest(wire(value))


def checked(path, pin):
    need(not path.is_symlink() and path.is_file(), "missing file")
    data = path.read_bytes()
    need(digest(data) == pin, "file changed")
    return data


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "duplicate key")
    return result


def algebra(core):
    """Compute the exact integer polynomial and conservative bounds at every SSA step."""
    fn, = core.as_dict()["functions"]
    block, = fn["blocks"]
    need(fn["name"] == "gray_num" and not fn["effects"] and fn["returns"] == ["u32"]
         and fn["params"] == block["params"] == [dict(name=x, type="u32") for x in FIELDS],
         "signature")
    env = {name: ({(name,): 1}, 0, 255) for name in FIELDS}
    peak = 0
    for op in block["ops"]:
        result, = op["out"]
        need(result["type"] == "u32", "width")
        code = op["op"]
        if code == "const":
            lo = hi = op["attrs"]["value"]
            poly = {(): lo}
        else:
            (lhs, a, b), (rhs, c, d) = [env[name] for name in op["args"]]
            if code == "int.mul.wrap":
                lo, hi, poly = a*c, b*d, {}
                for first, left in lhs.items():
                    for second, right in rhs.items():
                        term = tuple(sorted(first + second))
                        poly[term] = poly.get(term, 0) + left*right
            else:
                need(code in ("int.add.wrap", "int.sub.wrap"), "unexpected arithmetic")
                sign = 1 if code == "int.add.wrap" else -1
                lo, hi = (a+c, b+d) if sign == 1 else (a-d, b-c)
                poly = dict(lhs)
                for term, value in rhs.items():
                    poly[term] = poly.get(term, 0) + sign*value
        need(0 <= lo <= hi < 2**32, "possible wrap")
        peak = max(peak, hi)
        env[result["name"]] = ({term: v for term, v in poly.items() if v}, lo, hi)
    name, = block["term"]["values"]
    return env[name][0], peak


def check_identity(cores):
    general, bound = algebra(cores["blend"])
    opaque, reduced = algebra(cores["opaque"])
    need(general == {("alpha", "red"): 77, ("alpha", "green"): 150, ("alpha", "blue"): 29,
                     ("background",): STEP, ("alpha", "background"): -256}, "blend formula")
    fixed = {}
    for term, value in general.items():
        key = tuple(x for x in term if x != "alpha")
        fixed[key] = fixed.get(key, 0) + value * 255**term.count("alpha")
    need(general != opaque and {k: v for k, v in fixed.items() if v} == opaque, "opaque identity")
    need(77+150+29 == 256 and reduced == LIMIT, "weighted sum")
    return dict(blend_interval_peak=bound, opaque_interval_peak=reduced, exact_max=LIMIT,
                all_intermediates_fit_u32=True, equivalence_condition="alpha == 255",
                all_inputs="five bytes widened to u32", unconditional_equivalence=False)


def routes():
    from hepta.hia_core_api import build_profiles
    from hepta.hia_program_native import emit_program_machine
    from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
    from hepta.hia_arm64_scalar import emit_macos_arm64_scalar_object
    from hepta.hia_android_arm64_scalar import emit_android_arm64_scalar_object
    from hepta.hia_ios_arm64_scalar import (
        emit_ios_arm64_scalar_object, emit_ios_simulator_arm64_scalar_object)
    from experiments.hia_scalar_windows.scalar_coff import TARGET, emit_windows_scalar
    profiles = build_profiles()
    for key, emit, machine in (
        ("native", emit_program_machine, 62),
        ("aarch64-direct", emit_program_aarch64_direct, 183),
        ("android-arm64-scalar-object-hosted", emit_android_arm64_scalar_object, 183),
        ("macos-arm64-scalar-object-hosted", emit_macos_arm64_scalar_object, 0x100000c),
        ("ios-arm64-scalar-object-hosted", emit_ios_arm64_scalar_object, 0x100000c),
        ("ios-simulator-arm64-scalar-object-hosted", emit_ios_simulator_arm64_scalar_object, 0x100000c),
    ):
        row = profiles[key]
        yield row["target"], key, row["format"], machine, emit
    yield TARGET, None, "COFF", 0x8664, emit_windows_scalar


def artifacts(cores):
    from hepta.object_symbols import inspect_object_symbols
    inventory = {}
    for target, backend, fmt, machine, emit in routes():
        need(target not in inventory, "duplicate target")
        objects = {}
        row = dict(backend=backend, experimental=backend is None, format=fmt, objects=objects,
                   gray8_refusal=None)
        for key, program in cores.items():
            if key == "gray8" and backend not in ("native", "aarch64-direct"):
                try:
                    emit(program, target=target)
                except ValueError as error:
                    need("effect-free unsigned register scalar ABI" in str(error), "different refusal")
                    row["gray8_refusal"] = type(error).__name__
                    continue
                raise ValueError("unexpected finishing support")
            image = emit(program, target=target)
            repeated = emit(program, target=target)
            obj, text = image.object_bytes, image.text_bytes
            need(image.core_sha256 == program.sha256 and image.target == target
                 and text and text in obj and repeated.object_bytes == obj and repeated.text_bytes == text,
                 "re-emission or binding")
            symbols = inspect_object_symbols(obj, fmt, machine)
            export = "gray8" if key == "gray8" else "gray_num"
            need(symbols["defined"] == frozenset({export})
                 and symbols["undefined"] <= ({"abort"} if backend in ("native", "aarch64-direct") else set()), "symbol inventory")
            objects[key] = dict(object_bytes=len(obj), text_bytes=len(text), object_sha256=digest(obj),
                                text_sha256=digest(text), core_sha256=program.sha256,
                                export=export, imports=sorted(symbols["undefined"]))
        row["opaque_text_saving"] = objects["blend"]["text_bytes"] - objects["opaque"]["text_bytes"]
        inventory[target] = row
    need(len(inventory) == 7 and sum(len(r["objects"]) for r in inventory.values()) == 16,
         "expected 7+7+2 objects")
    return inventory


def reference(values):
    red, green, blue, background, alpha = values
    # Independent affine form. The result is a convex blend on the byte domain.
    base = background * 256
    return base*255 + alpha * (77*red + 150*green + 29*blue - base)


def finish(value):
    q, r = divmod(value, STEP)
    return min(255, q + int(2*r >= STEP))


class Review:
    def __init__(self, root):
        need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "run -IB")
        need(not any(k.startswith("HEPTA_") for k in os.environ), "clean environment")
        for file, pin in FILES.items():
            checked(root / file, pin)
        sys.path.insert(0, str(root))
        from hepta.hia_agent_assembly import assemble_program, render_assembly
        from hepta.hia_program_runtime import execute_program
        self.run = execute_program
        self.cores = {}
        for name, (raw_sha, core_sha) in SOURCES.items():
            core = assemble_program(checked(HERE / name, raw_sha))
            normalized = assemble_program(render_assembly(core))
            need(core.sha256 == core_sha and normalized.canonical_bytes == core.canonical_bytes,
                 "source or v1 round trip")
            self.cores[Path(name).stem] = core
        proof = check_identity(self.cores)
        self.targets = artifacts(self.cores)
        self.catalog = dict(schema="hepta.runtime.gray-catalog.v1", hepta_snapshot=HEPTA,
                            inputs_sha256=identity(FILES), parameters=FIELDS,
                            sources=SOURCES, targets=self.targets, arithmetic=proof,
                            policy=POLICY, denominator=STEP)
        self.manifest = identity(self.catalog)

    def execute(self, name, values):
        fn = "gray8" if name == "gray8" else "gray_num"
        return self.run(self.cores[name], fn, values)["result"]

    def example(self, pixels, *, goal="numerator", review=True, targets=None):
        return dict(schema=QUERY, manifest_sha256=self.manifest, pixels=pixels, goal=goal,
                    review_opaque=review, targets=sorted(self.targets if targets is None else targets))

    def describe(self):
        pixels = [[255, 0, 0, 8, 255], [32, 64, 128, 255, 255]]
        return dict(catalog=self.catalog, manifest_sha256=self.manifest,
                    examples=dict(opaque=self.example(pixels),
                                  mixed=self.example(pixels + [[0, 0, 0, 255, 254]]),
                                  byte=self.example(pixels, goal="gray8", targets=self.byte_targets())))

    def byte_targets(self):
        return sorted(t for t, row in self.targets.items() if "gray8" in row["objects"])

    def plan(self, query):
        need(type(query) is dict and set(query) == {"schema", "manifest_sha256", "pixels", "goal",
                                                    "review_opaque", "targets"}, "fields")
        need(query["schema"] == QUERY and query["manifest_sha256"] == self.manifest, "manifest")
        pixels, goal, review, targets = (query[k] for k in ("pixels", "goal", "review_opaque", "targets"))
        need(goal in ("numerator", "gray8") and type(review) is bool, "policy")
        need(type(pixels) is list and 1 <= len(pixels) <= 128 and
             all(type(p) is list and len(p) == 5 and
                 all(type(c) is int and 0 <= c <= 255 for c in p) for p in pixels), "byte pixels")
        need(type(targets) is list and 1 <= len(targets) <= 7 and
             all(type(t) is str and t in self.targets for t in targets) and
             len(set(targets)) == len(targets), "target set")
        targets = sorted(targets)
        missing = [t for t in targets if goal == "gray8" and t not in self.byte_targets()]
        savings = {t: self.targets[t]["opaque_text_saving"] for t in targets}
        opaque = all(p[-1] == 255 for p in pixels)
        result = dict(schema="hepta.runtime.gray-review.v1", manifest_sha256=self.manifest,
                      request_sha256=identity(dict(query, targets=targets)), pixels_sha256=identity(pixels),
                      goal=goal, all_opaque=opaque, unsupported_targets=missing,
                      candidate_text_saving=savings, artifacts={}, values=[], policy=POLICY)
        if missing:
            result.update(status="retain", reason="incomplete_target_set", proposed=None)
        else:
            if not review:
                reason = "review_disabled"
            elif not opaque:
                reason = "mixed_alpha"
            elif min(savings.values()) <= 0:
                reason = "no_unanimous_text_reduction"
            else:
                reason = "all_opaque_and_smaller"
            key = "opaque" if reason == "all_opaque_and_smaller" else "blend"
            result.update(status="review" if key == "opaque" else "baseline", reason=reason, proposed=key)
            stages = [key] + (["gray8"] if goal == "gray8" else [])
            for t in targets:
                result["artifacts"][t] = {stage: self.targets[t]["objects"][stage]["object_sha256"]
                                          for stage in stages}
            for pixel in pixels:
                value = self.execute("blend", pixel)
                need(value == reference(pixel) and 0 <= value <= LIMIT, "blend mismatch")
                if key == "opaque":
                    need(self.execute(key, pixel) == value, "specialization mismatch")
                if goal == "gray8":
                    byte = self.execute("gray8", [value])
                    need(byte == finish(value), "quantization mismatch")
                    value = byte
                result["values"].append(value)
        result["report_sha256"] = identity(result)
        return result

    def recheck(self, pair):
        need(type(pair) is dict and set(pair) == {"request", "report"}, "recheck shape")
        result = self.plan(pair["request"])
        need(wire(pair["report"]) == wire(result), "stale or altered report")
        return dict(status="rechecked", report_sha256=result["report_sha256"], policy=POLICY)

    def trial(self):
        cases = [list(channels) + [alpha] for channels in product((0, 255), repeat=4)
                 for alpha in (0, 1, 127, 128, 254, 255)]
        state = 2026
        for _ in range(32):
            row = []
            for _ in range(5):
                state = (1664525*state+1013904223) & 0xffffffff
                row.append(state >> 24)
            cases.append(row)
        opaque = [p[:4] + [255] for p in cases]
        linux = self.byte_targets()
        need(linux == ["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"], "finish scope")
        queries = {
            "general": self.example(cases),
            "opaque": self.example(opaque),
            "unchanged": self.example(opaque, review=False),
            "full_byte": self.example(cases, goal="gray8", targets=linux),
            "opaque_byte": self.example(opaque, goal="gray8", targets=linux),
            "incomplete": self.example(cases, goal="gray8"),
        }
        reports = {k: self.plan(v) for k, v in queries.items()}
        need([r["status"] for r in reports.values()] ==
             ["baseline", "review", "baseline", "baseline", "review", "retain"], "review outcomes")
        need(reports["opaque"]["values"] == reports["unchanged"]["values"], "opaque regression")
        held = reports["incomplete"]
        need(len(held["unsupported_targets"]) == 5 and not held["values"] and not held["artifacts"],
             "partial admission")
        special = queries["opaque"]
        need(self.recheck(dict(request=special, report=reports["opaque"]))["status"] == "rechecked",
             "replay")
        # Change only one alpha byte while retaining all other channels.
        changed = json.loads(wire(special))
        changed["pixels"][-1][-1] = 254
        need(self.plan(changed)["proposed"] == "blend", "last pixel controls eligibility")
        witness = [0, 0, 0, 255, 0]
        bad = [self.execute(name, witness) for name in ("blend", "opaque")]
        need(bad == [LIMIT, 0], "missing counterexample")
        boundaries = sorted({0, LIMIT, LIMIT+1, 2**32-1} |
                            {i*STEP + STEP//2 + delta for i in range(255) for delta in (-1, 0, 1)})
        rounded = [self.execute("gray8", [v]) for v in boundaries]
        need(rounded == list(map(finish, boundaries)), "half-step or saturation")
        trace = identity([cases, reports["general"]["values"], reports["opaque"]["values"],
                          reports["full_byte"]["values"], reports["opaque_byte"]["values"],
                          boundaries, rounded])
        need(trace == "10871001c4a78fe0b2131b57f911e016e05ed8ac4f4114cac15686cd74085952", "independent arithmetic trace")
        refused = []

        def reject(name, fn, *args):
            try:
                fn(*args)
            except ValueError:
                refused.append(name)
                return
            raise AssertionError(name)

        for tag, value in (("negative", -1), ("overflow", 256), ("boolean", True), ("fraction", 1.0)):
            reject(tag, self.plan, dict(special, pixels=[[0, 0, 0, 0, value]]))
        reject("empty", self.plan, dict(special, pixels=[]))
        reject("unknown", self.plan, dict(special, targets=["unsupported"]))
        reject("duplicate", self.plan, dict(special, targets=linux*2))
        reject("manifest", self.plan, dict(special, manifest_sha256="0"*64))
        reject("publish", self.plan, dict(special, publish=True))
        reject("stale_batch", self.recheck, dict(request=changed, report=reports["opaque"]))
        altered = json.loads(wire(reports["opaque"]))
        altered["values"][0] += 1
        del altered["report_sha256"]
        altered["report_sha256"] = identity(altered)
        reject("rehashed_result", self.recheck, dict(request=special, report=altered))
        return dict(schema="hepta.runtime.gray-trial.v1", catalog=self.catalog,
                    manifest_sha256=self.manifest, inputs=len(cases), opaque_inputs=len(opaque),
                    boundary_inputs=len(boundaries), arithmetic_trace_sha256=trace,
                    counterexample=dict(pixel=witness, blend=bad[0], opaque=bad[1]),
                    outcomes={k: dict(status=r["status"], reason=r["reason"],
                                      report_sha256=r["report_sha256"]) for k, r in reports.items()},
                    refused=refused, repeated_objects=16, policy=POLICY)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("describe", "plan", "recheck", "trial"))
    parser.add_argument("--hepta", required=True, type=Path)
    args = parser.parse_args()
    reviewer = Review(args.hepta.resolve(strict=True))
    if args.action in ("trial", "describe"):
        return getattr(reviewer, args.action)()
    data = sys.stdin.buffer.read(65537)
    need(0 < len(data) <= 65536, "size")
    request = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    return getattr(reviewer, args.action)(request)


if __name__ == "__main__":
    try:
        print(wire(main()).decode())
    except (ValueError, OSError, TypeError, KeyError, RecursionError, OverflowError):
        if "trial" in sys.argv:
            raise
        print(wire(dict(status="rejected", policy=POLICY)).decode())
        raise SystemExit(2)
