# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact two-leaf byte finishing via explicit ABI wiring. No target execution."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
DRIVER = "b397992db8042dd6cb8200babea5ad9a7b1b9824780c3870f42e974a9a895def"
SOURCES = {
    "gray_word.hepta": [
        "9bb9fa780ab9ce83fa5d89aeef1d220fe6829520d9831352ae521a5bf211b709",
        "1e803368d91d4f1aae0bce937e1a2827fc4af4189786c0c68a3ae418fae5217d"
    ],
    "gray_sat.hepta": [
        "d383f5331f6cc5451a3894eb95d0632f532aed622b78c6797b19027309e8aaea",
        "7cbe261a373cb628e375759850a6807059269ba35962f73f78e9791756c15bbc"
    ]
}
D = 65280
HALF = D // 2
M = 16843010
S = 1 << 40
UNIT = 1 << 48
SPAN = 1 << 24
ABI = dict(numerator="u32", order="little", input_indices=[0, 1, 2, 3],
           widened="u64", packet="u64", packet_indices=[5, 7], result="u8")
QUERY = "hepta.runtime.gray-wired-batch.v1"


def need(condition, why):
    if not condition:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def affine(core):
    """Prove the packet identity without assuming modular overflow is harmless."""
    fn, = core.as_dict()["functions"]
    block, = fn["blocks"]
    need(fn["name"] == "gray_word" and fn["returns"] == ["u64"] and not fn["effects"] and
         fn["params"] == block["params"] == [dict(name="b"+str(i), type="u64") for i in range(4)],
         "word signature")
    # An exact affine form in the four byte values, then a constant.
    env = {"b"+str(i): tuple(int(j == i) for j in range(5)) for i in range(4)}
    peak = 0
    for op in block["ops"]:
        out, = op["out"]
        need(out["type"] == "u64", "word width")
        if op["op"] == "const":
            form = (0, 0, 0, 0, op["attrs"]["value"])
        else:
            a, b = [env[key] for key in op["args"]]
            if op["op"] == "int.add.wrap":
                form = tuple(x+y for x, y in zip(a, b, strict=True))
            else:
                need(op["op"] == "int.mul.wrap" and not any(b[:4]), "non-affine instruction")
                form = tuple(x*b[-1] for x in a)
        maximum = sum(form[:4])*255 + form[-1]
        need(min(form) >= 0 and maximum < 2**64, "word overflow")
        peak = max(peak, maximum)
        env[out["name"]] = form
    name, = block["term"]["values"]
    need(env[name] == (M, M*256, M*65536, UNIT, HALF*M + 255*UNIT), "packet polynomial")
    x_max = SPAN - 1 + HALF
    error = M*D-S
    need(0 <= error and x_max*error < S, "reciprocal error")
    need(x_max*M//S == 257 and 255+255+1 < 512, "possible carries")
    return dict(intermediate_peak=peak, affine_coefficients=list(env[name]),
                scaled_reciprocal_error=error, scaled_error_bound=x_max*error,
                denominator_scale=S, maximum_low_quotient=257)


def emit_all(api, cores):
    from hepta.object_symbols import inspect_object_symbols
    inventory = {}
    for target, backend, fmt, machine, emit in api["routes"]():
        items = {}
        for fn, core in cores.items():
            first = emit(core, target=target)
            second = emit(core, target=target)
            data, text = first.object_bytes, first.text_bytes
            need(first.core_sha256 == core.sha256 and first.target == target and text and text in data
                 and second.object_bytes == data and second.text_bytes == text, "object replay")
            symbols = inspect_object_symbols(data, fmt, machine)
            allowed = {"abort"} if backend in ("native", "aarch64-direct") else set()
            need(symbols["defined"] == frozenset({fn}) and symbols["undefined"] <= allowed,
                 "unexpected import or export")
            items[fn] = dict(core_sha256=core.sha256, object_sha256=digest(data), text_sha256=digest(text),
                             object_bytes=len(data), text_bytes=len(text), imports=sorted(symbols["undefined"]))
        inventory[target] = dict(backend=backend, format=fmt, experimental=backend is None, objects=items)
    need(len(inventory) == 7 and sum(len(x["objects"]) for x in inventory.values()) == 14,
         "stage coverage")
    return inventory


def finish(value, word, sat):
    """Only byte wiring between stages. All arithmetic runs in HIA."""
    need(type(value) is int and 0 <= value < 2**32, "numerator")
    packed = word(*value.to_bytes(4, "little"))
    octets = packed.to_bytes(8, "little")
    need(octets[7] in (0, 1), "carry")
    return packed, sat(octets[5], octets[7])


def boundaries():
    half_steps = {i*D + HALF + delta for i in range(257) for delta in (-1, 0, 1)}
    edges = {0, 1, 255*D, 255*D+1, SPAN-1, SPAN, 2**32-1}
    return sorted(half_steps | edges | {i*SPAN for i in range(256)} |
                  {i*SPAN + SPAN-1 for i in range(256)})


def batches():
    from itertools import product
    cases = [list(channels) + [alpha] for channels in product((0, 255), repeat=4)
             for alpha in (0, 1, 127, 128, 254, 255)]
    state = 2026
    for _ in range(32):
        row = []
        for _ in range(5):
            state = (1664525*state+1013904223) & 0xffffffff
            row.append(state >> 24)
        cases.append(row)
    return cases, [v[:4] + [255] for v in cases]


def domain(sat, identity):
    # Exhaust low inputs independently of the high byte. The high term
    # starts at bit 48 and cannot affect the low byte of the quotient.
    distribution = [0]*258
    for low in range(SPAN):
        rounded = low + HALF
        quotient = rounded*M >> 40
        if quotient != rounded//D:
            raise AssertionError(("low quotient", low))
        distribution[quotient] += 1
    need(min(distribution) > 0 and sum(distribution) == SPAN, "low range")
    table = [[sat(q, flag) for q in range(256)] for flag in (0, 1)]
    need(table == [list(range(256)), [255]*256], "saturation truth table")
    # For each possible low quotient, recombine its low byte with every
    # possible high byte. Its fraction is below bit 40 and cannot change
    # byte 5 or 7, even if both lower components are maximal.
    trace = bytearray()
    for high in range(256):
        for q in range(len(distribution)):
            octets = ((high+255)*UNIT + q*S).to_bytes(8, "little")
            flag = octets[7]
            need(flag == int(high != 0 or q >= 256) and octets[5] == q % 256, "carry decomposition")
            actual = table[flag][octets[5]]
            need(actual == (255 if high else min(q, 255)), "recombination")
            trace.append(actual)
    need(identity(distribution) == "0519b3b7e5fbd3fb18dd802be7617c59e4b363771602dfc45b59329a243523ed" and
         digest(trace) == "713f13a4369d1014661b721591b80ed2b57b35961de0da88fa42f4ba0d50755f", "domain trace")
    return dict(low_inputs=sum(distribution), high_quotient_pairs=len(trace), truth_inputs=512,
                factored_domain=SPAN*256, quotient_histogram_sha256=identity(distribution),
                recombination_sha256=digest(trace))


def compare_stages(api, functions):
    """Replay identical boundary and end-to-end batches on both hosts."""
    trace = bytearray()

    def test(value):
        packet, result = finish(value, functions["gray_word"], functions["gray_sat"])
        direct = functions["gray8"](value)
        need(result == direct == api["finish"](value), "byte stage mismatch")
        need(packet == ((value % SPAN) + HALF)*M + (255 + value//SPAN)*UNIT,
             "full packet mismatch")
        trace.extend(value.to_bytes(4, "little"))
        trace.extend(packet.to_bytes(8, "little"))
        trace.extend([result, direct])
        return result

    inputs = boundaries()
    for value in inputs:
        test(value)
    outcomes = []
    for key, cases in zip(("blend", "opaque"), batches(), strict=True):
        values = []
        for pixel in cases:
            need(key == "blend" or pixel[4] == 255, "specialization guard")
            value = functions[key](*pixel)
            need(value == api["reference"](pixel), "numerator mismatch")
            trace.extend(pixel)
            values.append(test(value))
        outcomes.append(values)
    need(digest(trace) == "7b496dcd1ac27d2d35a3fcdba9be73606761dae83fb1228324e126898bebd18e", "independent replay")
    return dict(inputs=len(inputs), end_to_end_pixels=sum(map(len, outcomes)),
                trace_bytes=len(trace), trace_sha256=digest(trace)), outcomes


class Stages:
    def __init__(self, root):
        file = HERE / "pixels.py"
        need(not file.is_symlink() and digest(file.read_bytes()) == DRIVER, "baseline driver")
        self.api = runpy.run_path(str(file))
        self.base = self.api["Review"](root)
        self.identity, self.wire = self.api["identity"], self.api["wire"]
        from hepta.hia_agent_assembly import assemble_program, render_assembly
        self.cores = {}
        for name, (source_pin, core_pin) in SOURCES.items():
            raw = self.api["checked"](HERE / name, source_pin)
            core = assemble_program(raw)
            need(core.sha256 == core_pin and
                 assemble_program(render_assembly(core)).canonical_bytes == core.canonical_bytes,
                 "stage identity")
            self.cores[Path(name).stem] = core
        self.objects = emit_all(self.api, self.cores)
        need(set(self.objects) == set(self.base.targets), "target drift")
        self.catalog = dict(schema="hepta.runtime.gray-stages.v1", abi=ABI, sources=SOURCES,
                            base_manifest_sha256=self.base.manifest, driver_sha256=DRIVER,
                            arithmetic=affine(self.cores["gray_word"]), targets=self.objects,
                            original_finish_targets=self.base.byte_targets(), policy=self.api["POLICY"])
        self.manifest = self.identity(self.catalog)

    def word(self, *args):
        return self.base.run(self.cores["gray_word"], "gray_word", args)["result"]

    def sat(self, *args):
        return self.base.run(self.cores["gray_sat"], "gray_sat", args)["result"]

    def example(self, batch):
        return dict(self.base.example(batch, goal="gray8"), schema=QUERY, manifest_sha256=self.manifest)

    def describe(self):
        base = self.base.describe()
        return dict(catalog=self.catalog, manifest_sha256=self.manifest, base=base["catalog"],
                    examples={k: self.example(base["examples"][k]["pixels"]) for k in ("opaque", "mixed")})

    def plan(self, request):
        need(type(request) is dict and request.get("schema") == QUERY and
             request.get("manifest_sha256") == self.manifest and request.get("goal") == "gray8",
             "explicit staged request")
        original = dict(request, schema=self.api["QUERY"], manifest_sha256=self.base.manifest)
        direct = self.base.plan(original)
        numerator = self.base.plan(dict(original, goal="numerator"))
        stages, pixels = {}, []
        for target, objects in numerator["artifacts"].items():
            parts = self.objects[target]["objects"]
            stages[target] = dict(objects, **{key: item["object_sha256"] for key, item in parts.items()})
        for value in numerator["values"]:
            _, result = finish(value, self.word, self.sat)
            need(result == self.api["finish"](value), "incorrect finish")
            pixels.append(result)
        need(len(pixels) == len(request["pixels"]) and len(stages) == len(request["targets"]),
             "partial result")
        if direct["status"] != "retain":
            need(direct["values"] == pixels, "single-stage disagreement")
        report = dict(schema="hepta.runtime.gray-stages-review.v1", manifest_sha256=self.manifest,
                      request_sha256=self.identity(dict(request, targets=sorted(request["targets"]))),
                      original_single_finish_status=direct["status"],
                      original_unsupported=direct["unsupported_targets"],
                      numerator_report_sha256=numerator["report_sha256"], abi=ABI, artifacts=stages,
                      proposed=numerator["proposed"], status=numerator["status"],
                      reason=numerator["reason"], values=pixels, policy=self.api["POLICY"])
        report["report_sha256"] = self.identity(report)
        return report

    def recheck(self, pair):
        need(type(pair) is dict and set(pair) == {"request", "report"}, "replay pair")
        report = self.plan(pair["request"])
        need(self.wire(report) == self.wire(pair["report"]), "changed replay")
        return dict(status="rechecked", report_sha256=report["report_sha256"], policy=self.api["POLICY"])

    def trial(self):
        functions = {k: (lambda *args, name=k: self.base.execute(name, list(args)))
                     for k in self.base.cores}
        functions.update(gray_word=self.word, gray_sat=self.sat)
        summary, expected = compare_stages(self.api, functions)
        requests = [self.example(batch) for batch in batches()]
        reports = [self.plan(req) for req in requests]
        for report, pixels, chosen in zip(reports, expected, ("blend", "opaque"), strict=True):
            need(report["values"] == pixels and report["proposed"] == chosen and
                 report["original_single_finish_status"] == "retain" and
                 len(report["original_unsupported"]) == 5 and len(report["artifacts"]) == 7,
                 "scope or result")
        linux = self.plan(dict(requests[0], targets=self.base.byte_targets()))
        need(linux["values"] == expected[0] and not linux["original_unsupported"], "Linux agreement")
        pair = dict(request=requests[1], report=reports[1])
        need(self.recheck(pair)["status"] == "rechecked", "replay")
        forged = json.loads(self.wire(pair))
        forged["report"]["abi"]["packet_indices"] = [6, 7]
        del forged["report"]["report_sha256"]
        forged["report"]["report_sha256"] = self.identity(forged["report"])
        try:
            self.recheck(forged)
        except ValueError as error:
            need(str(error) == "changed replay", "unexpected error")
        else:
            raise AssertionError("accepted different wiring")
        return dict(schema="hepta.runtime.gray-stages-trial.v1", catalog=self.catalog,
                    manifest_sha256=self.manifest, domain=domain(self.sat, self.identity),
                    interpreter=summary, original_finish_refusals=reports[0]["original_unsupported"],
                    changed_wiring_rejected=True, new_objects_repeated=14,
                    decisions=[{k: r[k] for k in ("proposed", "status", "report_sha256")} for r in reports],
                    policy=self.api["POLICY"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("describe", "plan", "recheck", "trial"))
    parser.add_argument("--hepta", required=True, type=Path)
    args = parser.parse_args()
    review = Stages(args.hepta.resolve(strict=True))
    if args.action in ("describe", "trial"):
        return getattr(review, args.action)()
    data = sys.stdin.buffer.read(65537)
    need(0 < len(data) <= 65536, "size")
    request = json.loads(data.decode("utf-8"), object_pairs_hook=review.api["unique"])
    return getattr(review, args.action)(request)


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True, separators=(",", ":")))
    except (ValueError, OSError, KeyError, TypeError, OverflowError, RecursionError):
        if "trial" in sys.argv:
            raise
        print('{"status":"rejected"}')
        raise SystemExit(2)
