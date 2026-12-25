from fractions import Fraction
import hashlib
import io
import json
import math
from pathlib import Path
import stat
import struct
import zipfile
from parameter_contract import PARENT_BYTES, PARENT_SHA, parameter_info

CONTROL_SHA = "fc02d068aa046214a84e618a3d8d6687f940493ea321ac1d6b63acdfbed89e6d"
MANIFEST_SHA = "346a8ea6b4c3bad3c1a04b090e6f71eb00c1e0b0931aadace478f23aceb4e900"
REVIEW_PINS = {
    "ray": ("RAY_AGGREGATE.public.json", "b2eb06f7d1da82289733632850fd6cbcf381c2afc1d93a23c6f6b6325d8ddb8c", "RAY_REVIEW_PINS.json", "e05a12b0ea955a5c40d020a8978d03af2a07f378aad6d69a1e8b13b1238d5795", 156, 26),
    "original": ("AGGREGATE.public.json", "035855e6d99cc7c533c06e4e07b0f5cf342e37047c2b46a6e601743ac6b1861e", "REVIEW_PINS.json", "9d6132edf8c85662d3dbc623349a96fc4db923aceb95629b8d9b9620772b7d33", 144, 24)}
LAWS, BASELINES, METRICS = ("learned", "independent"), ("e6", "zero159"), ("mean", "pooled_CVaR95", "calls")
NEGATIVES = ("teacher_support_direct", "teacher_support_adam")

def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def require(condition, code):
    if not condition:
        raise ValueError(code)

def read(path, expected):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= 1 << 20, "E_RAY_INPUT")
    raw, after = path.read_bytes(), path.lstat()
    require((before.st_ino, before.st_size, before.st_mtime_ns) == (after.st_ino, after.st_size, after.st_mtime_ns), "E_RAY_CHANGED")
    require(pin(raw)["sha256"] == (expected if isinstance(expected, str) else expected["sha256"]), "E_RAY_PIN")
    require(isinstance(expected, str) or len(raw) == expected["bytes"], "E_RAY_SIZE")
    return raw

def comparisons(body, label):
    candidate = body["candidates"][label]
    for law in LAWS:
        for baseline in BASELINES:
            current = candidate["metrics"][law]
            parent = body["baselines"][law][baseline]
            mean_floor = Fraction(current["mean"][0]) - Fraction(parent["mean"][1])
            risk_ceiling = Fraction(current["pooled_CVaR95"][1]) - Fraction(parent["pooled_CVaR95"][0])
            calls_ceiling = Fraction(current["calls"][1]) - Fraction(parent["calls"][0])
            score_floor = mean_floor - risk_ceiling / 4 - calls_ceiling / 100
            yield law, baseline, mean_floor, risk_ceiling, calls_ceiling, score_floor

class FrozenEvidence:
    def __init__(self, options, profile):
        require(pin(wire(profile))["sha256"] == CONTROL_SHA, "E_RAY_PROFILE")
        manifest = json.loads(read(options.rays / "FROZEN_PARAMETERS.private.json", MANIFEST_SHA))
        require(manifest["candidate_count"] == len(manifest["candidates"]) == 10 and manifest["production_adoption"] is False, "E_RAY_MANIFEST")
        reports, reviews, freezes, anchors = {}, {}, {}, {}
        for kind, directory in (("ray", options.evaluation), ("original", options.original_evaluation)):
            name, digest, pins_name, pins_digest, scalars, groups = REVIEW_PINS[kind]
            review = json.loads(read(options.review / name, digest))
            bindings = json.loads(read(options.review / pins_name, pins_digest))
            require(review["completed"] is True and review["all_checks_passed"] is True, "E_RAY_REVIEW_INCOMPLETE")
            require(review["provenance"]["review_anchors"] == bindings, "E_RAY_REVIEW_BINDING")
            require(review["counts"]["exact_metric_hash_matches"] == scalars and review["counts"]["pooled_mass_one_checks"] == groups, "E_RAY_COUNTS")
            require(review["counts"]["worlds"] == 177 and review["counts"]["augmented_states"] == 80425, "E_RAY_POPULATION")
            require(review["scope"]["finite_previously_exposed_development_only"] is True and review["scope"]["production_adoption"] is False, "E_RAY_SCOPE")
            read(options.review / ("verify_ray_pmfs.py" if kind == "ray" else "verify_pmfs.py"), review["provenance"]["reviewer"])
            loaded = {role: json.loads(read(directory / filename, bindings[role])) for role, filename in
                      (("evaluation_result", "RESULT.json"), ("evaluation_intent", "INTENT.json"), ("parameter_freeze", "PARAMETERS_FROZEN.json"), ("action_freeze", "ALL_ACTIONS_FROZEN.json"))}
            reports[kind], freezes[kind], reviews[kind] = loaded["evaluation_result"], loaded["parameter_freeze"], review
            require(reports[kind]["completed"] is True and reports[kind]["production_adoption"] is False, "E_RAY_EVALUATION")
            require(freezes[kind]["independent_law_used_for_parameter_selection"] is False, "E_RAY_SELECTION")
            require(loaded["action_freeze"]["parameter_pins"] == freezes[kind]["parameters"], "E_RAY_ACTION_BINDING")
            require(loaded["action_freeze"]["worlds"] == 177, "E_RAY_ACTION_COUNT")
            anchors[kind] = dict(review_sha256=digest, bindings=bindings, pmf_digest=review["provenance"]["ordered_review_time_PMF_digest_sha256"])
        require(freezes["ray"]["search_manifest"]["sha256"] == MANIFEST_SHA, "E_RAY_MANIFEST_BINDING")
        read(options.rays / "INTENT.json", anchors["ray"]["bindings"]["search_intent"])
        read(options.rays / "RESULT.private.json", freezes["ray"]["source_search"])
        require(set(manifest["candidates"]) == set(freezes["ray"]["parameters"]) - {"teacher_support_adam"}, "E_RAY_LABELS")
        archive = zipfile.ZipFile(io.BytesIO(read(options.fit_archive, freezes["original"]["fit_archive"])))
        self.parameters, candidates = {}, {}
        def intervals(kind, label):
            result = {}
            for law in LAWS:
                result[law] = {}
                for metric in METRICS:
                    scalar = reports[kind]["metrics"][law][label][metric]
                    verified = reviews[kind]["metrics"][law][label][metric]
                    require(scalar["exact_rational_identity_sha256"] == verified["exact_rational_identity_sha256"], "E_RAY_SCALAR")
                    bounds = [scalar["lower"], scalar["upper"]]
                    require(all(type(value) is float and math.isfinite(value) for value in bounds) and bounds[0] <= bounds[1], "E_RAY_INTERVAL")
                    require(bounds[0] <= verified["display"] <= bounds[1], "E_RAY_DISPLAY")
                    result[law][metric] = [str(Fraction.from_float(value)) for value in bounds]
            return result
        for label in (*sorted(manifest["candidates"]), *NEGATIVES):
            kind = "original" if label in NEGATIVES else "ray"
            expected = freezes[kind]["parameters"][label]
            if kind == "ray":
                require(manifest["candidates"][label]["parameters"] == expected, "E_RAY_PARAMETER_BINDING")
                require(all(value == 0 for value in reviews[kind]["saved_actual_vs_frozen_real_affine_action_mismatches"][label].values()), "E_RAY_ACTION_MISMATCH")
                raw = read(options.rays / (label + ".f64le"), expected)
            else:
                require(archive.getinfo(label + ".f64le").file_size == 1272, "E_RAY_PARAMETER_SIZE")
                raw = archive.read(label + ".f64le")
            info = parameter_info(raw, expected["sha256"])
            self.parameters[label] = raw
            candidates[label] = dict(parameters=expected, changed_words=info["changed_positive_zero_words"], metrics=intervals(kind, label), evidence_kind=kind)
        archive.close()
        baselines = {law: {label: intervals("ray", label)[law] for label in BASELINES} for law in LAWS}
        for law in LAWS:
            for label in BASELINES:
                require(reviews["ray"]["metrics"][law][label] == reviews["original"]["metrics"][law][label], "E_RAY_BASELINE_IDENTITY")
                require(intervals("original", label)[law] == baselines[law][label], "E_RAY_BASELINE_INTERVAL")
        self.body = dict(schema="hepta.wsp.risk159.rays-owner-evidence.v2", control_profile_sha256=CONTROL_SHA,
            manifest_sha256=MANIFEST_SHA, anchors=anchors, candidates=candidates, baselines=baselines,
            policy=dict(laws=list(LAWS), baselines=list(BASELINES), mean_floor="0", risk_ceiling="0", calls_ceiling="0",
                        strict_score="mean_floor - risk_ceiling/4 - calls_ceiling/100 > 0 before unknown edit cost",
                        actual_edit_cost=None, score_after_actual_edit_cost=None, finite_development_only=True,
                        pmf_prefreeze_pins_available=False, production_adoption=False))
        self.identity = pin(wire(self.body))["sha256"]

    def guard(self):
        require(pin(wire(self.body))["sha256"] == self.identity, "E_RAY_EVIDENCE_CHANGED")

    def edits(self, label):
        self.guard()
        raw = self.parameters[label]
        require(pin(raw) == self.body["candidates"][label]["parameters"], "E_RAY_PARAMETER_CHANGED")
        return [[index, 0, word] for index, word in enumerate(struct.unpack("<159Q", raw))]
