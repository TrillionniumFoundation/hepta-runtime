from fractions import Fraction
import gzip
import hashlib
import json
import math
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
LABELS = ("teacher_occupancy_direct__budget_bias", "original_support_direct__budget_bias")
PARAMETERS = ("cb3a6044e66ebe014aae7c3714bf1991d392c84a815dba68c7dcd19e01694d57", "c5dd4ae75c8b33da6e813529e5617c723843f678a0055478aca65245327e50e3")
CONTROL_SHA = "fc02d068aa046214a84e618a3d8d6687f940493ea321ac1d6b63acdfbed89e6d"
IMAGES = {"patch": "615977aaf948d0a265a89f9222c21e40c825926b4efdfdc0b0c3633a1f85af3e", "quality": "a0ee4cc7e816b752c0cc0ec7fcb80dd7ade7498d1e8cbdc24013be1f75f52e0f", "affine": "a0ee4cc7e816b752c0cc0ec7fcb80dd7ade7498d1e8cbdc24013be1f75f52e0f"}
ANCHORS = {"review": "dae0095de64ead524e9a4ce0b4b60601e6b0823cb3306fb1eaf3e3ad930f9b86", "receipt": "21d6fc4e703a988cd58b66fbac0eef77ec7dbf6b913aaef0484e5d1094e14f44", "replay": "465274604eb88be87166894498a5378136ccab2ec4681bf216a7ab7eaecdcb95", "fixture": "a0b004ecfe96cac1fda4f3697331b800b7cb992dac6ed9484a44eb7dc4f1480e"}

def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def pin(body):
    return dict(bytes=len(body), sha256=hashlib.sha256(body).hexdigest())

def require(condition, code):
    if not condition:
        raise ValueError(code)

def checked(path, expected):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 2 ** 24, "INPUT_FILE")
    raw = path.read_bytes()
    require(pin(raw)["sha256"] == (expected if isinstance(expected, str) else expected["sha256"]), "INPUT_PIN")
    require(isinstance(expected, str) or len(raw) == expected["bytes"], "INPUT_SIZE")
    return raw

def activate(configuration):
    for entry in configuration["dependencies"].values():
        checked(entry["path"], entry)
    runtime = Path(configuration["runtime"])
    identity = json.loads(checked(runtime / "COMPILER_62649_OWNER_IDENTITY.json", "5e64a355013d655fb050c4d5f8baa42bb2a96fbec06364e88f58a2ab401d1370"))
    for relative, expected in identity["files"].items():
        checked(runtime / "compiler_62649" / relative, expected)
    sys.path[:0] = [str(runtime / "compiler_62649"), str(runtime / "revision2/owner"), str(runtime / "risk159_owner_v1"), configuration["recovery"], configuration["affine"], configuration["native"]]

def build_evidence(configuration):
    activate(configuration)
    from parameter_contract import parameter_info
    locations = {name: Path(configuration[name]) for name in ("review", "fresh", "replay", "fixture", "development", "runtime")}
    reports = {name: json.loads(checked(path, ANCHORS[name])) for name, path in (
        ("review", locations["review"] / "FRESH2_RESULT_REVIEW.json"), ("receipt", locations["review"] / "FRESH2_RESULT_REVIEW_RECEIPT.json"),
        ("replay", locations["replay"] / "RESULT.private.json"), ("fixture", locations["fixture"] / "INPUTS.private.json"))}
    review, receipt, replay, fixture = (reports[name] for name in ("review", "receipt", "replay", "fixture"))
    require(review["completed"] and receipt["completed"] and review["exact_metric_scalar_checks"] == 540, "REVIEW_INCOMPLETE")
    for entry in receipt["public_artifacts"]:
        checked(locations["review"] / entry["file"], entry)
    documents = {name: checked(locations["fresh"] / name, expected) for name, expected in review["identities"].items() if name != "preflight"}
    binding = json.loads(checked(locations["replay"] / "BOUND_INPUTS_BEFORE_REPLAY.json", replay["input_binding"]))
    require(replay["completed"] and replay["all_records_byte_equal"] and replay["compared_records"] == 1026 and replay["original_missing_pin_history_preserved"], "REPLAY_INCOMPLETE")
    require(binding["before_replay"] and binding["ray_protocol"]["sha256"] == "050d8d4e5bf32ee4d23676152bc41211ec511b134dc993d0a195903aba6be552", "REPLAY_DEPENDENCY")
    for name, expected in binding["all_manifests"].items():
        require(pin(documents[name]) == expected, "REPLAY_BINDING")
    require(pin(documents["FAMILY_BEFORE_ENTROPY.json"]) == {name: binding["family"][name] for name in ("bytes", "sha256")}, "FAMILY_BINDING")
    statistics, family = (json.loads(documents[name]) for name in ("STATISTICS_RESULT.json", "FAMILY_BEFORE_ENTROPY.json"))
    require(pin(documents["RESULT.json"]) == binding["source_result"] and statistics["completed"], "PRIMARY_RESULT_BINDING")
    development_family = json.loads(checked(locations["development"] / "FAMILY_BEFORE_EVALUATION.json", family["sources"]["program_family"]))
    profile = json.loads((locations["runtime"] / "risk159_owner_v1/parameter_freeze_v1/CONTROL_PROFILE.json").read_bytes())
    require(pin(wire(profile))["sha256"] == CONTROL_SHA, "CONTROL_PROFILE")
    candidates = {}
    for label, expected in zip(LABELS, PARAMETERS):
        entry = family["parameters"][label]
        raw = checked(locations["fresh"] / entry["file"], entry)
        require(entry["sha256"] == expected == review["parameters"][label]["sha256"] and review["parameters"][label]["exact_radius_pass"], "PARAMETER_BINDING")
        require(development_family["parameters"][label] == entry, "DEVELOPMENT_PARAMETER_BINDING")
        candidates[label] = dict(parameters=pin(raw), words_hex=raw.hex(), radius=parameter_info(raw, expected))
    metrics = {}
    for cohort in ("pooled", "iid", "ood"):
        metrics[cohort] = {}
        source = statistics["metrics"] if cohort == "pooled" else statistics["domain_metrics"][cohort]
        for law in ("learned", "independent"):
            metrics[cohort][law] = {}
            for label in (*LABELS, "e6", "zero159"):
                metrics[cohort][law][label] = {}
                for metric in ("mean", "pooled_CVaR95", "calls", "J"):
                    scalar, verified = source[law][label][metric], review["metrics"][cohort][law][label][metric]
                    require(scalar["exact_rational_identity_sha256"] == verified["exact_rational_identity_sha256"], "SCALAR_IDENTITY")
                    require([scalar["lower"], scalar["upper"]] == [verified["lower"], verified["upper"]], "SCALAR_INTERVAL")
                    bounds = [scalar["lower"], scalar["upper"]]
                    require(all(type(value) is float and math.isfinite(value) for value in bounds) and bounds[0] <= bounds[1], "INTERVAL_DOMAIN")
                    metrics[cohort][law][label][metric] = bounds
    data = {name: checked(locations["fixture"] / name, fixture["files"][name]) for name in ("features.f64le", "parents.f64le", "shapes.bin")}
    actions_raw = checked(locations["development"] / "actions/development_000.json.gz", "5d7a92edb379d432a4ce957d4be891935f7c62cb4967c67bb17faf6e0501294d")
    actions = json.loads(gzip.decompress(actions_raw))
    require(fixture["rows"] == 396 and actions["name"] == "development_000" and all(len(bytes.fromhex(actions["actions"][label])) == 396 for label in LABELS), "FIRST_WORLD_BINDING")
    rows = [dict(index=index, features=data["features.f64le"][index * 424:(index + 1) * 424].hex(), parents=data["parents.f64le"][index * 48:(index + 1) * 48].hex(), tick=data["shapes.bin"][index * 2], mask=data["shapes.bin"][index * 2 + 1], actions={label: bytes.fromhex(actions["actions"][label])[index] for label in LABELS}) for index in range(8)]
    return dict(schema="confirmed-owner-evidence.v3", anchors=ANCHORS, replay_binding=replay["input_binding"], primary=review["identities"], historical_missing_pin_preserved=True,
        control_profile_sha256=CONTROL_SHA, candidates=candidates, metrics=metrics, expected_gates={cohort: {law: {baseline: {label: review["budgets"][cohort][law][baseline][label] for label in LABELS} for baseline in ("e6", "zero159")} for law in ("learned", "independent")} for cohort in ("pooled", "iid", "ood")},
        rows=rows, fixture_files={name: fixture["files"][name] for name in data}, saved_F64_actions=pin(actions_raw), images=IMAGES, finite_saved_evidence_only=True, actual_edit_cost=None, production_adoption=False)

class Evidence:
    def __init__(self, body):
        self.body, self.identity = body, pin(wire(body))["sha256"]
        self.parameters = {label: bytes.fromhex(body["candidates"][label]["words_hex"]) for label in LABELS}

    def guard(self):
        require(pin(wire(self.body))["sha256"] == self.identity, "EVIDENCE_CHANGED")
        for label, raw in self.parameters.items():
            require(pin(raw) == self.body["candidates"][label]["parameters"], "PARAMETERS_CHANGED")

    def edits(self, label):
        self.guard()
        require(label in LABELS, "CANDIDATE_ALLOWLIST")
        return [[index, 0, word] for index, word in enumerate(struct.unpack("<159Q", self.parameters[label]))]

def load():
    freeze = json.loads((ROOT / "SOURCE_FREEZE.json").read_bytes())
    for name, expected in freeze["files"].items():
        checked(ROOT / name, expected)
    configuration = json.loads((ROOT / "LOCAL_INPUTS.private.json").read_bytes())
    activate(configuration)
    return configuration, Evidence(json.loads((ROOT / "EVIDENCE.private.json").read_bytes()))
