"""Fresh-simulator paired NDU gate; artifact adoption stays with its owner.

The arithmetic kernel has an independently compiled HIA implementation. This
reference harness is Python and is not a native HIA runtime or a live trading
validator. Hashes bind supplied bytes; they cannot establish simulator honesty,
all transitive semantics, or information isolation from a privileged operator.
"""
from __future__ import annotations

from contextlib import contextmanager
from fractions import Fraction
import ctypes
import fcntl
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import time
import types

MAX_CHECKPOINT_BYTES = 64 * 1024 * 1024
MAX_PLAN_BYTES = 1024 * 1024
MAX_EPISODES = 16384
MAX_QUANTIZED_BOUND = 4096
SCHEMA = "hepta.weight.fresh-paired-ndu.v1"


class GateError(ValueError):
    """A failed admission or an explicitly incomplete evaluation."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _digest(value):
    return sha(canonical(value))


def _integer(value, name, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise GateError("INVALID_INTEGER:" + name)
    return value


def _fraction(value, name):
    # Decimal strings preserve the evaluator's declared numerical values.
    if not isinstance(value, str) or not 1 <= len(value) <= 80:
        raise GateError("DECIMAL_STRING_REQUIRED:" + name)
    decimal = re.fullmatch(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE]([+-]?[0-9]{1,3}))?", value)
    ratio = re.fullmatch(r"[+-]?[0-9]{1,77}/[0-9]{1,77}", value)
    if decimal is None and ratio is None:
        raise GateError("NUMERIC_LEXICAL_BOUND:" + name)
    if decimal is not None and decimal.group(1) is not None and abs(int(decimal.group(1))) > 80:
        raise GateError("NUMERIC_EXPONENT_BOUND:" + name)
    try:
        out = Fraction(value)
    except (ValueError, ZeroDivisionError) as error:
        raise GateError("INVALID_FINITE_NUMBER:" + name) from error
    if out.numerator.bit_length() > 256 or out.denominator.bit_length() > 256:
        raise GateError("NUMERIC_COMPLEXITY:" + name)
    return out


def _read(path, limit):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise GateError("FILE_TYPE_OR_LIMIT")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    key = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if key(before) != key(after) or len(raw) != before.st_size:
        raise GateError("FILE_CHANGED")
    return raw


def _publish(path, data):
    """Create once; crashes consume their slot and never imply acceptance."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, 0o400)
    _fsync_dir(Path(path).parent)


def _fsync_dir(path):
    parent = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _read_json(path, limit=MAX_PLAN_BYTES):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise GateError("DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def invalid(value):
        raise GateError("NONFINITE_JSON")
    return json.loads(_read(path, limit), object_pairs_hook=pairs, parse_constant=invalid)


def _code_identity(code):
    def constant(value):
        if isinstance(value, types.CodeType):
            return {"code": _code_identity(value)}
        if type(value) is tuple:
            return {"tuple": [constant(v) for v in value]}
        if type(value) is frozenset:
            return {"frozenset": sorted((constant(v) for v in value), key=canonical)}
        if type(value) is bytes:
            return {"bytes": value.hex()}
        if value is None or type(value) in (bool, int, str):
            return {"type": type(value).__name__, "value": value}
        if type(value) in (float, complex):
            return {"type": type(value).__name__, "value": repr(value)}
        raise GateError("UNSUPPORTED_CODE_CONSTANT")
    # marshal's reference flags can change as returned constant objects acquire
    # additional references. A value encoding remains stable across evaluation.
    return {"bytecode": code.co_code.hex(),
            "constants": [constant(v) for v in code.co_consts],
            "names": list(code.co_names), "variables": list(code.co_varnames),
            "free": list(code.co_freevars), "cells": list(code.co_cellvars),
            "args": code.co_argcount, "posonly": code.co_posonlyargcount,
            "kwonly": code.co_kwonlyargcount, "flags": code.co_flags,
            "exceptiontable": getattr(code, "co_exceptiontable", b"").hex()}


def evaluator_identity(evaluator, closure_files=()):
    if not inspect.isfunction(evaluator) or evaluator.__closure__:
        raise GateError("TOP_LEVEL_EVALUATOR_REQUIRED")
    source = inspect.getsourcefile(evaluator)
    if source is None:
        raise GateError("EVALUATOR_SOURCE_REQUIRED")
    paths = sorted({str(Path(source).resolve()),
                    *(str(Path(p).resolve()) for p in closure_files)})
    if len(paths) > 64:
        raise GateError("EVALUATOR_CLOSURE_FILE_LIMIT")
    return {"source_files": {p: sha(_read(p, MAX_PLAN_BYTES)) for p in paths},
            "code_sha256": _digest(_code_identity(evaluator.__code__)),
            "defaults_sha256": _digest({"positional": evaluator.__defaults__,
                                         "keyword": evaluator.__kwdefaults__}),
            "function": evaluator.__qualname__,
            "trusted_boundary": "this Python process, declared source files, simulator and OS"}


def gate_integer(n, positive_sum, negative_sum, gain_units, bound_units, alpha_bits):
    """Return 0=reject, 1=pass, 2=invalid; exact unsigned-integer HIA ABI."""
    values = (n, positive_sum, negative_sum, gain_units, bound_units, alpha_bits)
    if any(type(v) is not int or not 0 <= v < 2**64 for v in values):
        return 2
    if not (1 <= n <= MAX_EPISODES and 0 <= gain_units <= MAX_QUANTIZED_BOUND
            and 1 <= bound_units <= MAX_QUANTIZED_BOUND and 1 <= alpha_bits <= 64):
        return 2
    cap = n * bound_units
    if positive_sum > cap or negative_sum > cap or positive_sum + negative_sum > cap:
        return 2
    excess = positive_sum - negative_sum - n * gain_units
    if excess <= 0:
        return 0
    return int(2 * excess**2 > n * (2 * bound_units)**2 * alpha_bits)


def slot_alpha_bits(family_bits, slot):
    """2^-m <= 2^-family_bits / (slot * (slot+1)); sum <= family budget."""
    _integer(family_bits, "family_alpha_bits", 1, 32)
    _integer(slot, "slot", 1, 1024)
    return family_bits + (slot * (slot + 1) - 1).bit_length()


class NativeGate:
    """Load the exact qualified HIA artifact; a Python callable is not native evidence."""
    def __init__(self, artifact, qualification, *, expected_sha256):
        if not isinstance(expected_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
            raise GateError("NATIVE_EXPECTED_SHA256_REQUIRED")
        self.path = Path(artifact).resolve(strict=True)
        self.qualification_path = Path(qualification).resolve(strict=True)
        raw = _read(self.qualification_path, 4 * MAX_PLAN_BYTES)
        record = _read_json(self.qualification_path, 4 * MAX_PLAN_BYTES)
        self.sha256 = sha(_read(self.path, MAX_PLAN_BYTES))
        self.qualification_sha256 = sha(raw)
        if (self.sha256 != expected_sha256 or record.get("ok") is not True
                or record.get("source_sha256") != sha(_read(Path(__file__).with_name("ndu_gate.hepta"), MAX_PLAN_BYTES))
                or record.get("reference_sha256") != sha(_read(Path(__file__), MAX_PLAN_BYTES))
                or record.get("build_receipt", {}).get("artifact_sha256") != self.sha256
                or record.get("build_receipt", {}).get("exports") != ["ndu_gate"]
                or record.get("native_cases", 0) < 1):
            raise GateError("NATIVE_QUALIFICATION_BINDING")
        self.library = ctypes.CDLL(str(self.path))
        self.function = self.library.ndu_gate
        self.function.argtypes = [ctypes.c_uint64] * 6
        self.function.restype = ctypes.c_uint64
        self.check_identity()

    def check_identity(self):
        if (self.sha256 != sha(_read(self.path, MAX_PLAN_BYTES))
                or self.qualification_sha256 != sha(_read(self.qualification_path, 4 * MAX_PLAN_BYTES))):
            raise GateError("NATIVE_ARTIFACT_CHANGED")

    def __call__(self, *args):
        return int(self.function(*args))


def _validate_spec(spec):
    required = {"mode", "objective", "episodes", "utility_min", "utility_max",
                "minimum_gain", "quantization_scale", "family_alpha_bits",
                "max_candidates", "soft_wall_seconds"}
    if type(spec) is not dict or set(spec) != required:
        raise GateError("PLAN_FIELDS")
    if spec["mode"] != "fresh_simulator_episodes":
        raise GateError("HISTORICAL_ROWS_REQUIRE_THE_EXISTING_FIXED_FAMILY_EVALUATOR")
    if (type(spec["objective"]) is not dict
            or spec["objective"].get("aggregation") != "mean_complete_episode_utility"):
        raise GateError("EXPLICIT_NDU_OBJECTIVE_REQUIRED")
    if len(canonical(spec)) > MAX_PLAN_BYTES:
        raise GateError("PLAN_LIMIT")
    _integer(spec["episodes"], "episodes", 1, MAX_EPISODES)
    _integer(spec["quantization_scale"], "quantization_scale", 1, 10**12)
    _integer(spec["family_alpha_bits"], "family_alpha_bits", 1, 32)
    _integer(spec["max_candidates"], "max_candidates", 1, 1024)
    _integer(spec["soft_wall_seconds"], "soft_wall_seconds", 1, 86400)
    lower = _fraction(spec["utility_min"], "utility_min")
    upper = _fraction(spec["utility_max"], "utility_max")
    gain = _fraction(spec["minimum_gain"], "minimum_gain")
    if not lower < upper or not 0 <= gain <= upper - lower:
        raise GateError("UTILITY_BOUNDS_OR_GAIN")
    bound = math.ceil((upper - lower) * spec["quantization_scale"])
    if not 1 <= bound <= MAX_QUANTIZED_BOUND:
        raise GateError("QUANTIZED_BOUND")
    return lower, upper, gain, bound


class Campaign:
    """Small local reference orchestration for an existing immutable editor.

    Candidates are complete snapshots and all slots compare against the frozen
    campaign baseline. This measures total candidate gain, not the marginal
    contribution of its latest edit. A changed baseline requires a new plan and
    a separately accounted statistical family.
    """
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)
        if not stat.S_ISDIR(self.root.stat().st_mode):
            raise GateError("CAMPAIGN_DIRECTORY")

    @classmethod
    def create(cls, root, spec, baseline, evaluator, closure_files=()):
        _validate_spec(spec)
        if not isinstance(baseline, bytes) or not 0 < len(baseline) <= MAX_CHECKPOINT_BYTES:
            raise GateError("CHECKPOINT_BYTES_LIMIT")
        identity = evaluator_identity(evaluator, closure_files)
        root = Path(root).resolve()
        root.mkdir(mode=0o700, parents=False, exist_ok=False)
        _fsync_dir(root.parent)
        plan = {"schema": SCHEMA, "spec": spec,
                "baseline_sha256": sha(baseline), "evaluator": identity,
                "gate_reference_sha256": sha(_read(Path(__file__), MAX_PLAN_BYTES)),
                "objective_sha256": _digest(spec["objective"]),
                "created_ns": time.time_ns(), "campaign_nonce": secrets.token_hex(32)}
        plan["plan_sha256"] = _digest(plan)
        _publish(root / "baseline.bin", baseline)
        _publish(root / "plan.json", canonical(plan))
        (root / "slots").mkdir(mode=0o700)
        lock = os.open(root / "lock", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(lock)
        _fsync_dir(root)
        return cls(root)

    @contextmanager
    def _lock(self):
        fd = os.open(self.root / "lock", os.O_RDONLY | os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise GateError("CAMPAIGN_BUSY") from error
            yield
        finally:
            os.close(fd)

    def _plan(self, evaluator, closure_files):
        plan = _read_json(self.root / "plan.json")
        if plan.get("schema") != SCHEMA or plan.get("plan_sha256") != _digest(
                {k: v for k, v in plan.items() if k != "plan_sha256"}):
            raise GateError("PLAN_IDENTITY")
        _validate_spec(plan["spec"])
        if (plan["gate_reference_sha256"] != sha(_read(Path(__file__), MAX_PLAN_BYTES))
                or plan["evaluator"] != evaluator_identity(evaluator, closure_files)):
            raise GateError("IMPLEMENTATION_CHANGED")
        baseline = _read(self.root / "baseline.bin", MAX_CHECKPOINT_BYTES)
        if sha(baseline) != plan["baseline_sha256"]:
            raise GateError("BASELINE_CHANGED")
        return plan, baseline

    def run(self, request_id, candidate, evaluator, *, closure_files=(), native_gate=None):
        """Consume one alpha slot before drawing fresh paired simulator seeds.

        A crashed or incomplete request is never rerun. Reusing its ID returns
        an explicit unknown outcome. Terminal retries authenticate inputs and
        retained evidence; they never execute more rollouts or spend new alpha.
        """
        if not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", request_id):
            raise GateError("REQUEST_ID")
        if not isinstance(candidate, bytes) or not 0 < len(candidate) <= MAX_CHECKPOINT_BYTES:
            raise GateError("CHECKPOINT_BYTES_LIMIT")
        if native_gate is not None and type(native_gate) is not NativeGate:
            raise GateError("QUALIFIED_NATIVE_GATE_REQUIRED")
        if native_gate is not None:
            native_gate.check_identity()
        with self._lock():
            plan, baseline = self._plan(evaluator, closure_files)
            request = {"plan_sha256": plan["plan_sha256"], "request_id": request_id,
                       "baseline_sha256": sha(baseline), "candidate_sha256": sha(candidate),
                       "native_artifact_sha256": None if native_gate is None else native_gate.sha256,
                       "native_qualification_sha256": None if native_gate is None else native_gate.qualification_sha256}
            slots = sorted((self.root / "slots").iterdir())
            for folder in slots:
                if not (folder / "intent.json").exists():
                    raise GateError("INCOMPLETE_RESERVATION_REQUIRES_RECONCILIATION")
                intent = _read_json(folder / "intent.json")
                if intent["request"]["request_id"] == request_id:
                    if intent["request"] != request:
                        raise GateError("REQUEST_CONFLICT")
                    if not (folder / "receipt.json").exists():
                        return {"status": "unknown_consumed", "slot": intent["slot"],
                                "statistical_gate_passed": False, "production_eligible": False,
                                "plan_sha256": plan["plan_sha256"]}
                    return self._read_receipt(folder, intent, candidate)
            slot = len(slots) + 1
            if slot > plan["spec"]["max_candidates"]:
                raise GateError("CANDIDATE_BUDGET_EXHAUSTED")
            folder = self.root / "slots" / f"{slot:04d}"
            folder.mkdir(mode=0o700)
            # Persist the directory entry before the intent, RNG draw or any
            # evaluation; syncing the child directory cannot persist its parent.
            _fsync_dir(self.root / "slots")
            bits = slot_alpha_bits(plan["spec"]["family_alpha_bits"], slot)
            intent = {"request": request, "slot": slot, "alpha_bits": bits,
                      "candidate_committed_ns": time.time_ns()}
            _publish(folder / "candidate.bin", candidate)
            _publish(folder / "intent.json", canonical(intent))
            # Sampling happens after the candidate commitment reaches storage.
            seen = set()
            for previous in slots:
                if (previous / "seeds.json").exists():
                    seen.update(_read_json(previous / "seeds.json")["seeds"])
            seeds = [secrets.randbits(128) for _ in range(plan["spec"]["episodes"])]
            collision = len(set(seeds)) != len(seeds) or bool(set(seeds) & seen)
            seed_record = {"drawn_after_commit_ns": time.time_ns(), "seeds": seeds}
            _publish(folder / "seeds.json", canonical(seed_record))
            start = time.monotonic()
            rows, error, native_used = [], None, native_gate is not None
            try:
                # Never redraw on collision. The independent vector is sampled
                # once, and refusal only shrinks the statistical acceptance event.
                if collision:
                    raise GateError("SEED_COLLISION_SLOT_CONSUMED")
                lower, upper, gain, bound = _validate_spec(plan["spec"])
                scale = plan["spec"]["quantization_scale"]
                quantized = []
                for seed in seeds:
                    if time.monotonic() - start >= plan["spec"]["soft_wall_seconds"]:
                        raise GateError("WALL_BUDGET_EXHAUSTED")
                    # The same immutable snapshots and seed reach both policies.
                    objective = json.loads(canonical(plan["spec"]["objective"]))
                    result = evaluator(baseline, candidate, seed, objective)
                    if type(result) is not dict or set(result) != {"baseline_utility", "candidate_utility"}:
                        raise GateError("EVALUATOR_RESULT_FIELDS")
                    base_u = _fraction(result["baseline_utility"], "baseline_utility")
                    child_u = _fraction(result["candidate_utility"], "candidate_utility")
                    if not (lower <= base_u <= upper and lower <= child_u <= upper):
                        raise GateError("UTILITY_OUTSIDE_PREDECLARED_BOUNDS")
                    q = math.floor((child_u - base_u) * scale)
                    quantized.append(q)
                    rows.append({"seed": seed, **result, "quantized_gain": q})
                if time.monotonic() - start >= plan["spec"]["soft_wall_seconds"]:
                    raise GateError("WALL_BUDGET_EXHAUSTED")
                # Detect changed declared implementation and retained models.
                self._plan(evaluator, closure_files)
                if sha(_read(folder / "candidate.bin", MAX_CHECKPOINT_BYTES)) != sha(candidate):
                    raise GateError("CANDIDATE_CHANGED")
                args = (len(rows), sum(max(0, q) for q in quantized),
                        sum(max(0, -q) for q in quantized), math.ceil(gain * scale), bound, bits)
                reference = gate_integer(*args)
                if reference == 2:
                    raise GateError("REDUCER_INVALID")
                if native_gate is not None and native_gate(*args) != reference:
                    raise GateError("HIA_REFERENCE_DISAGREEMENT")
                if native_gate is not None:
                    native_gate.check_identity()
                result = {"statistical_gate_passed": reference == 1,
                          "integer_gate_arguments": list(args),
                          "quantized_mean_gain": str(Fraction(sum(quantized), len(rows) * scale)),
                          "observed_mean_gain": str(sum((_fraction(r["candidate_utility"], "c") -
                              _fraction(r["baseline_utility"], "b") for r in rows), Fraction()) / len(rows))}
            except Exception as exception:
                error = type(exception).__name__ + ":" + str(exception)[:512]
                result = {"statistical_gate_passed": False}
            _publish(folder / "rows.json", canonical(rows))
            receipt = {"schema": SCHEMA + ".receipt", **result, "request": request,
                       "slot": slot, "alpha_bits": bits, "alpha_numerator": 1,
                       "alpha_denominator": str(2**bits),
                       "status": "completed" if error is None else "evaluation_failed",
                       "error": error, "episodes_completed": len(rows),
                       "paired_policy_evaluations_completed": 2 * len(rows),
                       "wall_seconds": time.monotonic() - start,
                       "deadline_enforcement": "soft; checked between and after callbacks; no preemption",
                       "native_gate_checked": native_used and error is None,
                       "native_artifact_sha256": None if native_gate is None else native_gate.sha256,
                       "native_qualification_sha256": None if native_gate is None else native_gate.qualification_sha256,
                       "rows_sha256": sha(_read(folder / "rows.json", 32 * MAX_PLAN_BYTES)),
                       "seeds_sha256": sha(_read(folder / "seeds.json", MAX_PLAN_BYTES)),
                       "intent_sha256": sha(_read(folder / "intent.json", MAX_PLAN_BYTES)),
                       "production_eligible": False,
                       "assumptions": ["trusted honest evaluator implements the pinned NDU objective",
                           "fresh seeds produce independent complete episodes conditional on prior history",
                           "episode utilities obey the predeclared bounds; no posthoc clipping",
                           "no same-privilege adversary changes this process or retained bytes"],
                       "scope": "conditional mean NDU comparison to the frozen campaign baseline",
                       "external_outcome_authentication": "not provided",
                       "information_isolation_from_same_uid": "not provided",
                       "cost_scope": "paired evaluator calls and local gate; excludes prior editor and model training"}
            receipt["receipt_sha256"] = _digest(receipt)
            _publish(folder / "receipt.json", canonical(receipt))
            return receipt

    @staticmethod
    def _read_receipt(folder, intent, candidate):
        receipt = _read_json(folder / "receipt.json")
        expected = receipt.get("receipt_sha256")
        if expected != _digest({k: v for k, v in receipt.items() if k != "receipt_sha256"}):
            raise GateError("RECEIPT_CHANGED")
        if receipt["request"] != intent["request"] or sha(_read(folder / "candidate.bin", MAX_CHECKPOINT_BYTES)) != sha(candidate):
            raise GateError("REPLAY_MODEL_OR_REQUEST_CHANGED")
        for name in ("rows", "seeds", "intent"):
            if receipt[name + "_sha256"] != sha(_read(folder / (name + ".json"), 32 * MAX_PLAN_BYTES)):
                raise GateError("REPLAY_EVIDENCE_CHANGED:" + name)
        return receipt
