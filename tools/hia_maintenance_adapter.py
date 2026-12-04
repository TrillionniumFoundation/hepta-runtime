#!/usr/bin/env python3
"""Source-bound, versioned repository maintenance; separate from HIA optimization.

This observer adapter does not alter hia_evaluate/hia_adopt or claim that Python
repository changes have an HIA refinement proof.  A frozen independent oracle,
not a candidate or NDU recommendation, authorizes a new requirement version.
"""
from __future__ import annotations

import contextlib
import copy
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import selectors
import signal
import secrets
import stat
import subprocess
import sys
import time

_isolation_spec = importlib.util.spec_from_file_location(
    "maintenance_isolation", Path(__file__).resolve().with_name("hia_maintenance_isolation.py"))
isolation = importlib.util.module_from_spec(_isolation_spec)
_isolation_spec.loader.exec_module(isolation)

SCHEMA = "hepta.runtime.repository-maintenance.v1"
PRODUCT_SCOPE = "repository-maintenance-adapter-v1"
NATIVE_BINARY_SHA256 = "7dbe3f18f329be0124ba1af55bad4358654262e1b0503a7745b56b9f3b76057e"
NATIVE_BUILD_SHA256 = "9d04ec9fab8a0f0ce2d467a951793fc92a890baae8cae985ab9cbfe7476b89a2"
NATIVE_ENTRY = "hepta.hia.ndu_evaluator.v1"
UPSTREAM = "d3c2d760eca5065fc966820379c35c6e8d56e855"
PHASES = ("setup", "discovery", "model", "controller", "verification",
          "measurement", "deployment", "downstream_use", "rollback", "cleanup")
ARM_NAMES = ("ordinary", "ndu")
ACTIONS = ("inspect", "propose", "check", "adopt", "keep", "stop")
MAX_FILE = 8 << 20
MAX_OUTPUT = 32 << 20


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(value if type(value) is bytes else encoded(value)).hexdigest()


def strict_json(raw):
    def unique(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result
    def nonfinite(_value):
        raise ValueError("non-finite JSON number")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)


def uint(value, maximum=(1 << 63) - 1):
    require(type(value) is int and 0 <= value <= maximum, "exact bounded unsigned integer required")
    return value


def hexsha(value, length=64):
    require(type(value) is str and re.fullmatch("[0-9a-f]{%d}" % length, value),
            "exact lowercase digest required")
    return value


def safe_name(value):
    require(type(value) is str and value and "\\" not in value and "\x00" not in value,
            "invalid repository path")
    p = PurePosixPath(value)
    require(not p.is_absolute() and value == str(p) and all(x not in (".", "..") for x in p.parts),
            "repository path escaped its root")
    return value


def ordinary(path, maximum=MAX_FILE):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= maximum,
            "unbounded, linked or nonregular evidence")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(before, x) == getattr(opened, x) for x in fields), "file changed before open")
        pieces, count = [], 0
        while True:
            part = os.read(fd, min(65536, maximum + 1 - count))
            if not part:
                break
            pieces.append(part)
            count += len(part)
            require(count <= maximum, "bounded evidence grew")
        after, named = os.fstat(fd), path.lstat()
        require(count == before.st_size and all(getattr(before, x) == getattr(after, x) == getattr(named, x)
                                               for x in fields), "file changed during capture")
        return b"".join(pieces)
    finally:
        os.close(fd)


def write_new(path, raw, mode=0o400):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    os.fchmod(fd, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"path": str(path), "bytes": len(raw), "sha256": digest(raw)}


def save_new(path, value):
    return write_new(path, encoded(value) + b"\n")


def source_inventory(root):
    root = Path(root).resolve(strict=True)
    result = []
    for folder, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            require(not (Path(folder) / name).is_symlink(), "source directory symlink refused")
        for name in sorted(files):
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            raw = ordinary(path)
            result.append({"path": relative, "sha256": digest(raw), "bytes": len(raw),
                           "mode": stat.S_IMODE(path.lstat().st_mode)})
    return sorted(result, key=lambda item: item["path"])


def verify_inventory(root, expected):
    actual = source_inventory(root)
    require(actual == expected, "source bytes, modes or path inventory changed")
    return digest(actual)


def copy_source(source, destination, expected):
    source, destination = Path(source), Path(destination)
    require(not destination.exists(), "version destination already exists")
    verify_inventory(source, expected)
    destination.mkdir(mode=0o700, parents=True)
    for row in expected:
        name = safe_name(row["path"])
        raw = ordinary(source / name)
        require(digest(raw) == row["sha256"], "source changed while copying")
        write_new(destination / name, raw, row["mode"])
    verify_inventory(source, expected)
    verify_inventory(destination, expected)


def run_owned(argv, *, cwd, stdin, output, timeout_s, cleanup_s=3,
              pass_fds=(), memory_bytes=512 << 20, maximum_output=MAX_OUTPUT, env=None,
              mediate_signals=False):
    """Retain bounded bytes and reap the actual owned descendant tree."""
    require(type(stdin) is bytes and 0 < timeout_s <= 1800 and cleanup_s == 3,
            "owned execution budget changed")
    output = Path(output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    write_new(output / "stdin", stdin)
    began = time.monotonic_ns()
    deadline = began + int(timeout_s * 1_000_000_000)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    report = {"schema": "hepta.runtime.maintenance-owned-call.v1", "argv": list(map(str, argv)),
              "cwd": str(cwd), "start_monotonic_ns": began, "timeout_s": timeout_s,
              "cleanup_s": cleanup_s, "status": "HOLD", "termination_confirmed": False,
              "stdin_sha256": digest(stdin), "money": None}
    streams, chunks = {}, {"stdout": bytearray(), "stderr": bytearray()}
    process = None
    ownership, broker = None, None
    selector = selectors.DefaultSelector()
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        cpu = max(1, int(timeout_s) + 1)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_FSIZE, (maximum_output, maximum_output))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        ownership = isolation.Subreaper()
        if mediate_signals:
            broker = isolation.SignalBroker()
            pass_fds = (*pass_fds, broker.child.fileno())
            env = {**(os.environ if env is None else env),
                   "HIA_MAINTENANCE_SIGNAL_FD": str(broker.child.fileno())}
        process = subprocess.Popen(list(map(str, argv)), cwd=cwd, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, pass_fds=pass_fds, preexec_fn=limits)
        report["pid"] = process.pid
        if broker is not None:
            broker.launched(process)
            selector.register(broker.parent, selectors.EVENT_READ, "broker-handoff")
        os.set_blocking(process.stdin.fileno(), False)
        remaining = memoryview(stdin)
        selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
        for label in ("stdout", "stderr"):
            stream = getattr(process, label)
            streams[label] = stream
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, label)
        while True:
            now = time.monotonic_ns()
            require(now < deadline, "owned child exceeded its original deadline")
            for key, _ in selector.select(min(.05, (deadline - now) / 1e9)):
                label = key.data
                if label == "broker-handoff":
                    broker.receive_listener()
                    selector.unregister(broker.parent)
                    selector.register(broker.fd, selectors.EVENT_READ, "broker-notification")
                elif label == "broker-notification":
                    broker.dispatch()
                elif label == "stdin":
                    if remaining:
                        try:
                            count = os.write(key.fd, remaining[:65536])
                            remaining = remaining[count:]
                        except BrokenPipeError:
                            require(False, "child stopped before consuming input")
                    if not remaining:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                else:
                    part = os.read(key.fd, 65536)
                    if not part:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                    else:
                        chunks[label].extend(part)
                        require(sum(map(len, chunks.values())) <= maximum_output,
                                "owned child exceeded aggregate output budget")
            streams_open = any(key.data in ("stdin", "stdout", "stderr")
                               for key in selector.get_map().values())
            exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if exited is not None and not streams_open:
                break
        require(broker is None or broker.fd is not None, "worker did not install required signal mediation")
        report["status"] = "RETURNED"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        work_end = time.monotonic_ns()
        report["work_end_monotonic_ns"] = work_end
        selector.close()
        if process is not None:
            cleanup = ownership.cleanup(process, work_end + cleanup_s * 1_000_000_000)
            report["owned_descendants"] = cleanup
            report["termination_confirmed"] = cleanup["complete"]
            report["returncode"] = process.returncode
            if not cleanup["complete"]:
                report["cleanup_error"] = cleanup["errors"]
            for stream in (process.stdin, process.stdout, process.stderr):
                with contextlib.suppress(OSError):
                    stream.close()
        if broker is not None:
            report["mediated_signals"] = broker.events
            report["signal_listener_installed"] = broker.fd is not None
            broker.close()
        if ownership is not None:
            try:
                ownership.close()
            except ValueError as error:
                report["cleanup_error"] = str(error)
                report["termination_confirmed"] = False
        end = time.monotonic_ns()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        report.update(end_monotonic_ns=end, wall_ns=end - began,
                      cleanup_wall_ns=end - work_end,
                      child_user_ns=round((after.ru_utime - before.ru_utime) * 1e9),
                      child_system_ns=round((after.ru_stime - before.ru_stime) * 1e9))
        report["files"] = {name: write_new(output / name, bytes(data)) for name, data in chunks.items()}
        if report.get("cleanup_error") or not report["termination_confirmed"]:
            report["status"] = "HOLD"
        save_new(output / "receipt.json", report)
    return report, bytes(chunks["stdout"]), bytes(chunks["stderr"])


class Ledger:
    """An append-only interval ledger; missing phases/costs remain unknown."""
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.events = []
        self.previous = "0" * 64
        for path in sorted(self.directory.glob("event-*.json")):
            event = strict_json(ordinary(path))
            require(event["previous_sha256"] == self.previous and event["sequence"] == len(self.events),
                    "ledger sequence or history changed")
            self.previous = digest(event)
            self.events.append(event)

    def add(self, phase, status, *, start=None, end=None, receipt=None, tokens=None,
            performed=True, reason=None, parent=None, money=None):
        require(phase in PHASES and status in ("PASS", "FAIL", "HOLD", "NOT_PERFORMED"),
                "unregistered ledger phase/status")
        require(type(performed) is bool, "performed declaration missing")
        if performed:
            uint(start); uint(end)
            require(end >= start and receipt is not None, "performed operation lacks measured interval/evidence")
            hexsha(receipt)
        else:
            require(status == "NOT_PERFORMED" and start is None and end is None
                    and type(reason) is str and reason and receipt is not None,
                    "unperformed phase needs explicit evidence; absence is not zero")
        if tokens is not None:
            uint(tokens)
        if parent is not None:
            uint(parent)
            require(parent < len(self.events), "nested phase has no enclosing receipt")
        event = {"sequence": len(self.events), "previous_sha256": self.previous,
                 "phase": phase, "status": status, "performed": performed,
                 "start_monotonic_ns": start, "end_monotonic_ns": end,
                 "wall_ns": None if start is None else end - start,
                 "receipt_sha256": receipt, "model_tokens": tokens,
                 "money": money, "reason": reason, "parent": parent}
        save_new(self.directory / ("event-%06d.json" % len(self.events)), event)
        self.previous = digest(event)
        self.events.append(event)
        return event

    def assessment(self):
        present = {e["phase"] for e in self.events}
        performed = [e for e in self.events if e["performed"]]
        spans = sorted((e["start_monotonic_ns"], e["end_monotonic_ns"]) for e in performed)
        union, right = 0, None
        for start, end in spans:
            union += end - start if right is None or start > right else max(0, end - right)
            right = end if right is None else max(right, end)
        model = [e for e in performed if e["phase"] == "model"]
        return {"phase_inventory_complete": present == set(PHASES),
                "missing_phases": sorted(set(PHASES) - present),
                "observed_interval_union_ns": union,
                "phase_intervals_not_naively_summed": True,
                "model_tokens": (None if not model or any(e["model_tokens"] is None for e in model)
                                 else sum(e["model_tokens"] for e in model)),
                "money": None if any(e["money"] is None for e in performed) else sum(e["money"] for e in performed),
                "all_terminal": all(e["status"] != "HOLD" for e in self.events),
                "history_sha256": self.previous,
                "economic_benefit_established": False}


class NativeNDU:
    def __init__(self, binary, build_receipt, source):
        self.binary, self.receipt, self.source = Path(binary), Path(build_receipt), Path(source)

    def admit(self):
        raw, receipt = ordinary(self.binary, 128 << 20), ordinary(self.receipt, 4 << 20)
        require(len(raw) == 685362 and digest(raw) == NATIVE_BINARY_SHA256,
                "only the exact actual HIA-native evaluator is admitted")
        require(digest(receipt) == NATIVE_BUILD_SHA256, "native build receipt changed")
        contract = strict_json(receipt)
        require(contract["entry_point"] == NATIVE_ENTRY
                and ordinary(self.source / "docs/HIA_NATIVE_NDU_EVALUATOR_BUILD.json") == receipt,
                "native evaluator source contract changed")
        captured = {name: ordinary(self.source / safe_name(name)) for name in contract["source_files"]}
        require({name: digest(data) for name, data in captured.items()} == contract["source_files"],
                "actual native NDU eleven-source closure changed")
        return raw, receipt, captured

    def evaluate(self, request, output, timeout_s=10):
        began = time.monotonic_ns()
        require(sys.platform == "linux" and os.uname().machine == "x86_64",
                "native evaluator requires its actual Linux x86_64 ABI")
        raw, receipt, captured = self.admit()
        request_raw = encoded(request)
        require(len(request_raw) <= 1 << 20, "NDU input exceeds its original native bound")
        fd = os.memfd_create("maintenance-native-ndu", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        try:
            with os.fdopen(os.dup(fd), "wb") as stream:
                stream.write(raw)
            os.fchmod(fd, 0o500)
            # The pinned standalone CPython can omit Linux header constants;
            # use the registered Linux ABI values and verify actual kernel
            # seals, without dropping a seal or changing the execution path.
            fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), 0x0F)
            require(fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", 1034)) == 0x0F,
                    "native execution image lacks all four actual kernel seals")
            remaining = timeout_s - (time.monotonic_ns() - began) / 1e9
            require(remaining > 0, "NDU source admission exhausted the same native deadline")
            call, stdout, stderr = run_owned(["/proc/self/fd/" + str(fd)], cwd=Path(output).parent,
                stdin=request_raw, output=output, timeout_s=remaining, pass_fds=(fd,), maximum_output=2 << 20)
        finally:
            os.close(fd)
        require(call["status"] == "RETURNED" and call["returncode"] == 0 and not stderr,
                "native NDU invocation failed; ordinary fallback is forbidden")
        require(len(stdout) <= 1 << 20, "NDU response exceeds its original caller bound")
        response = strict_json(stdout)
        require(response.get("schema") == "hepta.hia.ndu-native-response.v1"
                and response.get("entry_point") == NATIVE_ENTRY
                and response.get("upstream_commit") == UPSTREAM
                and response.get("request_sha256") == digest(request_raw)
                and response.get("generation") == request["generation"]
                and type(response["generation"]) is int
                and response.get("objective_sha256") == request["objective_sha256"]
                and response.get("authority") == "ADVISORY_ONLY"
                and response.get("proves_program_safety") is False
                and response.get("global_optimality_established") is False,
                "native response is not bound advisory evidence")
        ids = {item["id"] for item in request["candidates"]}
        frontier = response.get("pareto_frontier")
        require(type(frontier) is list and len(frontier) == len(set(frontier))
                and set(frontier) <= ids, "native frontier contains an unregistered candidate")
        choice = response.get("advisory_recommendation")
        tie = False
        if choice is None:
            require(response.get("disposition") == "ParetoSetRequiresSlowPath" and len(frontier) > 1,
                    "unresolved native disposition")
            # Explicit caller tie policy; not another native recommendation.
            choice = "abstain" if "abstain" in frontier else sorted(frontier)[0]
            tie = True
        require(choice in ids and choice in frontier, "native choice lacks admitted frontier membership")
        again, again_receipt, again_sources = self.admit()
        require((raw, receipt, captured) == (again, again_receipt, again_sources),
                "native evaluator or source changed during execution")
        return {"selected_id": choice, "native_ndu_evaluated": True,
                "native_response": response, "native_call": call,
                "caller_tie_policy_applied": tie, "binary_sha256": digest(raw),
                "build_receipt_sha256": digest(receipt), "authority": "ADVISORY_ONLY",
                "recursive_utility_evaluated": False, "forecast_is_observed_benefit": False,
                "wall_ns_including_admission": time.monotonic_ns() - began}


def validate_plans(plans, preferred, *, remaining_ns, remaining_tokens):
    require(type(plans) is list and 1 <= len(plans) <= 16, "bounded explicit plan list required")
    ids = set()
    for plan in plans:
        require(type(plan) is dict and set(plan) == {
            "id", "action", "forecast_remaining_ns", "uncertainty_ns", "forecast_model_tokens", "rationale"},
            "plan must disclose the same complete forecast to both strategies")
        ident = plan["id"]
        require(type(ident) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", ident)
                and ident != "abstain" and ident not in ids, "duplicate/reserved plan identity")
        ids.add(ident)
        require(plan["action"] in ACTIONS and type(plan["rationale"]) is str
                and len(plan["rationale"]) <= 4096, "invalid plan action/rationale")
        for field in ("forecast_remaining_ns", "uncertainty_ns", "forecast_model_tokens"):
            uint(plan[field])
    require(preferred in ids, "ordinary policy must make its own model decision")
    return {plan["id"]: (plan["forecast_remaining_ns"] + plan["uncertainty_ns"] <= remaining_ns
                          and plan["forecast_model_tokens"] <= remaining_tokens) for plan in plans}


def select_plan(arm, plans, preferred, *, state_sha256, generation, remaining_ns,
                remaining_tokens, stop_forecast_ns, native=None, output=None):
    require(arm in ARM_NAMES, "unregistered strategy")
    allowed = validate_plans(plans, preferred, remaining_ns=remaining_ns, remaining_tokens=remaining_tokens)
    if arm == "ordinary":
        # Same actual model, same information/rounds: preserve its adaptive
        # decision rather than substitute a weak fixed sequence or argmin.
        require(allowed[preferred], "ordinary model chose an over-budget continuation")
        return {"selected_id": preferred, "native_ndu_evaluated": False,
                "policy": "same-model adaptive ordinary", "authority": "ADVISORY_ONLY"}
    require(native is not None, "native NDU unavailable; no policy substitution")
    def q32(ns):
        value = uint(ns) * (1 << 32) // 1_000_000
        require(value < 1 << 63, "native signed Q32.32 cost overflow")
        return value
    rows = [{"id": "abstain", "cost_q32": q32(stop_forecast_ns), "uncertainty_q32": 0,
             "resource_q32": 0, "hard_violation": False, "support_sha256": state_sha256}]
    for plan in plans:
        cost = plan["forecast_remaining_ns"] + plan["uncertainty_ns"]
        rows.append({"id": plan["id"], "cost_q32": q32(cost), "uncertainty_q32": q32(plan["uncertainty_ns"]),
                     "resource_q32": q32(cost), "hard_violation": not allowed[plan["id"]],
                     "support_sha256": digest({"state": state_sha256, "plan": plan})})
    request = {"schema": "hepta.hia.ndu-request.v1", "objective_sha256": state_sha256,
               "generation": uint(generation), "resource_cap_q32": q32(max(remaining_ns, 0)),
               "candidates": rows}
    return native.evaluate(request, output, timeout_s=min(10, max(.001, remaining_ns / 1e9)))


class VersionRouter:
    """Explicit new requirement roots with append-only CAS routing and rollback."""
    def __init__(self, root, requirement, *, original_source=None, original_inventory=None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.requirement = copy.deepcopy(requirement)
        self.authority = digest(requirement)
        self.lock = (self.root / "lock").open("a+b")
        try:
            with self.locked():
                self._initialize(original_source, original_inventory)
        except BaseException:
            self.lock.close()
            raise

    def _initialize(self, original_source, original_inventory):
        path = self.root / "requirement.json"
        fresh = not path.exists()
        if path.exists():
            require(strict_json(ordinary(path)) == self.requirement, "requirement/oracle authority changed")
        else:
            require(original_source is not None and original_inventory is not None,
                    "fresh project requires its actual historical parent")
            save_new(path, self.requirement)
            copy_source(original_source, self.root / "versions" / "v0" / "source", original_inventory)
            save_new(self.root / "versions" / "v0" / "manifest.json", original_inventory)
            save_new(self.root / "route-000000.json", {
                "generation": 0, "active": "v0", "previous": None,
                "authority_sha256": self.authority, "authorization": "original_historical_version",
                "source_sha256": digest(original_inventory), "previous_route_sha256": None})
        key_path = self.root / "oracle-authority.key"
        if not key_path.exists():
            require(fresh, "existing project lost oracle custody")
            write_new(key_path, secrets.token_bytes(32))
        self._oracle_key = ordinary(key_path, 32)
        require(len(self._oracle_key) == 32 and stat.S_IMODE(key_path.stat().st_mode) == 0o400,
                "oracle custody key is invalid")

    @contextlib.contextmanager
    def locked(self):
        fcntl.flock(self.lock.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(self.lock.fileno(), fcntl.LOCK_UN)

    def snapshot(self):
        previous = None
        rows = sorted(self.root.glob("route-*.json"))
        require(rows, "route journal is missing")
        for index, path in enumerate(rows):
            row = strict_json(ordinary(path))
            require(row["generation"] == index and row["authority_sha256"] == self.authority
                    and row["previous_route_sha256"] == (None if previous is None else digest(previous)),
                    "route history is incomplete or changed")
            previous = row
        inventory = strict_json(ordinary(self.root / "versions" / row["active"] / "manifest.json"))
        require(verify_inventory(self.root / "versions" / row["active"] / "source", inventory)
                == row["source_sha256"], "active version changed")
        return row

    def propose(self, expected_generation, patches, allowed_paths):
        with self.locked():
            current = self.snapshot()
            require(current["generation"] == uint(expected_generation), "stale version CAS")
            require(type(patches) is list and 1 <= len(patches) <= len(allowed_paths), "bounded replacement list required")
            names = [safe_name(item["path"]) for item in patches]
            require(len(names) == len(set(names)) and set(names) <= set(allowed_paths), "candidate escaped authorized paths")
            source = self.root / "versions" / current["active"] / "source"
            inventory = strict_json(ordinary(source.parent / "manifest.json"))
            payload = {"authority_sha256": self.authority, "parent_route_sha256": digest(current), "patches": patches}
            version = "v-" + digest(payload)
            destination = self.root / "versions" / version
            require(not destination.exists(), "candidate request was already materialized")
            copy_source(source, destination / "source", inventory)
            for item in patches:
                require(set(item) == {"path", "before_sha256", "utf8"} and type(item["utf8"]) is str,
                        "exact source replacement requires preimage and UTF-8 content")
                path = destination / "source" / item["path"]
                raw = ordinary(path)
                require(digest(raw) == hexsha(item["before_sha256"]), "candidate preimage changed")
                after = item["utf8"].encode("utf-8")
                require(0 < len(after) <= MAX_FILE, "candidate source extent invalid")
                mode = stat.S_IMODE(path.lstat().st_mode)
                path.unlink()
                write_new(path, after, mode)
            revised = source_inventory(destination / "source")
            save_new(destination / "manifest.json", revised)
            save_new(destination / "proposal.json", payload)
            return {"version": version, "source_sha256": digest(revised),
                    "requirement_sha256": self.authority, "parent_route_sha256": digest(current)}

    def adopt(self, expected_generation, version, authorization, *, oracle_receipt, oracle_sha256):
        with self.locked():
            current = self.snapshot()
            require(current["generation"] == uint(expected_generation), "stale version CAS")
            require(re.fullmatch(r"v-[0-9a-f]{64}", version or ""), "unregistered candidate version")
            root = self.root / "versions" / version
            proposal = strict_json(ordinary(root / "proposal.json"))
            inventory = strict_json(ordinary(root / "manifest.json"))
            source_sha = verify_inventory(root / "source", inventory)
            require(proposal["parent_route_sha256"] == digest(current)
                    and proposal["authority_sha256"] == self.authority, "candidate is not based on the active version")
            # Caller is the frozen independent oracle controller, never an MCP
            # argument supplied by the model. Exact receipt bytes are retained.
            require(digest(oracle_receipt) == hexsha(oracle_sha256), "oracle receipt bytes changed")
            proof = strict_json(oracle_receipt)
            mac = proof.pop("controller_hmac_sha256", None)
            require(type(mac) is str and hmac.compare_digest(mac,
                    hmac.new(self._oracle_key, encoded(proof), hashlib.sha256).hexdigest()),
                    "oracle receipt was not issued by this private independent controller")
            require(authorization == "independent_requirement_oracle"
                    and proof.get("authority_sha256") == self.authority
                    and proof.get("source_sha256") == source_sha
                    and proof.get("oracle_sha256") == self.requirement["oracle_sha256"]
                    and proof.get("phase") == "qualification"
                    and ("task_id" not in self.requirement or proof.get("task_id") == self.requirement["task_id"])
                    and proof.get("complete") is True and proof.get("passed") is True
                    and proof.get("termination_confirmed") is True,
                    "candidate/NDU/self-reported evidence cannot authorize a new requirement version")
            receipt_name = self.root / "authorizations" / (oracle_sha256 + ".json")
            if receipt_name.exists():
                require(ordinary(receipt_name) == oracle_receipt, "authorization identity collision")
            else:
                write_new(receipt_name, oracle_receipt)
            return self._route(current, version, source_sha, authorization, oracle_sha256)

    def _seal_oracle_result(self, result):
        """Controller-only capability; never exposed by the maintenance MCP API.

        Local custody is not third-party attestation. The oracle worker receives
        neither this key, the controller's filesystem root, nor expected outputs.
        """
        require(result.get("oracle_sha256") == self.requirement["oracle_sha256"]
                and result.get("authority_sha256") == self.authority
                and result.get("phase") == "qualification",
                "independent oracle does not match this requirement authority")
        sealed = copy.deepcopy(result)
        require("controller_hmac_sha256" not in sealed, "oracle result already sealed")
        sealed["controller_hmac_sha256"] = hmac.new(self._oracle_key, encoded(sealed), hashlib.sha256).hexdigest()
        return encoded(sealed) + b"\n"

    def _route(self, current, version, source_sha, authorization, receipt):
        result = {"generation": current["generation"] + 1, "active": version,
                  "previous": current["active"], "authority_sha256": self.authority,
                  "authorization": authorization, "source_sha256": source_sha,
                  "authorization_receipt_sha256": receipt, "previous_route_sha256": digest(current)}
        save_new(self.root / ("route-%06d.json" % result["generation"]), result)
        return result

    def rollback(self, expected_generation, retained_version):
        with self.locked():
            current = self.snapshot()
            require(current["generation"] == uint(expected_generation), "stale rollback CAS")
            prior = [strict_json(ordinary(p)) for p in sorted(self.root.glob("route-*.json"))]
            require(any(row["active"] == retained_version for row in prior), "rollback requires an actually retained routed version")
            root = self.root / "versions" / retained_version
            inventory = strict_json(ordinary(root / "manifest.json"))
            source_sha = verify_inventory(root / "source", inventory)
            return self._route(current, retained_version, source_sha, "explicit_retained_version_rollback", None)

    def close(self):
        self.lock.close()
