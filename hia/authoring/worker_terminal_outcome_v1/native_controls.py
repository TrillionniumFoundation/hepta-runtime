"""Finite four-outcome native ABI observations; no live manager or lease."""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import sys
import time
import traceback
import types

HELD = {}
def require(ok, message):
    if not ok:
        raise ValueError(message)
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def pin(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}
def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
def stamp(s):
    return tuple(getattr(s, k) for k in ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns"))
def fixed(ref):
    p = Path(ref["path"])
    s = p.lstat()
    require(p.is_absolute() and p.resolve(strict=True) == p and stat.S_ISREG(s.st_mode)
        and s.st_nlink == 1 and s.st_uid in (0, os.geteuid()) and not s.st_mode & 0o022
        and 0 <= s.st_size <= 4 << 20, "fixed bounded input custody differs: " + str(p))
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(fd)) == stamp(s), "opened input identity differs")
        parts = []; remaining = s.st_size
        while remaining:
            part = os.read(fd, min(65536, remaining))
            require(bool(part), "fixed input truncated")
            parts.append(part); remaining -= len(part)
        require(not os.read(fd, 1) and stamp(os.fstat(fd)) == stamp(p.lstat()) == stamp(s), "fixed input changed")
    finally:
        os.close(fd)
    raw = b"".join(parts)
    require(pin(raw) == {k: ref[k] for k in ("bytes", "sha256")}, "fixed input bytes differ: " + str(p))
    require(HELD.setdefault(str(p), (raw, stamp(s))) == (raw, stamp(s)), "held input changed")
    return raw
def module(ref, name):
    raw = fixed(ref)
    result = types.ModuleType(name); result.__file__ = ref["path"]
    exec(compile(raw, ref["path"], "exec", dont_inherit=True, optimize=0), result.__dict__)
    return result
def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        at = 0
        while at < len(raw):
            n = os.write(fd, raw[at:]); require(n > 0, "short evidence write"); at += n
        os.fsync(fd)
    finally:
        os.close(fd)
    ref = {"path": str(path), **pin(raw)}
    require(fixed(ref) == raw, "complete evidence readback differs")
    return ref

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-bytes", type=int, required=True)
    parser.add_argument("--plan-sha256", required=True)
    args = parser.parse_args(); os.umask(0o077)
    require(sys.platform == "linux" and os.uname().machine == "x86_64"
        and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize,
        "original isolated Linux x64 native control interpreter required")
    plan_ref = {"path": str(args.plan), "bytes": args.plan_bytes, "sha256": args.plan_sha256}
    plan = json.loads(fixed(plan_ref)); output = Path(plan["output"])
    calls_dir = output.parent / "policy-calls"; calls_dir.mkdir(mode=0o700)
    refusals_dir = output.parent / "transport-refusals"; refusals_dir.mkdir(mode=0o700)
    report = {"schema": "hepta.audit.unified-terminal-policy-native-abi.v1", "passed": False,
        "native_calls": [], "transport_controls": [], "manifest_controls": [],
        "cleanup_errors": [], "source_after": False, "synthetic_inputs_only": True,
        "kernel_objects_observed": False, "manager_invoked": False,
        "lease_acquired": False, "lease_released": False, "actual_worker_executed": False,
        "live_qualified": False, "whole_stack_closure": False, "release_qualified": False,
        "manager_installation_fixture_is_synthetic": True}
    policies = []; recorded = []; current_label = ["unassigned"]; primary = None
    try:
        new = module(plan["terminal_native"], "selected_terminal_native")
        old = module(plan["baseline_native"], "original_failure_native")
        protocol = module(plan["terminal_protocol"], "selected_terminal_protocol")
        baseline_protocol = module(plan["baseline_protocol"], "original_failure_protocol")
        success_protocol = module(plan["success_protocol"], "original_success_protocol")
        custody = module(plan["terminal_custody"], "selected_terminal_custody")
        fixtures = module(plan["original_fixtures"], "original_success_policy_fixtures")
        custody.p = protocol; custody.native = new
        require(new.SOURCE_SHA == plan["source_sha256"] and new.IMAGE_SHA == plan["image_sha256"]
            and new.COMPILER_SHA == plan["compiler_sha256"] and new.COMPILER_PROFILES == {new.PROFILE: new.COMPILER_SHA}
            and protocol.REQUEST_MAGIC == b"HHTURQ01" and protocol.RESULT_MAGIC == b"HHTURS01"
            and baseline_protocol.REQUEST_MAGIC == b"HHTFRQ01" and baseline_protocol.RESULT_MAGIC == b"HHTFRS01"
            and success_protocol.REQUEST_MAGIC == b"HHTSRQ01" and success_protocol.RESULT_MAGIC == b"HHTSRS01",
            "fixed source/image/compiler or separate wire domain differs")
        limits = ((resource.RLIMIT_AS, 256 << 20), (resource.RLIMIT_CPU, 10),
                  (resource.RLIMIT_STACK, 8 << 20), (resource.RLIMIT_CORE, 0))
        for kind, value in limits:
            resource.setrlimit(kind, (value, value))
            require(resource.getrlimit(kind) == (value, value), "original native resource limit differs")
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 0,
            "native dumpability boundary differs")
        report["limits"] = {"wall_owner_seconds": 20, "cleanup_seconds": 3, "address_bytes": 256 << 20,
            "cpu_seconds": 10, "stack_bytes": 8 << 20, "core_dumpable": False}
        deadline = time.monotonic() + 15
        for kind, loader in (("baseline", old), ("terminal", new)):
            ref = plan[kind + "_manifest"]; raw = fixed(ref); manifest = json.loads(raw)
            capture = {"selection": {"profile": manifest["profile"], "manifest": ref["path"],
                "manifest_sha256": sha(raw)}, "manifest_json": raw.decode()}
            policy = loader.Native(capture, deadline); policies.append(policy)
            original_call = policy.image.call
            def recorded_call(raw, out, work, original_call=original_call, kind=kind):
                index = len(recorded)
                entry = {"index": index, "case": current_label[0], "policy": kind, "returned": False}
                recorded.append(entry)
                entry["input"] = save(calls_dir / (str(index) + ".input.bin"), raw)
                cause = None
                try:
                    result = original_call(raw, out, work)
                    entry.update(returned=True, result_u64=result)
                    return result
                except BaseException as error:
                    cause = error; raise
                finally:
                    failures = []
                    for name, buffer in (("output", out), ("workspace", work)):
                        try:
                            entry[name] = save(calls_dir / (str(index) + "." + name + ".bin"), buffer.read())
                        except BaseException as error:
                            failures.append(error)
                    if failures:
                        entry["evidence_errors"] = [repr(error) for error in failures]
                        if cause is not None:
                            for error in failures: cause.add_note("native evidence: " + repr(error))
                        else:
                            raise failures[0]
            policy.image.call = recorded_call
        old_policy, policy = policies
        def packet(outcome, operation=1, prior=bytes(256), *, removed=False, baseline=False):
            raw = bytearray(fixtures.fixture(old.SOURCE_SHA if baseline else new.SOURCE_SHA,
                operation, prior, removed=removed))
            raw[:8] = b"HHTFRQ01" if baseline else b"HHTURQ01"
            values = {1: (0, 0, 7, 7), 2: (0, 1, (1 << 64) - 15, (1 << 64) - 15),
                      3: (1, 0, 124, (1 << 64) - 9), 4: (0, 0, 0, 0)}[outcome]
            for at, value in zip((96, 104, 112, 120), values): fixtures.put(raw, at, value)
            return bytes(raw)
        def call(label, raw, *, accept, outcome=0, operation=1, selected=policy, decoder=protocol,
                 custody_accept=None):
            current_label[0] = label
            result = selected.once(raw, deadline); value = decoder.result(result)
            require(value["version"] == 1 and value["authority_flags"] == [0, 0], "complete result fields differ")
            if accept:
                require(value["status"] == 0 and value["action"] == operation
                    and value["operation"] == operation and value["outcome"] == outcome,
                    "native outcome differs for " + label)
                require(result[64:96] == raw[256:288] and result[96:128] == raw[1664:1696]
                    and result[128:160] == raw[1856:1888] and result[160:192] == raw[1888:1920]
                    and result[192:224] == raw[320:352] and result[224:256] == raw[384:416],
                    "complete actual native result bindings differ")
            else:
                require(value["status"] != 0 and value["action"] == 0 and value["outcome"] == 0
                    and result[64:] == bytes(192), "invalid native fixture accepted: " + label)
            if selected is policy:
                expected = accept if custody_accept is None else custody_accept
                if expected:
                    require(custody.decision(result, raw, operation) == value, "actual selected decision differs")
                else:
                    try: custody.decision(result, raw, operation)
                    except ValueError: pass
                    else: raise ValueError("selected decision accepted rejected fixture: " + label)
            report["native_calls"].append({"case": label, "input": pin(raw), "output": pin(result),
                "policy_source_sha256": selected.pin, "accepted": accept, "operation": operation,
                "outcome": outcome, "custody_accepted": (accept if custody_accept is None else custody_accept)
                    if selected is policy else None, "result": value, "passed": True})
            return result
        originals = {}
        for outcome in (1, 2, 3, 4):
            retain = packet(outcome); retained = call("outcome %d retain" % outcome, retain, accept=True, outcome=outcome)
            consume = packet(outcome, 2, retained)
            consumed = call("outcome %d consume" % outcome, consume, accept=True, outcome=outcome, operation=2)
            call("outcome %d removed original unit consume" % outcome,
                packet(outcome, 2, retained, removed=True), accept=True, outcome=outcome, operation=2)
            require(call("outcome %d exact replay" % outcome, consume, accept=True, outcome=outcome, operation=2)
                == consumed, "stateless identical replay differs")
            originals[outcome] = (retain, retained, consume, consumed)
        retain, retained, consume, consumed = originals[4]
        rows = fixtures.refusal_cases(retain, consume)
        require(len(rows) == 129, "original refusal inventory differs")
        exceptions = [name for name, _ in rows if name == "op1 non-success 104=1"]
        require(exceptions == ["op1 non-success 104=1"], "only original cancellation-zero retain changes domain")
        for label, raw in rows:
            if label == exceptions[0]:
                call("preserved cancellation with code zero", raw, accept=True, outcome=2)
            else:
                call("original refusal: " + label, raw, accept=False, operation=int.from_bytes(raw[16:24], "little"))
        report["original_refusal_inventory"] = {"total": 129, "retained_refusals": 128,
            "explicit_original_failure_domain_acceptance": exceptions}
        for value in (1, 255, (1 << 64) - 1, (1 << 64) - 64):
            changed = bytearray(retain)
            for at in (112, 120): fixtures.put(changed, at, value)
            call("nonzero bounded code %d is failure only" % value, bytes(changed), accept=True, outcome=1)
        for label, changes in (
            ("conflicting timeout and cancellation", {96: 1, 104: 1, 112: 124, 120: 124}),
            ("timeout flag not boolean", {96: 2}), ("cancel flag not boolean", {104: 2}),
            ("timeout wrong code", {96: 1, 112: 125, 120: 125}),
            ("code outside positive range", {112: 256, 120: 256}),
            ("code outside negative range", {112: (1 << 64) - 65, 120: (1 << 64) - 65}),
            ("normal mismatched child code", {112: 7, 120: 0}),
            ("cancel mismatched child code", {104: 1, 112: 7, 120: 0}),
            ("missing authoritative field", {40: protocol.flag(None)}),
            ("missing complete streams field", {64: protocol.flag(None)}),
            ("missing exit code field", {112: protocol.signed(None)}),
            ("missing wait errno field", {216: protocol.number(None)}),
            ("missing witness protocol", {240: protocol.number(None)}),
        ):
            changed = bytearray(retain)
            for at, value in changes.items(): fixtures.put(changed, at, value)
            call(label, bytes(changed), accept=False)
        for outcome in (1, 2, 3, 4):
            a, b, c, d = originals[outcome]
            for wrong in (1, 2, 3, 4):
                if wrong == outcome: continue
                changed = bytearray(c); fixtures.put(changed, 2080, wrong)
                call("outcome %d refuses retained claim %d" % (outcome, wrong), bytes(changed), accept=False, operation=2)
            for magic in (b"HHTFRQ01", b"HHTSRQ01"):
                changed = magic + a[8:]
                call("outcome %d refuses request %s" % (outcome, magic.decode()), changed, accept=False)
            for magic in (b"HHTFRS01", b"HHTSRS01"):
                changed = bytearray(c); changed[2048:2056] = magic
                call("outcome %d refuses retention %s" % (outcome, magic.decode()), bytes(changed), accept=False, operation=2)
        for relative in (0, 32, 64, 96, 128, 160, 192, 224):
            changed = bytearray(retain)
            for base in (256, 704, 2304): changed[base + relative:base + relative + 32] = bytes(32)
            call("all equal missing binding %d" % relative, bytes(changed), accept=False)
        changed = bytearray(retain)
        for at in (1888, 1920, 1952): changed[at:at + 32] = bytes.fromhex("77" * 32)
        call("equal foreign source digest refused by selected custody", bytes(changed), accept=True,
            outcome=4, custody_accept=False)
        for outcome in (1, 2, 3):
            a = packet(outcome, baseline=True)
            b = call("original failure outcome %d retain" % outcome, a, accept=True, outcome=outcome,
                selected=old_policy, decoder=baseline_protocol)
            c = packet(outcome, 2, b, baseline=True)
            d = call("original failure outcome %d consume" % outcome, c, accept=True, outcome=outcome,
                operation=2, selected=old_policy, decoder=baseline_protocol)
            call("original failure outcome %d removed consume" % outcome,
                packet(outcome, 2, b, baseline=True, removed=True), accept=True, outcome=outcome, operation=2,
                selected=old_policy, decoder=baseline_protocol)
            require(call("original failure outcome %d replay" % outcome, c, accept=True, outcome=outcome,
                operation=2, selected=old_policy, decoder=baseline_protocol) == d, "old exact replay differs")
            for magic in (b"HHTURQ01", b"HHTSRQ01"):
                call("original failure outcome %d refuses %s" % (outcome, magic.decode()), magic + a[8:],
                    accept=False, selected=old_policy, decoder=baseline_protocol)
        call("original failure still rejects normal zero", packet(4, baseline=True), accept=False,
            selected=old_policy, decoder=baseline_protocol)
        def refusal(label, raw, invoke):
            path = refusals_dir / (str(len(report["transport_controls"])) + ".bin")
            ref = save(path, raw)
            try: invoke()
            except ValueError as error:
                report["transport_controls"].append({"case": label, "input": ref,
                    "rejected": True, "exception": type(error).__name__, "message": str(error)})
            else:
                raise ValueError("invalid transport value accepted: " + label)
        for label, decoder, raw in (
            ("failure decoder refuses unified result", baseline_protocol.result, retained),
            ("success decoder refuses unified result", success_protocol.result, retained),
            ("unified decoder refuses failure result", protocol.result, b"HHTFRS01" + retained[8:]),
            ("unified decoder refuses success result", protocol.result, b"HHTSRS01" + retained[8:]),
            ("failure decoder refuses success result", baseline_protocol.result, b"HHTSRS01" + retained[8:]),
            ("success decoder refuses failure result", success_protocol.result, b"HHTFRS01" + retained[8:]),
        ):
            refusal(label, raw, lambda decoder=decoder, raw=raw: decoder(raw))
        for label, raw in (("short result", retained[:-1]), ("oversized result", retained + b"\0"),
            ("failure result magic", b"HHTFRS01" + retained[8:]), ("success result magic", b"HHTSRS01" + retained[8:])):
            refusal(label, raw, lambda raw=raw: custody.decision(raw, retain, 1))
        for at, value in ((8, 0), (8, 2), (16, 1), (24, 0), (24, 2), (32, 0), (32, 5),
                          (40, 0), (40, 2), (48, 1), (56, 1)):
            raw = bytearray(retained); fixtures.put(raw, at, value); raw = bytes(raw)
            refusal("wrong result field %d=%d" % (at, value), raw, lambda raw=raw: custody.decision(raw, retain, 1))
        for at in (64, 160, 192, 224):
            raw = bytearray(retained); raw[at] ^= 1; raw = bytes(raw)
            refusal("wrong result binding %d" % at, raw, lambda raw=raw: custody.decision(raw, retain, 1))
        for size, capacity, workspace in ((3007, 320, 64), (3009, 320, 64), (3008, 255, 64), (3008, 320, 63)):
            raw = (retain + bytes(1))[:size]
            out, work = new.Buffer(capacity), new.Buffer(workspace)
            try:
                ctypes.memset(out.address, 0xa5, out.size); ctypes.memset(work.address, 0x5a, work.size)
                label = "ABI extent " + str((size, capacity, workspace)); current_label[0] = label
                returned = policy.image.call(raw, out, work)
                require(returned == 0xfffffffd and out.read() == b"\xa5" * capacity
                    and work.read() == b"\x5a" * workspace, "original ABI rejection changed buffers")
                report["native_calls"].append({"case": label, "input": pin(raw), "output": pin(out.read()),
                    "workspace": pin(work.read()), "returncode": returned, "accepted": False, "passed": True})
            finally:
                out.close(); work.close()
        original_manifest = json.loads(fixed(plan["terminal_manifest"]))
        bad = []
        for key in ("schema", "profile", "compiler_sha256"):
            value = dict(original_manifest); value[key] = "foreign"; bad.append(("foreign " + key, value))
        for key in ("cold_qualified", "whole_stack_closure"):
            value = dict(original_manifest); value[key] = True; bad.append(("false authority changed " + key, value))
        value = dict(original_manifest); del value["manager_installation"]; bad.append(("missing manager member", value))
        value = dict(original_manifest); value["unexpected"] = False; bad.append(("unknown manifest field", value))
        for key in ("policy_source", "policy_image", "compiler_input", "compiler_output", "compiler_receipt"):
            value = dict(original_manifest); value[key] = dict(value[key], sha256="00" * 32)
            bad.append(("wrong actual member pin " + key, value))
        for index, (label, value) in enumerate(bad):
            raw = new.canonical(value); ref = save(refusals_dir / ("manifest-%d.json" % index), raw)
            capture = {"selection": {"profile": new.PROFILE, "manifest": ref["path"], "manifest_sha256": sha(raw)},
                       "manifest_json": raw.decode()}
            constructed = None
            try:
                constructed = new.Native(capture, deadline)
            except ValueError as error:
                report["manifest_controls"].append({"case": label, "manifest": ref, "rejected": True,
                    "exception": type(error).__name__, "message": str(error)})
            else:
                raise ValueError("invalid manifest admitted: " + label)
            finally:
                if constructed is not None: constructed.close()
        require(len(report["native_calls"]) == len(recorded)
            and len({r["case"] for r in report["native_calls"]}) == len(recorded), "complete once-only call accounting differs")
        report["original_failure_preserved"] = True
        report["normal_nonzero_cannot_claim_success"] = True
        report["outcomes_observed"] = [1, 2, 3, 4]
        report["selected_native_source"] = plan["terminal_native"]
        report["selected_protocol_source"] = plan["terminal_protocol"]
        report["selected_decision_source"] = plan["terminal_custody"]
        report["passed"] = True
    except BaseException as error:
        primary = error; report["failure"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        for policy in reversed(policies):
            try: policy.inputs.recheck()
            except BaseException as error:
                report["passed"] = False; report["cleanup_errors"].append(repr(error))
                if primary is not None: primary.add_note(repr(error))
                else: primary = error
            try: policy.close()
            except BaseException as error:
                report["passed"] = False; report["cleanup_errors"].append(repr(error))
                if primary is not None: primary.add_note(repr(error))
                else: primary = error
        try:
            for path, (raw, identity) in tuple(HELD.items()):
                require(fixed({"path": path, **pin(raw)}) == raw and stamp(Path(path).lstat()) == identity,
                    "complete original source or native evidence changed")
            report["source_after"] = True
        except BaseException as error:
            report["passed"] = False; report["cleanup_errors"].append(repr(error))
            if primary is not None: primary.add_note(repr(error))
            else: primary = error
        report["complete_native_buffers"] = recorded
        save(output, wire(report))
    if primary is not None: raise primary
    print(wire({"passed": report["passed"], "native_calls": len(report["native_calls"]),
        "transport_controls": len(report["transport_controls"]), "manifest_controls": len(report["manifest_controls"]),
        "source_after": report["source_after"], "synthetic_inputs_only": True,
        "manager_invoked": False, "lease_released": False, "whole_stack_closure": False}).decode(), end="")

if __name__ == "__main__":
    main()
