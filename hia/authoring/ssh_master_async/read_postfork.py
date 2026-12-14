#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read actual post-fork wait custody, retaining every complete preceding gate."""
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import types

PRIOR = dict(bytes=21654, sha256="814fc0547a32e2fa50c7e759c88193c6a306bad253d37338da241371c48a552d")
U = lambda raw, offset=0: struct.unpack_from("<Q", raw, offset)[0]
MAX = (1 << 64) - 1
WAIT, KEEP, STAMP, INVALID, SHORT = 0xFFFFFFDF, 0xFFFFFFDE, 0xFFFFFFDD, 0xFFFFFFFF, 0xFFFFFFFE


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def changes(raw, pairs):
    text, records = raw.decode(), []
    for row in pairs:
        before, after, *counts = row
        count = counts[0] if counts else 1
        assert before != after and text.count(before) == count and after not in text, before
        text = text.replace(before, after)
        records.append(dict(before=before, after=after, count=count))
    inverse = text
    for row in reversed(records):
        assert inverse.count(row["after"]) == row["count"]
        inverse = inverse.replace(row["after"], row["before"])
    assert inverse.encode() == raw
    return text.encode(), dict(original=pin(raw), derived=pin(text.encode()), changes=records,
                               complete_prior_inverse_exact=True)


def prior_reader(folder):
    path = Path(folder) / "read_spawn_error.py"
    raw = path.read_bytes()
    assert pin(raw) == PRIOR
    module = types.ModuleType("postfork_complete_original_reader")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module, raw


def method(raw, name):
    node = next(n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef) and n.name == name)
    return "".join(raw.decode().splitlines(keepends=True)[node.lineno - 1:node.end_lineno]).encode()


def derived_module(old, raw, name, **overrides):
    module = types.ModuleType(name)
    module.__dict__.update(old.__dict__)
    module.__dict__.update(overrides)
    exec(compile(raw, name + ".py", "exec", dont_inherit=True), module.__dict__)
    return module


def parent_reader(folder):
    old, _ = prior_reader(folder)
    return old.parent_reader(folder)


def postfork_wait_origin(capture):
    """Independently bind all 160 new bytes and the entire terminal child."""
    assert len(capture) == 143264
    master = capture[140672:141184]
    effects = capture[141952:142464]
    terminal = capture[142464:142560]
    accepted = capture[142720:143104]
    witness = capture[143104:143264]
    original = witness[64:]
    assert witness[:8] == b"HSPFW001" and U(witness, 8) == 1 and U(witness, 24) == 96
    assert tuple(U(witness, n) for n in (32, 40, 48, 56)) == (
        U(effects, 376), U(capture, 40), U(capture, 32), U(effects, 8))
    assert tuple(U(witness, n) for n in (40, 48, 56)) == tuple(U(accepted, n) for n in (16, 24, 32))
    assert U(witness, 32) == U(accepted, 40) and U(witness, 32) > 0
    pid = U(original)
    assert 0 < pid <= 2147483647 and U(witness, 16) == U(original, 40) == pid
    assert U(original, 8) == U(effects, 8) + 250128 and U(original, 16) == U(master, 48)
    assert U(original, 24) == 1 and U(original, 32) == 0
    stderr, pidfd = U(original, 48), U(original, 56)
    assert stderr <= 2147483647 and pidfd != stderr
    assert pidfd == MAX or pidfd <= 2147483647
    assert U(original, 64) == 127 << 8 and U(original, 72) == U(master, 240)
    assert 1 <= U(original, 72) <= 4095 and not any(original[80:])
    for offset in range(0, 96, 8):
        expected = U(original, offset)
        if offset in (0, 8, 40):
            expected = 0
        if offset in (48, 56):
            expected = MAX
        assert U(terminal, offset) == expected
    return dict(original_pid=pid, original_wait_return=U(witness, 16), original_wait_status=U(original, 64),
                complete_original_child_bytes=96, terminal_child_projection_exact=True,
                actual_admitted_ticket=U(witness, 32))


def acceptance_function(folder, postfork):
    old, raw = prior_reader(folder)
    original = method(raw, "accepted_spawn_origin")
    edits = [('a=e["input"];assert len(a)==143104', 'a=e["input"];assert len(a)==143264')]
    if postfork:
        edits.extend([
            (' assert len(child)==96 and all(U(child,k)==(MAX if k in (48,56) else U(m,240) if k==72 else 0) for k in range(0,96,8))\n',
             ' postfork_wait_origin(a)\n'),
            ('full_original_parent_hia_ack_bound=True,no_child_ever_forked=True)',
             'full_original_parent_hia_ack_bound=True,original_postfork_wait_bound=True)')])
    source, relation = changes(original, edits)
    namespace = derived_module(old, source, "postfork_acceptance" if postfork else "extended_prefork_acceptance",
                               postfork_wait_origin=postfork_wait_origin)
    return namespace.accepted_spawn_origin, source, relation


def origin_function(folder):
    old, _ = prior_reader(folder)
    _, source, prior = old.origin_function(folder)
    source, relation = changes(source, [
        ('assert len(a)==143104', 'assert len(a)==143264'),
        ('    if U(m,184)!=0 or U(v,376)==0:assert not any(a[142720:])\n',
         '    if U(m,184)!=0 or U(v,376)==0:assert not any(a[142720:143104])\n'
         '    if U(child,24)!=1 or U(m,184)!=0 or U(v,376)==0:assert not any(a[143104:])\n')])
    prefork, prefork_source, prefork_relation = acceptance_function(folder, False)
    postfork, postfork_source, postfork_relation = acceptance_function(folder, True)
    def accepted_origin(event, parents, worker, identity):
        capture = event["input"]
        assert len(capture) == 143264
        if U(capture, 142464 + 24) == 1:
            return postfork(event, parents, worker, identity)
        assert not any(capture[143104:])
        return prefork(event, parents, worker, identity)
    namespace = types.ModuleType("postfork_complete_extended_origin")
    namespace.__dict__.update(U=U, MAX=MAX, WAIT=WAIT, STAMP=STAMP, accepted_spawn_origin=accepted_origin)
    exec(compile(source, "postfork_extended_origin.py", "exec", dont_inherit=True), namespace.__dict__)
    relation.update(prior=prior, original_pre_fork_acceptance=prefork_relation,
                    postfork_acceptance=postfork_relation, original_pre_fork_source=pin(prefork_source),
                    postfork_source=pin(postfork_source), complete_source_reader=PRIOR)
    return namespace.extended_origin, source, relation


def custody_functions(folder):
    old, _ = prior_reader(folder)
    _, source, prior = old.custody_functions(folder)
    source, relation = changes(source, [
        ("581760", "582080"), ("(143104,147456,256)", "(143264,147456,256)"),
        ("n,w,o=143104,147456,256", "n,w,o=143264,147456,256"),
        ('e["after_work"][128:143232]', 'e["after_work"][128:143392]')])
    origin, origin_source, origin_relation = origin_function(folder)
    namespace = types.ModuleType("postfork_complete_custody_reader")
    namespace.__dict__.update(U=U, struct=struct, extended_origin=origin)
    exec(compile(source, "postfork_complete_custody_reader.py", "exec", dont_inherit=True), namespace.__dict__)
    relation.update(prior=prior, origin_relation=origin_relation, origin_source=pin(origin_source),
                    original_complete_root_parent_guard_bodies_preserved=True,
                    original_44_refusals_preserved=True, appended_original_wait_bytes=160)
    return namespace, source, relation


def extended_reader(folder):
    old, _ = prior_reader(folder)
    reader = old.prior_reader(folder)
    reader.custody_functions = custody_functions
    return reader


def facade(context):
    return types.SimpleNamespace(compiler=context.compiler,
        manifests=dict(context.manifests, prequeue_custody=context.manifests["postfork_custody"],
                       spawn_error_custody=context.manifests["postfork_custody"]))


def inspect_original(context, *args):
    return extended_reader(Path(__file__).parent).inspect_original(facade(context), *args)


def inspect_additional(context, *args):
    return extended_reader(Path(__file__).parent).inspect_additional(facade(context), *args)


def native_refusal(module, event, label, expected=INVALID):
    with module.session(output_capacity=len(event["output"]), workspace_capacity=len(event["work"])) as session:
        ctypes.memmove(session._workspace, event["work"], len(event["work"]))
        ctypes.memmove(session._output, event["output"], len(event["output"]))
        result, output, workspace = session.invoke_raw(event["input"])
    assert (result, output, workspace) == (expected, event["output"], event["work"]), label
    return dict(name=label, rejected_without_state_or_output_change=True)


def wait_mutations(capture):
    assert len(capture) == 143264
    x = 143104
    rows = []
    # The FD words are checked against their domains here. Their exact physical
    # identities are independently checked against real pipe/close trace rows.
    for offset in (0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 128, 136, 144, 152):
        rows.append(("changed-original-wait-word-" + str(offset), x + offset, U(capture, x + offset) ^ 1))
    rows.extend((("invalid-original-stderr", x + 112, MAX),
                 ("aliased-original-pidfd", x + 120, U(capture, x + 112))))
    assert len(rows) == 20 and all(U(capture, offset) != value for _, offset, value in rows)
    return rows


def original_guard_function(folder, postfork):
    old, raw = prior_reader(folder)
    source = method(raw, "accepted_guard_controls")
    edits = [('assert len(first["input"])==143104', 'assert len(first["input"])==143264')]
    if postfork:
        edits.extend([
            ('("postfork-exec-failure-owner",142464+16,8)',
             '("postfork-exec-failure-owner",142464+16,U(first["input"],142464+16)^1)'),
            ('("postfork-exec-failure-reaped",142464+24,1)',
             '("postfork-exec-failure-reaped",142464+24,0)')])
    source, relation = changes(source, edits)
    namespace = derived_module(old, source, "postfork_domain_original_refusals")
    return namespace.accepted_guard_controls, source, relation


def accepted_guard_controls(module, rows):
    original, _, _ = original_guard_function(Path(__file__).parent, False)
    result = original(module, rows)
    for offset in (143104, 143256):
        event = dict(rows[0])
        raw = bytearray(event["input"])
        assert not any(raw[143104:])
        struct.pack_into("<Q", raw, offset, 1)
        event["input"] = bytes(raw)
        result.append(native_refusal(module, event, "pre-fork-refuses-postfork-tail-" + str(offset)))
    return result


def postfork_guard_controls(module, rows):
    original, _, _ = original_guard_function(Path(__file__).parent, True)
    result = original(module, rows)
    first, verify = rows[:2]
    for label, offset, value in wait_mutations(first["input"]):
        event = dict(first)
        raw = bytearray(event["input"])
        struct.pack_into("<Q", raw, offset, value)
        event["input"] = bytes(raw)
        result.append(native_refusal(module, event, label))
    event = dict(first)
    event["input"] = event["input"][:143104] + bytes(160)
    result.append(native_refusal(module, event, "missing-entire-original-wait"))
    for offset in (128 + 143104 + 16, 128 + 143104 + 159):
        event = dict(verify)
        workspace = bytearray(event["work"])
        workspace[offset] ^= 1
        event["work"] = bytes(workspace)
        result.append(native_refusal(module, event, "changed-retained-wait-" + str(offset)))
    return result


def failed_function(folder, postfork):
    old, raw = prior_reader(folder)
    source = method(raw, "inspect_failed")
    edits = [
        ('q["input"][142720:]==witness', 'q["input"][142720:143104]==witness'),
    ]
    if postfork:
        edits.extend([
            ('expected=case_program.spawn_error_cases()', 'expected=case_program.postfork_cases()'),
            ('report["status"]=="ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED"',
             'report["status"]=="POSTFORK_NINE_CASES_EXECUTED"'),
            ('==(6,3,0,parameters["hazard"])', '==(7,3,0,parameters["hazard"])'),
            ('kernel=case_program.spawn_error_trace(capsule,case["result"],parameters)',
             'kernel=case_program.postfork_trace(capsule,case["result"],parameters)'),
            ('schema="hepta.runtime.accepted-spawn-error-complete-read.v1",status="ACCEPTED_SPAWN_ERROR_NINE_READ_PASS"',
             'schema="hepta.runtime.postfork-spawn-complete-read.v1",status="POSTFORK_NINE_READ_PASS"'),
            ('retained_pre_fork_failure_roots=6', 'retained_postfork_failure_roots=6'),
            ('actual_failed_pipe_calls=6,actual_failed_fork_calls=3',
             'actual_failed_execve_calls=9,actual_confirmed_original_waits=9'),
            ('accepted_spawn_failure_before_fork_qualified=True', 'post_fork_exec_failure_qualified=True'),
            ('post_fork_exec_failure_qualified=False,complete_master_async_integrated=False',
             'pre_fork_failure_domains_replaced=False,complete_master_async_integrated=False')])
    source, relation = changes(source, edits)
    namespace = derived_module(old, source, "postfork_complete_failed_case_reader" if postfork else "postfork_complete_prefork_reader",
        custody_functions=custody_functions, origin_function=origin_function,
        accepted_guard_controls=postfork_guard_controls if postfork else accepted_guard_controls)
    return namespace.inspect_failed, source, relation


def inspect_failed(context, *args):
    read, _, relation = failed_function(Path(__file__).parent, False)
    result = read(facade(context), *args)
    result["postfork_receiver_original_nine_reader_relation"] = relation
    return result


def postfork_reader_mutations(seed, origin):
    original, parents, worker, identity = seed
    result = []
    for label, offset, value in wait_mutations(original["input"]):
        event = dict(original)
        raw = bytearray(event["input"])
        struct.pack_into("<Q", raw, offset, value)
        event["input"] = bytes(raw)
        try:
            origin(event, parents, worker, identity)
        except (AssertionError, ValueError, KeyError, IndexError, struct.error):
            result.append(dict(name=label, rejected=True))
        else:
            raise AssertionError("postfork wait reader accepted mutation: " + label)
    assert len(result) == 20
    return result


def trace_refusals(case_program, capsule, result, parameters):
    """Counterfactual observations only, after the actual full trace passed."""
    parser = case_program.trace_lines
    rows = parser(capsule.trace)
    actual = case_program.postfork_trace(capsule, result, parameters)
    pid, tid = actual["actual_forked_child"], capsule.worker_identity["worker_tid"]
    main = capsule.worker_identity["main_tid"]
    mutations = []
    def removed(label, predicate):
        selected = [i for i, row in enumerate(rows) if predicate(*row)]
        assert selected, label
        mutations.append((label, [row for i, row in enumerate(rows) if i not in selected]))
    removed("missing-original-fork", lambda owner, body: owner == tid and body.startswith("fork("))
    removed("missing-original-wait", lambda owner, body: owner == tid and body.startswith("wait4("))
    removed("missing-actual-exec-error", lambda owner, body: owner == pid and body.startswith("execve("))
    removed("missing-confirmed-group", lambda owner, body: owner == pid and body.startswith("getpgrp("))
    removed("missing-private-kernel-error-control", lambda owner, body: owner == main and body.startswith("seccomp("))
    removed("missing-original-pipe-close", lambda owner, body: owner == tid and body.startswith("close("))
    index = next(i for i, (owner, body) in enumerate(rows) if owner == tid and body.startswith("wait4(") and body.endswith("= " + str(pid)))
    changed = list(rows)
    changed[index] = (tid, rows[index][1].replace("WEXITSTATUS(s) == 127", "WEXITSTATUS(s) == 0"))
    assert changed != rows
    mutations.append(("wrong-confirmed-exit-status", changed))
    changed = list(rows)
    changed[index] = (tid, rows[index][1].replace("wait4(" + str(pid), "wait4(" + str(pid + 1), 1))
    mutations.append(("foreign-original-wait", changed))
    refused = []
    for label, changed in mutations:
        try:
            case_program.trace_lines = lambda path, observed=changed: observed
            try:
                case_program.postfork_trace(capsule, result, parameters)
            except (AssertionError, ValueError, KeyError, IndexError, struct.error):
                refused.append(dict(name=label, rejected=True))
            else:
                raise AssertionError("postfork kernel reader accepted mutation: " + label)
        finally:
            case_program.trace_lines = parser
    assert len(refused) == 8 and case_program.trace_lines is parser
    return refused


def inspect_postfork(context, area, driver, root_reader, parent_journal_reader, trace_reader, case_program):
    folder = Path(__file__).parent
    read, _, relation = failed_function(folder, True)
    result = read(facade(context), area, driver, root_reader, parent_journal_reader, trace_reader, case_program)
    assert result["status"] == "POSTFORK_NINE_READ_PASS" and len(result["cases"]) == 9
    origin, _, _ = origin_function(folder)
    ext, _, _ = custody_functions(folder)
    prior, _, _ = parent_reader(folder)
    report = json.loads(driver.read(area / "worker-report.json"))
    mutations = None
    for case, parameters in zip(report["cases"], case_program.postfork_cases(), strict=True):
        location = area / case["name"]
        wait = driver.read(location / "postfork-wait.bin")
        assert len(wait) == 160 and wait == driver.read(location / "postfork-wait-terminal.bin")
        identity = json.loads(driver.read(location / "owned-identity.json"))
        parents = parent_journal_reader.records(driver.read(location / "owned-parent.bin"))
        worker = driver.read(location / "owned-worker-terminal.bin")
        records = ext.records(driver.read(location / "owned-custody.bin"), prior)
        if parameters["hazard"]:
            assert len(records) == 3 and all(event["input"][143104:] == wait for event in records)
            if mutations is None:
                mutations = postfork_reader_mutations((records[0], parents, worker, identity), origin)
        else:
            assert not records
        capsule = types.SimpleNamespace(folder=location, trace=location / "native.trace", worker_identity=identity)
        refused = trace_refusals(case_program, capsule, case["result"], parameters)
        matched = next(row for row in result["cases"] if row["name"] == case["name"])
        matched["complete_wait_witness"] = pin(wait)
        matched["actual_kernel_observation_refusals"] = refused
    assert mutations is not None and len(mutations) == 20
    result.update(postfork_reader_relation=relation, additional_wait_reader_refusals=mutations,
                  complete_original_wait_snapshots_bound=True, actual_kernel_refusals=9 * 8,
                  original_all_time_limits_unchanged=True)
    return result
