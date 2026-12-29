#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Synthetic wire boundaries and actual private file/lock/child controls.

No test creates a selected Worker, native policy decision, manager installation,
or stock-kernel qualification. Synthetic records only exercise the observer.
"""
from __future__ import annotations

import copy
import errno
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
import uuid

path = Path(__file__).with_name("hia_installed_terminal_lifecycle.py")
spec = importlib.util.spec_from_file_location("terminal_business_controls", path)
business = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), business.__dict__)
wire, canonical, digest = business.wire, business.canonical, business.digest
BOOT = "1474831f-e262-46b7-ab47-75820606b258"
NONCE = "ab" * 16
INVOCATION = "cd" * 16
PARENT_INVOCATION = "ef" * 16


def configuration():
    return {"state_dir": "/controller/scene.controller-state", "controller_workspace_roots": ["/controller/scene"],
        "hosts": {"worker": {"ssh_target": "hia-legacy-stock-operator", "remote_state_dir": "/private/owner-state",
            "platform": "linux", "execution_mode": "operator", "allow_execute": True, "allow_write": True,
            "allow_job_network": True, "allow_detached_fallback": False,
            "allowed_read_path_prefixes": ["/installation", "/private", "/source"],
            "allowed_write_path_prefixes": ["/private"]}},
        "hia_worker": {"host": "worker", "python_executable": "/installation/a/hia-agent-worker",
            "working_directory": "/source", "state_root": "/private/worker-state", "artifact_roots": [],
            "worker_sha256": "1" * 64, "backend_sha256": "2" * 64, "catalog_sha256": "3" * 64,
            "native_helpers_sha256": "4" * 64, "native_helpers_manifest": "/installation/a/worker.json",
            "worker_release_manifest": "/private/subject.json", "worker_release_sha256": "5" * 64,
            "worker_release_ledger_config": "/private/ledger.json", "worker_release_ledger_sha256": "6" * 64,
            "timeout_seconds": 120, "memory_max_bytes": 1 << 30},
        "hia_worker_terminal": {"profile": business.PROFILE, "manifest": "/private/policy.json", "manifest_sha256": "7" * 64}}


def frozen_fixture():
    config = configuration()
    manifest = {"schema": "hepta.hia.worker-terminal-outcome-native-manifest.v1", "profile": business.PROFILE,
        "compiler_sha256": business.COMPILER_SHA256, "cold_qualified": False, "whole_stack_closure": False}
    for name in ("policy_source", "policy_image", "compiler_input", "compiler_output", "compiler_receipt", "manager_installation"):
        manifest[name] = {"path": "/synthetic/" + name, "sha256": digest(name.encode())}
    manifest["policy_source"]["sha256"] = business.SOURCE_SHA256
    manifest["policy_image"]["sha256"] = business.IMAGE_SHA256
    manifest_raw = canonical(manifest)
    config["hia_worker_terminal"]["manifest_sha256"] = digest(manifest_raw)
    profile = config["hia_worker"]
    inventory = {"files": [{"path": "synthetic-wire-control-only"}], "directories": [{"path": ""}]}
    subject = {"schema": "hepta.hia.worker-release-subject.v1",
        "profile": "linux-x86_64-native-worker-operator-snapshot-v1", "selection_kind": "operator-pinned-manifest-v1",
        "collection": {"format": "HIASET01", "bytes": 128, "volumes": 1, "members": 1, "sha256": "a" * 64},
        "worker": {"installation_root": "/installation/a", "inventory": inventory, "inventory_sha256": digest(canonical(inventory))},
        "identity": {name: profile[name] for name in (*business.gate.PIN_FIELDS, "native_helpers_sha256")},
        "artifact_roots": [], "profile_overrides": {name: profile[name] for name in business.prep.OVERRIDE_FIELDS}}
    subject_raw = canonical(subject)
    profile["worker_release_sha256"] = digest(subject_raw)
    ledger = {name: {"path": "/synthetic/ledger/" + name, "sha256": digest(name.encode())}
              for name in ("helper", "policy_image", "policy_source")}
    ledger["modules"] = {"synthetic": {"path": "/synthetic/ledger/module", "sha256": "e" * 64}}
    ledger_raw = canonical(ledger)
    profile["worker_release_ledger_sha256"] = digest(ledger_raw)
    arguments = {"section": "manifest", "observation_key": "boundary/original"}
    body = {"schema": "hia-agent-worker-request-v1", "tool": "hia_describe", "arguments": arguments,
            "profile_sha256": digest(wire(profile)), "catalog_sha256": profile["catalog_sha256"]}
    body["request_sha256"] = digest(wire(body))
    key = "hia-agent-" + digest(wire({"tool": "hia_describe", "key": arguments["observation_key"]}))
    argv = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", profile["state_root"]]
    for name in business.gate.PIN_FIELDS:
        argv.extend(["--expected-" + name.replace("_", "-"), profile[name]])
    argv.extend(["--native-helpers-manifest", profile["native_helpers_manifest"],
                 "--expected-native-helpers-sha256", profile["native_helpers_sha256"], "--request-json-stdin"])
    native = {"args": argv, "cpu_quota_percent": 100, "cwd": profile["working_directory"],
        "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": digest(wire(arguments))},
        "executable": profile["python_executable"], "host": "worker", "memory_max_bytes": 1 << 30,
        "nice": 0, "stdin": canonical(body).decode(), "timeout_seconds": 120}
    authority = business.prep.authority(config)
    value = {"schema": "hepta.hia.worker-release-request-owner.v1", "job_id": "original", "owner_key": key,
        "authority": authority, "tool": "hia_describe", "transport_arguments": arguments,
        "prepared": {"worker": body, "profile": profile, "params": {**native, "idempotency_key": key}},
        "capture": {"subject_json": subject_raw.decode(), "subject_sha256": digest(subject_raw), "profile_json": wire(profile).decode()},
        "ledger": {"config_path": profile["worker_release_ledger_config"], "config_sha256": digest(ledger_raw), "config_json": ledger_raw.decode()},
        "lease_subject": {"subject_sha256": digest(subject_raw), "collection_sha256": subject["collection"]["sha256"],
            "inventory_sha256": subject["worker"]["inventory_sha256"], "authority_sha256": digest(wire(authority))},
        "terminal": {"selection": config["hia_worker_terminal"], "manifest_json": manifest_raw.decode()}, "manager_scope": business.SCOPE}
    job = {"id": "original", "idempotency_key": key, "request_digest": digest(wire(native)),
           "remote_job_dir": "/private/owner-state/jobs/original", "unit": "hepta-runtime-job-original"}
    raw = canonical(value)
    _, binding, query = business.frozen_binding(raw, job, config, subject_raw, ledger_raw, manifest_raw)
    return {"config": config, "manifest": manifest, "manifest_raw": manifest_raw, "subject": subject,
        "subject_raw": subject_raw, "ledger": ledger, "ledger_raw": ledger_raw, "frozen": value,
        "frozen_raw": raw, "job": job, "binding": binding, "query": query}


def cleanup_fixture(request, origin):
    initial = {"directory": {"device": 7, "inode": 18, "mode": 16877, "mount_id": 42, "link": "/sys/fs/cgroup/parent"},
        "events_fd": {"device": 7, "inode": 19, "mode": 33060, "mount_id": 42, "link": "/sys/fs/cgroup/parent/cgroup.events"},
        "events": {"populated": "0"}}
    zero = {"manager": {"InvocationID": PARENT_INVOCATION},
            "kernel": {"state": "retained_empty_original", **copy.deepcopy(initial)}}
    removed = {"manager": {"InvocationID": ""}, "manager_representation": "synthesized_inactive",
        "kernel": {"state": "removed_original_kernel_object", "events_read_errno": errno.ENODEV,
                   "original_path_errno": errno.ENOENT, **copy.deepcopy(initial)}}
    removed["kernel"]["directory"]["link"] += " (deleted)"
    return {"schema": "hepta.hia.worker-owned-parent-cleanup.v1", "manager_scope": business.SCOPE,
        "parent_unit": request["system_manager_owner"]["parent_unit"], "parent_invocation": PARENT_INVOCATION,
        "unit_invocation": origin["invocation_id"], "initial": initial,
        "terminal_zero": [copy.deepcopy(zero), copy.deepcopy(zero)], "before_cleanup_zero": copy.deepcopy(zero),
        "removed": removed, "cleanup_complete": True, "cleanup_errors": []}


def wire_fixture(outcome=4, removed_child=False):
    f = frozen_fixture()
    binding, query = f["binding"], f["query"]
    request = {name: binding[name] for name in ("job_id", "job_dir", "unit", "request_digest")}
    request.update(hia_worker_terminal=query, manager_scope=business.SCOPE, hia_worker_cgroup_protocol=1,
        terminal_publication_protocol=1, launch_nonce=NONCE,
        hia_worker_release={"subject_json": f["subject_raw"].decode(), "subject_sha256": binding["subject_sha256"]},
        system_manager_owner={"parent_unit": "hepta-worker-parent-original.service"})
    origin = {"schema": "hepta.hia.worker-cgroup-origin.v1", "job_id": binding["job_id"],
        "unit": binding["unit"] + ".service", "request_digest": binding["request_digest"],
        "subject_sha256": binding["subject_sha256"], "launch_nonce": NONCE, "supervisor_uid": 1000,
        "boot_id": BOOT, "supervisor_pid": 500, "supervisor_start_ticks": "999", "invocation_id": INVOCATION,
        "cgroup_namespace": "cgroup:[42]", "cgroup_device": 7, "cgroup_inode": 9, "cgroup_path": "/user.slice/original"}
    started = {"job_id": binding["job_id"], "launch_nonce": NONCE, "supervisor_pid": 500,
        "supervisor_uid": 1000, "invocation_id": INVOCATION,
        "supervisor_identity": {"kind": "proc_start_ticks", "value": BOOT + ":999"}}
    files = {"request.json": canonical(request), "started.json": canonical(started),
             "worker-release-cgroup.json": canonical(origin), "ledger.bin": b"synthetic ledger bytes"}
    custody = {"schema": business.CUSTODY_SCHEMA, "bindings": binding, "query_sha256": digest(canonical(query)),
        "request_sha256": digest(files["request.json"]), "pid": 600, "start_ticks": 1110, "uid": 1000,
        "boot_id": BOOT, "expires_monotonic_ns": 1_000_000_000_000, "profile": business.PROFILE,
        "cold_qualified": False, "cross_boot_qualified": False,
        "socket": "hepta-terminal-outcome-" + digest(canonical({"owner": binding["owner_sha256"],
                "job": binding["job_id"], "nonce": NONCE}))}
    files[business.CUSTODY_FILE] = canonical(custody)
    # Assemble the entire protocol binding independently of the checker.
    full = sha256(b"hepta.hia.worker-terminal-outcome-custody-binding.v1\0" + canonical(query)
        + files["request.json"] + files["started.json"] + files["worker-release-cgroup.json"] + files[business.CUSTODY_FILE]).digest()
    full += b"".join(bytes.fromhex(binding[n]) for n in ("owner_sha256", "request_digest", "subject_sha256",
                         "lease_sha256", "job_sha256", "authority_sha256"))
    full += bytes.fromhex(NONCE + INVOCATION) + uuid.UUID(BOOT).bytes
    full += struct.pack("<6Q", 42, 7, 9, 500, 999, 1000)
    full += b"".join(sha256(v).digest() for v in (origin["unit"].encode(), origin["cgroup_path"].encode(),
        ("Hepta Runtime job original " + NONCE).encode(), files["request.json"]))
    assert len(full) == 448
    streams = {"stdout": b"synthetic completed response\n" if outcome == 4 else b"",
               "stderr": b"database is locked\n" if outcome == 1 else b""}
    code = {1: 7, 2: -15, 3: 124, 4: 0}[outcome]
    child_code = -15 if outcome == 3 else code
    terminal = {"job_id": binding["job_id"], "launch_nonce": NONCE, "terminal_publication_protocol": 1,
        "status_authoritative": True, "launch_confirmed": True, "child_reaped": True,
        "output_complete": True, "output_durable": True, "supervisor_cleanup_errors": [], "effect_unknown": False,
        "timed_out": outcome == 3, "cancelled": outcome == 2, "exit_code": code,
        "log_bytes": {n: {"seen": len(v), "stored": len(v)} for n, v in streams.items()},
        "log_synced": {n: True for n in streams}, "log_truncated": {n: False for n in streams},
        "log_errors": {n: None for n in streams},
        "hia_terminal": {"bindings_hex": full.hex(), "child_wait_errno": errno.ECHILD,
            "child_exit_code": child_code, "log_sha256": {n: digest(v) for n, v in streams.items()}}}
    files["exit.json"] = canonical(terminal)
    witness = {"job_id": binding["job_id"], "launch_nonce": NONCE,
        "exit_sha256": digest(files["exit.json"]), "terminal_publication_protocol": 1}
    files["exit.witness.json"] = canonical(witness)
    fields = [int.from_bytes(b"HHTURQ01", "little"), 1, 2, 1, 1, 1, 1, 1, 1, 1, 0, 0,
        int(outcome == 3), int(outcome == 2), code % (1 << 64), child_code % (1 << 64)]
    for n in ("stdout", "stderr"):
        fields.extend([len(streams[n]), len(streams[n]), len(streams[n]), 1])
    fields.extend([0, 0, 0, errno.ECHILD, 1_000_000_000, 2_000_000_000, 1, 0])
    props = {"MainPID": "0", "ExecMainPID": "500", "ActiveState": "active", "SubState": "exited", "Result": "success",
        "LoadState": "loaded", "RemainAfterExit": "yes", "Restart": "no", "KillMode": "control-group",
        "ProtectControlGroups": "yes", "NoNewPrivileges": "yes", "Delegate": "no", "InvocationID": INVOCATION,
        "ControlGroup": "" if removed_child else origin["cgroup_path"], "Description": "Hepta Runtime job original " + NONCE}
    errors = [19, 19, 2, 2] if removed_child else [0, 0, 0, 0]
    facts = {"boot_id": BOOT, "namespace": 42, "device": 7, "inode": 9, "properties": props,
        "events": "" if removed_child else "populated 0\nfrozen 0\n", "processes": "",
        **dict(zip(("events_errno", "processes_errno", "original_member_open_errno", "original_path_open_errno"), errors))}
    kernel = uuid.UUID(BOOT).bytes + struct.pack("<3Q", 42, 7, 9) + bytes.fromhex(INVOCATION)
    kernel += struct.pack("<13Q", 500, 0, 1, 2, 1, 1, 1, 0, 1, 1, 1, 0, (1 << 63) if removed_child else 0)
    kernel += b"".join(sha256(v.encode()).digest() for v in (origin["unit"], props["ControlGroup"], props["Description"]))
    descriptor = struct.pack("<8Q", 1, *errors, 1, 1, 1)
    hashes = [digest(files["exit.json"])] * 3 + [digest(files["exit.witness.json"]), digest(files["request.json"]),
        binding["owner_sha256"], digest(files["worker-release-cgroup.json"])] + [business.SOURCE_SHA256] * 3
    result_hashes = full[:32] + b"".join(bytes.fromhex(v) for v in (hashes[0], hashes[6], business.SOURCE_SHA256,
                           binding["request_digest"], binding["lease_sha256"]))
    decision = struct.pack("<8Q", int.from_bytes(b"HHTURS01", "little"), 1, 0, 2, outcome, 2, 0, 0) + result_hashes
    retain = struct.pack("<8Q", int.from_bytes(b"HHTURS01", "little"), 1, 0, 1, outcome, 1, 0, 0) + result_hashes
    packet = struct.pack("<32Q", *fields) + full + full + kernel + kernel
    packet += b"".join(bytes.fromhex(h) for h in hashes) + bytes(64) + retain + full
    packet += b"".join(sha256(streams[n]).digest() * 2 for n in ("stdout", "stderr")) + descriptor * 2
    assert len(packet) == 3008 and len(decision) == len(retain) == 256
    files[business.RETAIN_FILE] = retain
    proof = {"schema": business.PROOF_SCHEMA, "bindings": binding, "query_sha256": digest(canonical(query)),
        "config_sha256": query["ledger"]["config_sha256"], "terminal_source_sha256": business.SOURCE_SHA256,
        "terminal_image_sha256": business.IMAGE_SHA256, "terminal_request_hex": packet.hex(), "native_result_hex": decision.hex(),
        "manager_scope": business.SCOPE, "owned_parent_cleanup": cleanup_fixture(request, origin),
        "observations": {"before": copy.deepcopy(facts), "after": copy.deepcopy(facts), "input_sha256": digest(packet),
            "private_evidence_sha256": {n: digest(v) for n, v in {"request": files["request.json"],
                "started": files["started.json"], "origin": files["worker-release-cgroup.json"], "exit": files["exit.json"],
                "witness": files["exit.witness.json"], "custody": files[business.CUSTODY_FILE], "query": canonical(query)}.items()}}}
    files[business.PROOF_FILE] = canonical(proof)
    startup = {"schema": "hepta.hia.worker-original-startup.v1", "bindings": binding, "query_sha256": digest(canonical(query)),
        "keeper": {"pid": custody["pid"], "start_ticks": custody["start_ticks"], "boot_id": BOOT,
            "request_sha256": digest(files["request.json"]), "custody_sha256": digest(files[business.CUSTODY_FILE])}}
    files["worker-system-manager-startup.json"] = canonical(startup)
    files["worker-system-manager-observations.jsonl"] = canonical({"schema": "hepta.hia.worker-system-manager-observation.v1",
        "bindings": binding, "request_sha256": digest(files["request.json"])})
    f.update(outcome=outcome, request=request, origin=origin, custody=custody, full=full, terminal=terminal,
             files=files, streams=streams, proof=proof, uid=1000, boot_id=BOOT)
    return f


def ledger_observation(f):
    b, files, ledger = f["binding"], f["files"], f["ledger"]
    return {"schema": "hepta.hia.installed-release-ledger-helper-result.v1", "operation": "observe", "status": "OBSERVED",
        "subject_sha256": b["subject_sha256"], "collection_sha256": b["collection_sha256"],
        "worker_inventory_sha256": b["inventory_sha256"], "authority_sha256": b["authority_sha256"],
        "lease_sha256": b["lease_sha256"], "body_sha256": b["request_digest"], "job_sha256": b["job_sha256"],
        "retained_lease": {"lease": b["lease_sha256"], "body": b["request_digest"], "job": b["job_sha256"],
            "receipt": digest(files[business.PROOF_FILE]), "state": 3},
        "state_sha256": digest(files["ledger.bin"]), "state_bytes": len(files["ledger.bin"]), "sequence": 4, "phase": 1,
        **{n: False for n in ("changed", "pending_intent", "recovered_original_update", "process_launch_authorized",
                            "installed_release_deletion_authorized")},
        "native_policy": True, "captured_sources_rechecked": True, "config_sha256": digest(f["ledger_raw"]),
        **{n + "_sha256": ledger[n]["sha256"] for n in ("helper", "policy_image", "policy_source")},
        "module_sha256": {n: r["sha256"] for n, r in ledger["modules"].items()}}


class WireControls(unittest.TestCase):
    def check(self, f):
        return business.validate_proof(f["binding"], f["files"], f["streams"], f["query"], f["outcome"], f["uid"], f["boot_id"])

    def update_proof(self, f, callback):
        p = json.loads(f["files"][business.PROOF_FILE])
        callback(p)
        f["files"][business.PROOF_FILE] = canonical(p)

    def test_four_exact_outcomes_and_both_original_kernel_forms(self):
        for outcome in (1, 2, 3, 4):
            for removed in (False, True):
                with self.subTest(outcome=outcome, removed=removed):
                    f = wire_fixture(outcome, removed)
                    value = self.check(f)
                    self.assertEqual(value["native_decision"]["outcome"], outcome)
                    self.assertEqual(value["native_decision"]["action"], 2)
                    self.assertEqual(value["native_decision"]["authority_flags"], [0, 0])
                    self.assertEqual(len(f["full"]), 448)

    def test_new_profile_and_complete_raw_manifest_are_frozen(self):
        f = frozen_fixture()
        def verify(value):
            return business.frozen_binding(canonical(value), f["job"], f["config"], f["subject_raw"], f["ledger_raw"], f["manifest_raw"])
        for mutation in (
                lambda v: v.update(manager_scope="same-boot-native-read-v2"),
                lambda v: v["terminal"]["selection"].update(profile="old-failure-profile"),
                lambda v: v["terminal"].update(manifest_json=f["manifest_raw"].decode() + " "),
                lambda v: v["authority"].update(ssh_target="replacement"),
                lambda v: v["prepared"]["profile"].update(memory_max_bytes=2 << 30)):
            changed = copy.deepcopy(f["frozen"]); mutation(changed)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError): verify(changed)

    def test_configuration_preserves_original_authority_and_limits(self):
        c = configuration()
        business.validate_config(c, Path("/controller/scene"), Path("/private"))
        shorter = business.case_config(c, 4)
        self.assertEqual(shorter["hia_worker"]["timeout_seconds"], 4)
        self.assertEqual(business.prep.authority(shorter), business.prep.authority(c))
        for key, value in (("timeout_seconds", 121), ("memory_max_bytes", 256 << 20), ("state_root", "/source/state")):
            changed = copy.deepcopy(c); changed["hia_worker"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                business.validate_config(changed, Path("/controller/scene"), Path("/private"))
        for key in ("hia_native_read", "hia_worker_execution", "hia_worker_verity_execution"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                business.validate_config({**c, key: {}}, Path("/controller/scene"), Path("/private"))
        with self.assertRaises(ValueError): business.case_config(c, 15)

    def test_manifest_requires_real_complete_roles_and_fixed_wire_domain(self):
        f = frozen_fixture()
        for mutate in (
                lambda m: m.update(profile="another-profile"),
                lambda m: m.update(compiler_sha256="0" * 64),
                lambda m: m.update(cold_qualified=True),
                lambda m: m["policy_source"].update(sha256="0" * 64),
                lambda m: m["compiler_receipt"].update(path=m["compiler_output"]["path"]),
                lambda m: m.pop("manager_installation")):
            m = copy.deepcopy(f["manifest"]); mutate(m); raw = canonical(m)
            selection = {**f["config"]["hia_worker_terminal"], "manifest_sha256": digest(raw)}
            with self.subTest(mutate=mutate), self.assertRaises((ValueError, KeyError)):
                business.terminal_capture(selection, raw)

    def test_each_original_private_file_must_be_present(self):
        for name in business.PRIVATE_FILES:
            f = wire_fixture(); del f["files"][name]
            with self.subTest(name=name), self.assertRaises(ValueError): self.check(f)

    def test_each_original_private_file_change_is_rejected(self):
        for name in business.PRIVATE_FILES:
            f = wire_fixture(); f["files"][name] += b"changed"
            with self.subTest(name=name), self.assertRaises((ValueError, KeyError)): self.check(f)

    def test_native_result_rejects_other_outcome_domain_version_and_authority(self):
        for index, value in ((0, int.from_bytes(b"HHTSRS01", "little")), (1, 2), (2, 1),
                             (3, 1), (4, 1), (5, 1), (6, 1), (7, 1)):
            f = wire_fixture()
            def alter(p):
                raw = bytearray.fromhex(p["native_result_hex"]); struct.pack_into("<Q", raw, index * 8, value)
                p["native_result_hex"] = raw.hex()
            self.update_proof(f, alter)
            with self.subTest(word=index), self.assertRaises(ValueError): self.check(f)

    def test_native_result_all_six_hashes_remain_original(self):
        for offset in range(64, 256, 32):
            f = wire_fixture()
            def alter(p):
                raw = bytearray.fromhex(p["native_result_hex"]); raw[offset] ^= 1; p["native_result_hex"] = raw.hex()
            self.update_proof(f, alter)
            with self.subTest(offset=offset), self.assertRaises(ValueError): self.check(f)

    def test_retention_decision_cannot_be_recreated_as_success(self):
        for offset in (0, 8, 16, 24, 32, 40, 48, 64, 96, 128, 160, 192, 224):
            f = wire_fixture(); changed = bytearray(f["files"][business.RETAIN_FILE]); changed[offset] ^= 1
            f["files"][business.RETAIN_FILE] = bytes(changed)
            with self.subTest(offset=offset), self.assertRaises(ValueError): self.check(f)

    def test_complete_request_header_and_three_full_bindings(self):
        offsets = list(range(0, 256, 8)) + [256, 287, 320, 400, 600, 703, 704, 1151, 2304, 2751]
        for offset in offsets:
            f = wire_fixture()
            def alter(p):
                raw = bytearray.fromhex(p["terminal_request_hex"]); raw[offset] ^= 1
                p["terminal_request_hex"] = raw.hex()
                p["observations"]["input_sha256"] = digest(raw)
            self.update_proof(f, alter)
            # Time fields may vary within the original bounded observation, so
            # reject only cross-bound or reversed changes for those two words.
            if offset in (224, 232):
                def bad_time(p):
                    raw = bytearray.fromhex(p["terminal_request_hex"]); struct.pack_into("<Q", raw, offset, 0)
                    p["terminal_request_hex"] = raw.hex(); p["observations"]["input_sha256"] = digest(raw)
                self.update_proof(f, bad_time)
            with self.subTest(offset=offset), self.assertRaises(ValueError): self.check(f)

    def test_private_hashes_and_input_digest_are_not_optional(self):
        for key in ("request", "started", "origin", "exit", "witness", "custody", "query"):
            f = wire_fixture()
            self.update_proof(f, lambda p: p["observations"]["private_evidence_sha256"].update({key: "0" * 64}))
            with self.subTest(key=key), self.assertRaises(ValueError): self.check(f)
        f = wire_fixture(); self.update_proof(f, lambda p: p["observations"].update(input_sha256="0" * 64))
        with self.assertRaises(ValueError): self.check(f)

    def test_complete_stdout_stderr_and_exit_witness_are_bound(self):
        for name in ("stdout", "stderr"):
            f = wire_fixture(); f["streams"][name] += b"not in original logs"
            with self.subTest(name=name), self.assertRaises(ValueError): self.check(f)
        f = wire_fixture(); witness = json.loads(f["files"]["exit.witness.json"])
        witness["exit_sha256"] = "0" * 64; f["files"]["exit.witness.json"] = canonical(witness)
        with self.assertRaises(ValueError): self.check(f)

    def test_kernel_pair_cannot_switch_original_descriptors_or_incarnation(self):
        for name, value in (("boot_id", str(uuid.UUID(int=2))), ("inode", 10), ("namespace", 43),
                            ("processes", "987\n"), ("events", "populated 1\n")):
            f = wire_fixture()
            self.update_proof(f, lambda p: p["observations"]["after"].update({name: value}))
            with self.subTest(name=name), self.assertRaises(ValueError): self.check(f)

    def test_original_parent_cleanup_cannot_be_inferred_from_native_success(self):
        mutations = (
            lambda p: p.pop("owned_parent_cleanup"),
            lambda p: p["owned_parent_cleanup"].update(manager_scope="ordinary-v1"),
            lambda p: p["owned_parent_cleanup"].update(cleanup_complete=False),
            lambda p: p["owned_parent_cleanup"].update(cleanup_errors=["unknown"]),
            lambda p: p["owned_parent_cleanup"].update(terminal_zero=[]),
            lambda p: p["owned_parent_cleanup"]["terminal_zero"][1]["kernel"]["events"].update(populated="1"),
            lambda p: p["owned_parent_cleanup"]["terminal_zero"][1]["kernel"]["directory"].update(inode=900),
            lambda p: p["owned_parent_cleanup"]["removed"]["kernel"].update(state="missing_path_only"),
            lambda p: p["owned_parent_cleanup"]["removed"]["kernel"].update(events_read_errno=errno.ENOENT),
            lambda p: p["owned_parent_cleanup"]["removed"]["kernel"]["directory"].update(inode=900),
        )
        for mutation in mutations:
            f = wire_fixture(); self.update_proof(f, mutation)
            with self.subTest(mutation=mutation), self.assertRaises((ValueError, KeyError)): self.check(f)

    def test_startup_and_manager_observations_cannot_adopt_another_keeper(self):
        for name in ("worker-system-manager-startup.json", "worker-system-manager-observations.jsonl"):
            f = wire_fixture(); value = json.loads(f["files"][name]); value["bindings"]["owner_sha256"] = "0" * 64
            f["files"][name] = canonical(value)
            with self.subTest(name=name), self.assertRaises(ValueError): self.check(f)
        f = wire_fixture(); value = json.loads(f["files"]["worker-system-manager-startup.json"])
        value["keeper"]["pid"] += 1; f["files"]["worker-system-manager-startup.json"] = canonical(value)
        with self.assertRaises(ValueError): self.check(f)

    def test_duplicate_and_noncanonical_json_cannot_change_authority(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'[]', b'{"a":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError): business.decode(raw)
        f = wire_fixture(); f["files"][business.PROOF_FILE] = json.dumps(f["proof"], indent=2).encode()
        with self.assertRaises(ValueError): self.check(f)

    def test_native_release_is_bound_directly_to_new_proof_not_old_proof_schema(self):
        f = wire_fixture()
        actual = business.validate_ledger(f["binding"], f["files"], ledger_observation(f), f["ledger"], digest(f["ledger_raw"]))
        self.assertEqual(actual["proof_sha256"], digest(f["files"][business.PROOF_FILE]))
        old = canonical({"schema": "hepta.hia.worker-release-terminal-proof.v1", "status": "complete"})
        observed = ledger_observation(f); observed["retained_lease"]["receipt"] = digest(old)
        with self.assertRaises(ValueError):
            business.validate_ledger(f["binding"], f["files"], observed, f["ledger"], digest(f["ledger_raw"]))

    def test_fake_release_mutation_recovery_or_changed_native_ledger_is_rejected(self):
        f = wire_fixture()
        for state in (0, 1, 2, 4):
            observed = ledger_observation(f); observed["retained_lease"]["state"] = state
            with self.subTest(state=state), self.assertRaises(ValueError):
                business.validate_ledger(f["binding"], f["files"], observed, f["ledger"], digest(f["ledger_raw"]))
        for key in ("changed", "pending_intent", "recovered_original_update", "process_launch_authorized", "installed_release_deletion_authorized"):
            observed = ledger_observation(f); observed[key] = True
            with self.subTest(key=key), self.assertRaises(ValueError):
                business.validate_ledger(f["binding"], f["files"], observed, f["ledger"], digest(f["ledger_raw"]))
        observed = ledger_observation(f); changed = {**f["files"], "ledger.bin": f["files"]["ledger.bin"] + b"changed"}
        with self.assertRaises(ValueError):
            business.validate_ledger(f["binding"], changed, observed, f["ledger"], digest(f["ledger_raw"]))

    def test_replay_keeps_original_proof_owner_keeper_and_unexpired_lifetime(self):
        f = wire_fixture(); proof = self.check(f)
        row = {"stable_bytes": {n: digest(v) for n, v in f["files"].items()}, "proof": proof,
            "ledger_release": business.validate_ledger(f["binding"], f["files"], ledger_observation(f), f["ledger"], digest(f["ledger_raw"])),
            "manager_observations": "original\n", "keeper_observation": {"pid": 600, "start_ticks": 1110,
                "uid": 1000, "boot_id": BOOT, "custody_sha256": digest(f["files"][business.CUSTODY_FILE]),
                "observed_monotonic_ns": 10, "expires_monotonic_ns": 100}}
        now = copy.deepcopy(row); now["keeper_observation"]["observed_monotonic_ns"] = 99
        now["manager_observations"] += "later-observation\n"
        business.validate_replay(row, now)
        for key, value in (("pid", 601), ("start_ticks", 1111), ("uid", 0), ("boot_id", str(uuid.UUID(int=1))),
                           ("custody_sha256", "0" * 64), ("expires_monotonic_ns", 200), ("observed_monotonic_ns", 100)):
            changed = copy.deepcopy(now); changed["keeper_observation"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): business.validate_replay(row, changed)
        changed = copy.deepcopy(now); changed["stable_bytes"]["request.json"] = "0" * 64
        with self.assertRaises(ValueError): business.validate_replay(row, changed)

    def test_unknown_domain_preserves_original_operation_without_replacement(self):
        operation = {"host": "worker", "job_id": "original", "request_sha256": "a" * 64}
        accepted = {"contract_version": "hepta.hia.agent-native.v1", "status": "accepted",
                    "request_id": "hia_" + "a" * 64, "operation": operation}
        unknown = {**accepted, "status": "unknown", "error": {"phase": "runtime_observation", "retry_action": "observe_original"}}
        self.assertEqual(business.parse_domain(unknown, accepted), unknown)
        changed = copy.deepcopy(unknown); changed["operation"]["job_id"] = "replacement"
        with self.assertRaises(ValueError): business.parse_domain(changed, accepted)
        changed = copy.deepcopy(unknown); changed["error"]["retry_action"] = "retry_new"
        with self.assertRaises(ValueError): business.parse_domain(changed, accepted)

    def test_physical_outcomes_cannot_be_relabelled_as_domain_success(self):
        for outcome in (1, 2, 3, 4):
            f = wire_fixture(outcome)
            row = {**f["terminal"], "state": {1: "failed", 2: "cancelled", 3: "timed_out", 4: "succeeded"}[outcome],
                   "terminal_publication_confirmed": True}
            business.validate_status(row, "original", outcome)
            for key, value in (("effect_unknown", True), ("child_reaped", False), ("output_durable", False),
                               ("terminal_publication_confirmed", False), ("supervisor_cleanup_errors", ["pending"])):
                with self.subTest(outcome=outcome, key=key), self.assertRaises(ValueError):
                    business.validate_status({**row, key: value}, "original", outcome)


class SQLiteHolderControls(unittest.TestCase):
    """Actual subprocesses only; this says nothing about the selected native entry."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="terminal-holder-controls-")
        self.root = Path(self.temp.name)
        self.state = self.root / "worker-state"; self.state.mkdir(mode=0o700)
        self.count = 0
        self.children = []

    def tearDown(self):
        for holder in self.children:
            if not holder.closed:
                holder.abort("test finally retains original failure")
        self.temp.cleanup()

    def start(self, seconds=0.2, create=True, expected=None):
        self.count += 1
        folder = self.root / ("holder-%d" % self.count); folder.mkdir(mode=0o700)
        q = {"database": str(self.state / "state.sqlite3"), "seconds": seconds, "create": create, "expected_identity": expected}
        child = business.Holder([sys.executable, "-I", "-S", "-B", "-c", business.SQLITE_HOLDER], q, folder, time.monotonic() + 8)
        self.children.append(child)
        return child

    def test_real_initial_wal_conversion_blocks_until_eof_rollback(self):
        child = self.start(seconds=2)
        conn = sqlite3.connect(self.state / "state.sqlite3", timeout=0)
        try:
            with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                conn.execute("PRAGMA journal_mode=WAL").fetchone()
            child.release(); result = child.finish("eof")
            self.assertTrue(result["rollback"])
            self.assertEqual(conn.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        finally: conn.close()
        self.assertEqual(result["before"][:6], result["after"][:6])
        self.assertEqual(result["before"][6], 0)

    def test_fixed_holder_deadline_is_not_silently_shortened(self):
        child = self.start(seconds=0.15)
        result = child.finish("fixed_deadline")
        self.assertGreaterEqual(result["rollback_monotonic_ns"] - result["ready_monotonic_ns"], 150_000_000)
        self.assertFalse(result["stdin_eof"])
        self.assertEqual(result["after"][6], 0)
        self.assertEqual(child.process.returncode, 0)

    def test_three_holds_reuse_exact_empty_inode_and_return_complete_streams(self):
        previous = None
        for _ in range(3):
            child = self.start(seconds=0.03, create=previous is None, expected=previous)
            result = child.finish("fixed_deadline")
            previous = business.identity((self.state / "state.sqlite3").stat())
            self.assertEqual(previous, result["after"])
            self.assertEqual(previous[6], 0)
            report = json.loads((child.directory / "holder.report.json").read_bytes())
            self.assertEqual(report["complete_stdout_sha256"], digest((child.directory / "holder.stdout").read_bytes()))
            self.assertEqual(report["complete_stderr_sha256"], digest(b""))

    def test_holder_refuses_nonempty_or_replaced_database_and_preserves_failure_streams(self):
        db = self.state / "state.sqlite3"; db.write_bytes(b"not empty"); db.chmod(0o600)
        with self.assertRaises(ValueError): self.start(create=False, expected=business.identity(db.stat()))
        failure = json.loads((self.root / "holder-1" / "holder.failure.json").read_bytes())
        self.assertEqual(failure["cleanup"], "ORIGINAL_CHILD_REAPED")
        self.assertNotEqual(failure["returncode"], 0)
        self.assertIn(b"AssertionError", (self.root / "holder-1" / "holder.stderr").read_bytes())
        self.assertEqual(db.read_bytes(), b"not empty")

    def test_holder_refuses_symlink_and_does_not_change_target(self):
        target = self.root / "original"; target.write_bytes(b""); target.chmod(0o600)
        (self.state / "state.sqlite3").symlink_to(target)
        before = business.identity(target.stat())
        with self.assertRaises(ValueError): self.start(create=False)
        self.assertEqual(business.identity(target.stat()), before)
        self.assertEqual(json.loads((self.root / "holder-1" / "holder.failure.json").read_bytes())["cleanup"], "ORIGINAL_CHILD_REAPED")


class NativeStoreHolderControls(unittest.TestCase):
    """Real flock children against private files, never an installed Worker."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="terminal-native-lock-controls-")
        self.root = Path(self.temp.name)
        self.state = self.root / "worker-state"; self.state.mkdir(mode=0o700)
        self.store = self.state / "store"; self.store.mkdir(mode=0o700)
        self.journal = self.root / "release-journal"; self.journal.mkdir(mode=0o700)
        for name, raw in (("namespace.bin", b"finite control namespace, not a native subject"),
                          ("wal.lock", b""), ("wal.data", b"original control WAL")):
            path = self.store / name; path.write_bytes(raw); path.chmod(0o600)
        self.count = 0; self.children = []

    def tearDown(self):
        for child in self.children:
            if not child.closed: child.abort("finite-control finally")
        self.temp.cleanup()

    def observe(self):
        p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", business.REMOTE_STATE],
            input=canonical({"root": str(self.state)}), capture_output=True, timeout=3)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(p.stderr)
        return json.loads(p.stdout)

    def start(self, seconds=0.1, expected=None, forbidden=None):
        self.count += 1; folder = self.root / ("holder-%d" % self.count); folder.mkdir(mode=0o700)
        query = {"root": str(self.state), "seconds": seconds,
                 "expected": self.observe() if expected is None else expected,
                 "forbidden_roots": [str(self.journal)] if forbidden is None else forbidden}
        child = business.NativeStoreHolder([sys.executable, "-I", "-S", "-B", "-c", business.NATIVE_STORE_HOLDER],
            query, folder, time.monotonic() + 6)
        self.children.append(child)
        return child

    def test_existing_readonly_lock_blocks_real_flock_until_eof_without_writes(self):
        before = self.observe(); child = self.start(2, before)
        fd = os.open(self.store / "wal.lock", os.O_RDONLY)
        try:
            with self.assertRaises(BlockingIOError): fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            child.release(); result = child.finish("eof")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); fcntl.flock(fd, fcntl.LOCK_UN)
        finally: os.close(fd)
        self.assertFalse(result["file_created"]); self.assertFalse(result["write_performed"])
        self.assertEqual(before, self.observe())
        self.assertTrue(result["fd_closed"])

    def test_fixed_deadline_retains_original_pid_fd_and_full_bytes(self):
        child = self.start(0.08)
        result = child.finish("fixed_deadline")
        self.assertGreaterEqual(result["released_monotonic_ns"] - result["ready_monotonic_ns"], 80_000_000)
        self.assertEqual(result["lock_after"], child.query["expected"]["files"]["wal.lock"])
        self.assertEqual(result["pid"], child.process.pid)
        self.assertEqual(child.process.returncode, 0)
        self.assertEqual((child.directory / "holder.stderr").read_bytes(), b"")

    def test_an_existing_lock_owner_is_never_waited_or_unlocked_by_failed_holder(self):
        fd = os.open(self.store / "wal.lock", os.O_RDONLY)
        other = os.open(self.store / "wal.lock", os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(ValueError): self.start()
            with self.assertRaises(BlockingIOError): fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            failure = json.loads((self.root / "holder-1" / "holder.failure.json").read_bytes())
            self.assertEqual(failure["cleanup"], "ORIGINAL_CHILD_REAPED")
            self.assertIn(b"BlockingIOError", (self.root / "holder-1" / "holder.stderr").read_bytes())
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd); os.close(other)

    def test_missing_lock_is_not_created_and_replacement_is_rejected(self):
        before = self.observe(); lock = self.store / "wal.lock"; lock.unlink()
        with self.assertRaises(ValueError): self.start(expected=before)
        self.assertFalse(lock.exists())
        lock.write_bytes(b""); lock.chmod(0o600)
        with self.assertRaises(ValueError): self.start(expected=before)

    def test_link_other_journal_overlap_and_old_sqlite_names_are_refused(self):
        before = self.observe(); lock = self.store / "wal.lock"; moved = self.root / "original-lock"
        lock.rename(moved); lock.symlink_to(moved)
        with self.assertRaises(ValueError): self.start(expected=before)
        lock.unlink(); moved.rename(lock)
        with self.assertRaises(ValueError): self.start(forbidden=[str(self.store)])
        old = self.state / "state.sqlite3"; old.write_bytes(b""); old.chmod(0o600)
        with self.assertRaises(ValueError): self.start(expected=before)
        self.assertEqual(old.read_bytes(), b"")

    def test_three_holds_keep_the_same_native_store_and_never_create_a_database(self):
        before = self.observe()
        for _ in range(3):
            child = self.start(0.02, before); child.finish("fixed_deadline")
            self.assertEqual(self.observe(), before)
        self.assertFalse((self.state / "state.sqlite3").exists())
        self.assertEqual(set(p.name for p in self.store.iterdir()), {"namespace.bin", "wal.lock", "wal.data"})

    def test_state_observation_allows_wal_growth_but_rejects_namespace_or_lock_change(self):
        before = self.observe()
        with (self.store / "wal.data").open("ab") as stream: stream.write(b" committed original bytes")
        current = self.observe(); business.same_native_store(before, current)
        for name in ("namespace.bin", "wal.lock"):
            bad = copy.deepcopy(current); bad["files"][name]["sha256"] = "0" * 64
            with self.subTest(name=name), self.assertRaises(ValueError): business.same_native_store(before, bad)
        bad = copy.deepcopy(current); bad["files"]["wal.data"]["native9"][1] += 1
        with self.assertRaises(ValueError): business.same_native_store(before, bad)

    def test_captured_before_namespace_is_rechecked_before_any_lock_acquisition(self):
        before = self.observe(); path = self.store / "namespace.bin"
        path.write_bytes(b"changed original source")
        with self.assertRaises(ValueError): self.start(expected=before)
        fd = os.open(self.store / "wal.lock", os.O_RDONLY)
        try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally: os.close(fd)


def stock_values():
    # Structural controls only. No synthetic row is passed to a VM or Worker.
    image = {"path": "/test/official.qcow2", "bytes": business.OFFICIAL_IMAGE_BYTES,
             "sha256": business.OFFICIAL_IMAGE_SHA256}
    overlay = {"path": "/test/new.qcow2", "bytes": 200000, "sha256": "2" * 64}
    seed = {"path": "/test/seed.img", "bytes": 300000, "sha256": "3" * 64}
    material = {"schema": "hepta.audit.new-legacy-stock-materialization.v1",
        "status": "PASS_STOCK_MATERIAL_PREPARED_NO_VM", "vm_started": False, "kernel_modified": False,
        "host_security_changed": False, "host_packages_installed": False, "guest_cpu": 2,
        "guest_memory_mib": 4096, "original_vm_seconds": 5400, "base_before": image,
        "base_after": copy.deepcopy(image), "overlay": overlay, "seed": seed,
        "port": {"host": "127.0.0.1", "port": 49811},
        "overlay_chain": [{"filename": overlay["path"], "format": "qcow2",
            "full-backing-filename": image["path"], "backing-filename": image["path"]},
            {"filename": image["path"], "format": "qcow2"}]}
    request = {"executable": "/usr/bin/qemu-system-x86_64", "host": "desktop", "timeout_seconds": 5400,
        "cpu_quota_percent": 200, "memory_max_bytes": 5368709120, "nice": 10,
        "env": {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        "args": ["-machine", "pc,accel=kvm", "-cpu", "host", "-smp", "2", "-m", "4096",
            "-drive", "if=none,id=system,file=/test/new.qcow2,format=qcow2,cache=none",
            "-drive", "if=none,id=seed,file=/test/seed.img,format=raw,readonly=on",
            "-netdev", "user,id=tasknet,hostfwd=tcp:127.0.0.1:49811-:22"]}
    planned = {"schema": "hepta.audit.new-stock-launch-pending-product.v1", "ready": False,
        "host_security_changed": False, "old_custom_kernel_qualification_inherited": False,
        "original_vm_seconds": 5400, "safety_margin_seconds": 60, "request": copy.deepcopy(request)}
    return material, planned, request


class PreflightControls(unittest.TestCase):
    def test_stock_requires_exact_original_base_chain_and_not_guest_uname(self):
        material, planned, request = stock_values()
        result = business.validate_stock_material(material, planned, request)
        self.assertEqual(result["base"]["sha256"], business.OFFICIAL_IMAGE_SHA256)
        variants = []
        x = copy.deepcopy(material); x["base_before"]["sha256"] = "f" * 64; x["base_after"] = x["base_before"]; variants.append(x)
        x = copy.deepcopy(material); x["overlay_chain"][1]["backing-filename"] = "/old/custom.qcow2"; variants.append(x)
        x = copy.deepcopy(material); x["overlay_chain"] = x["overlay_chain"][:1]; variants.append(x)
        x = copy.deepcopy(material); x["kernel_modified"] = True; variants.append(x)
        x = copy.deepcopy(material); x["stock_kernel"] = True; x.pop("overlay_chain"); variants.append(x)
        for row in variants:
            with self.subTest(row=row), self.assertRaises((ValueError, KeyError)):
                business.validate_stock_material(row, planned, request)

    def test_original_qemu_budget_resources_and_no_kernel_override(self):
        material, planned, request = stock_values()
        for key, value in (("timeout_seconds", 5401), ("cpu_quota_percent", 400), ("memory_max_bytes", 1 << 30), ("nice", 0)):
            with self.subTest(key=key):
                changed = copy.deepcopy(request); changed[key] = value
                with self.assertRaises(ValueError):
                    business.validate_stock_material(material, {**planned, "request": changed}, changed)
        for option in ("-kernel", "-initrd", "-append", "-bios", "-loadvm"):
            with self.subTest(option=option):
                changed = copy.deepcopy(request); changed["args"].extend([option, "/unadmitted"])
                with self.assertRaises(ValueError):
                    business.validate_stock_material(material, {**planned, "request": changed}, changed)
        changed = copy.deepcopy(request); changed["args"][changed["args"].index("-smp") + 1] = "4"
        with self.assertRaises(ValueError):
            business.validate_stock_material(material, {**planned, "request": changed}, changed)
        with self.assertRaises(ValueError):
            business.validate_stock_material(material, planned, {**request, "unadmitted": True})

    def test_complete_ledger_authority_and_all_seven_modules_are_required(self):
        config = configuration(); subject = {"worker": {"installation_root": "/installation/a"}}
        ledger = {"schema": "hepta.hia.installed-release-ledger-helper-config.v1",
            "subject": {"path": config["hia_worker"]["worker_release_manifest"], "sha256": config["hia_worker"]["worker_release_sha256"]},
            "authority_sha256": digest(wire(business.prep.authority(config))), "journal_root": "/private/release-ledger",
            "modules": {"hepta." + name: {"path": "/source/hepta/" + name + ".py", "sha256": "1" * 64} for name in business.prep.MODULES}}
        ledger.update({name: {"path": "/source/" + name, "sha256": "2" * 64} for name in ("helper", "policy_image", "policy_source")})
        def check(value):
            raw = canonical(value); c = copy.deepcopy(config); c["hia_worker"]["worker_release_ledger_sha256"] = digest(raw)
            return business.validate_ledger_config(raw, c, subject, Path("/private"))
        self.assertEqual(check(ledger), ledger)
        for location in ("/private/worker-state", "/installation/a", "/source", "/outside"):
            with self.subTest(location=location), self.assertRaises(ValueError):
                check({**ledger, "journal_root": location})
        bad = copy.deepcopy(ledger); bad["modules"].pop(next(iter(bad["modules"])))
        with self.assertRaises(ValueError): check(bad)
        with self.assertRaises(ValueError): check({**ledger, "schema": "connected-fsverity-ledger.v2"})
        with self.assertRaises(ValueError): check({**ledger, "authority_sha256": "f" * 64})

    def test_catalog_observation_does_not_accept_a_subset_or_schema_drift(self):
        row = {"name": "hia_describe", "description": "synthetic boundary only", "inputSchema": {"type": "object"}, "outputSchema": {"type": "object"}}
        raw = canonical({"tools": [row]})
        actual = [row, *[{"name": name} for name in ("process_list", "process_status", "process_wait", "process_read", "process_cancel")]]
        self.assertEqual(business.validate_catalog(raw, actual)["hia_tools"], ["hia_describe"])
        for changed in (actual[:-1], actual + [row], [{**row, "description": "changed"}, *actual[1:]], [{**row, "name": "hia_other"}, *actual[1:]]):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                business.validate_catalog(raw, changed)

    def test_readonly_git_environment_restores_original_even_after_error(self):
        previous = os.environ.get("GIT_OPTIONAL_LOCKS")
        os.environ["GIT_OPTIONAL_LOCKS"] = "1"
        try:
            with self.assertRaisesRegex(RuntimeError, "expected"):
                with business.readonly_git_environment():
                    self.assertEqual(os.environ["GIT_OPTIONAL_LOCKS"], "0")
                    raise RuntimeError("expected")
            self.assertEqual(os.environ["GIT_OPTIONAL_LOCKS"], "1")
            old = os.environ.get("GIT_INDEX_FILE"); os.environ["GIT_INDEX_FILE"] = "/unadmitted"
            try:
                with self.assertRaises(ValueError), business.readonly_git_environment(): pass
            finally:
                if old is None: os.environ.pop("GIT_INDEX_FILE", None)
                else: os.environ["GIT_INDEX_FILE"] = old
        finally:
            if previous is None: os.environ.pop("GIT_OPTIONAL_LOCKS", None)
            else: os.environ["GIT_OPTIONAL_LOCKS"] = previous

    def test_real_ordinary_git_snapshot_binds_every_blob_and_native_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "source"; root.mkdir()
            def git(*args):
                return subprocess.check_output(["/usr/bin/git", "-c", "user.name=boundary", "-c", "user.email=boundary@invalid",
                    "-c", "commit.gpgsign=false", "-C", str(root), *args], stderr=subprocess.PIPE, timeout=10)
            git("init", "--quiet", "--template=")
            path = root / "source.py"; path.write_text("value = 7\n"); path.chmod(0o644)
            git("add", "source.py"); git("commit", "--quiet", "-m", "finite source boundary")
            revision = git("rev-parse", "HEAD").decode().strip()
            one = business.ordinary_source(root, revision, time.monotonic() + 15)
            self.assertEqual(one, business.ordinary_source(root, revision, time.monotonic() + 15))
            self.assertEqual(one["file_count"], 1); self.assertTrue(one["git_files"])
            path.write_text("value = 8\n")
            with self.assertRaises(ValueError): business.ordinary_source(root, revision, time.monotonic() + 15)
            path.write_text("value = 7\n"); path.chmod(0o645)
            with self.assertRaises(ValueError): business.ordinary_source(root, revision, time.monotonic() + 15)

    def test_file_observation_keeps_zero_bytes_but_refuses_links_and_wrong_pins(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "empty"; path.write_bytes(b""); path.chmod(0o600)
            row = business.file_observation(path)
            self.assertEqual(row["bytes"], 0); self.assertEqual(row["sha256"], digest(b""))
            alias = Path(folder) / "link"; alias.symlink_to(path)
            with self.assertRaises(ValueError): business.file_observation(alias)
            with self.assertRaises(ValueError): business.file_observation(path, expected={"bytes": 0, "sha256": "f" * 64})
            hard = Path(folder) / "hard"; os.link(path, hard)
            with self.assertRaises(ValueError): business.file_observation(path)

    def test_unknown_or_partial_initial_response_permanently_closes_new_dispatch(self):
        class Transport:
            def __init__(self, value): self.value, self.calls = value, []
            def rpc(self, *args, **kwargs):
                self.calls.append((args, kwargs))
                if isinstance(self.value, BaseException): raise self.value
                return self.value
            def _domain_result(self, value): return value
        unknown = {"contract_version": "hepta.hia.agent-native.v1", "status": "unknown", "request_id": "hia_" + "1" * 64,
            "operation": {"host": "worker", "job_id": "original", "request_sha256": "1" * 64},
            "error": {"phase": "runtime_observation", "retry_action": "observe_original"}}
        for response in (unknown, TimeoutError("partial response")):
            with self.subTest(response=str(response)):
                c = business.Campaign.__new__(business.Campaign); c.transport = Transport(response)
                c.dispatch_permitted = True; c.deadline = time.monotonic() + 2; c.event = lambda _: None
                if isinstance(response, BaseException):
                    with self.assertRaises(TimeoutError): c.domain({"observation_key": "original"}, initial=True)
                else: self.assertEqual(c.domain({"observation_key": "original"}, initial=True), unknown)
                self.assertFalse(c.dispatch_permitted)
                with self.assertRaises(ValueError): c.domain({"observation_key": "replacement"}, initial=True)
                self.assertEqual(len(c.transport.calls), 1)

    def test_cli_requires_real_vm_launch_input_and_exposes_no_worker_budget_override(self):
        for arguments in (["--help"], ["observe-vm-launch", "--help"]):
            result = subprocess.run([sys.executable, "-I", "-S", "-B", str(path), *arguments], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b"--timeout-seconds", result.stdout)
        result = subprocess.run([sys.executable, "-I", "-S", "-B", str(path), "--runtime", "/absent"], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2); self.assertIn(b"--vm-launch-receipt", result.stderr)

    def test_launch_relation_cannot_change_boot_binary_source_or_original_pid(self):
        guest = {"boot_id": BOOT, "machine_identity_sha256": "1" * 64, "runtime_revision": "2" * 40,
            "runtime_tree": "3" * 40, "core_revision": "4" * 40, "core_tree": "5" * 40,
            "ssh_target": "stock-private", "uid": os.geteuid(), "gid": os.getegid()}
        record = {"schema": business.VM_LAUNCH_SCHEMA, "status": "PASS_ACTUAL_STOCK_LAUNCH_OBSERVATION",
            "worker_dispatched_by_observer": False, "lease_or_security_modified": False,
            "qualification_inherited": False, "whole_seconds": 0.01, "capture_input": {"synthetic": True},
            "actual_request": {"synthetic": True}, "official_base_url": business.OFFICIAL_IMAGE_URL,
            "images": {"synthetic": True}, "immutable_inputs": {"private_config": {"path": "/private/ssh/config"}},
            "guest": guest, "runtime_binary_sha256": "6" * 64,
            "original_native_owner": {"host_boot_id": BOOT, "qemu": {"pid": 12, "start_ticks": 99},
                "parent": {"pid": 11, "start_ticks": 98}, "image_descriptors": {"synthetic": True}}}
        args = SimpleNamespace(runtime_sha256="6" * 64, runtime_revision="2" * 40, hepta_revision="4" * 40)
        host = {"ssh_target": "stock-private", "ssh_config_file": "/private/ssh/config"}
        business.validate_launch_relation(record, copy.deepcopy(record), guest, args, host)
        changed = copy.deepcopy(record); changed["original_native_owner"]["qemu"]["start_ticks"] += 1
        with self.assertRaises(ValueError): business.validate_launch_relation(record, changed, guest, args, host)
        changed = copy.deepcopy(record); changed["guest"]["boot_id"] = str(uuid.uuid4())
        with self.assertRaises(ValueError): business.validate_launch_relation(record, changed, guest, args, host)
        with self.assertRaises(ValueError): business.validate_launch_relation(record, record, guest,
            SimpleNamespace(runtime_sha256="0" * 64, runtime_revision="2" * 40, hepta_revision="4" * 40), host)
        with self.assertRaises(ValueError): business.validate_launch_relation(record, record, guest, args,
            {**host, "ssh_config_file": "/unadmitted/ssh/config"})

    def test_launch_metadata_timeout_and_inherited_qualification_are_rejected_before_fields(self):
        for record in ({"schema": business.VM_LAUNCH_SCHEMA, "status": "FAIL"},
            {"schema": business.VM_LAUNCH_SCHEMA, "status": "PASS_ACTUAL_STOCK_LAUNCH_OBSERVATION",
             "worker_dispatched_by_observer": False, "lease_or_security_modified": False,
             "qualification_inherited": False, "whole_seconds": 30},
            {"schema": business.VM_LAUNCH_SCHEMA, "status": "PASS_ACTUAL_STOCK_LAUNCH_OBSERVATION",
             "worker_dispatched_by_observer": False, "lease_or_security_modified": False,
             "qualification_inherited": True, "whole_seconds": 0.1}):
            with self.subTest(record=record), self.assertRaises(ValueError):
                business.validate_launch_relation(record, record, {}, SimpleNamespace(), {})


class ActualInstallationObservationControls(unittest.TestCase):
    def fixture(self, folder):
        root = Path(folder) / "installation"; root.mkdir(mode=0o700)
        prefix = "store/" + "a" * 64
        (root / "store").mkdir(mode=0o700); (root / prefix).mkdir(mode=0o700)
        names = ["hia-agent-worker", "worker.json", "evaluate-full-worker.json", "evaluate-full-worker-capsule.bin",
            *[prefix + "/" + role for role in ("hia-agent-store", "hia-agent-store-init", "hia-agent-discovery-bootstrap-carrier", "hia-agent-evaluate-full-launcher")]]
        for name in names:
            value = b"synthetic inventory boundary only\n"
            if name.endswith("hia-agent-worker") or "/hia-agent-" in name: value = b"\x7fELF" + value
            (root / name).write_bytes(value); (root / name).chmod(0o500 if value.startswith(b"\x7fELF") else 0o400)
        inventory = {"files": [{"path": name, "bytes": (root / name).stat().st_size,
            "mode": (root / name).stat().st_mode & 0o7777, "sha256": digest((root / name).read_bytes())} for name in sorted(names)],
            "directories": [{"path": name, "mode": 0o700} for name in ("", "store", prefix)]}
        return root, {"root": str(root), "inventory": inventory, "collection_sha256": "a" * 64}

    def observe(self, query):
        return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", business.REMOTE_INSTALLATION],
            input=canonical(query), capture_output=True, timeout=5)

    def test_actual_complete_inventory_bytes_and_native_identities_remain_readonly(self):
        with tempfile.TemporaryDirectory() as folder:
            root, query = self.fixture(folder)
            first = self.observe(query); self.assertEqual(first.returncode, 0, first.stderr)
            second = self.observe(query); self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(first.stdout, second.stdout)
            value = json.loads(first.stdout)
            self.assertEqual(len(value["files"]), 8); self.assertEqual(len(value["directories"]), 3)
            self.assertEqual(len(value["native_store_roles"]), 3); self.assertFalse(value["qualification_inherited"])
            self.assertEqual({row["path"] for row in value["files"]}, {row["path"] for row in query["inventory"]["files"]})

    def test_complete_inventory_rejects_missing_native_role_even_when_new_table_claims_it(self):
        with tempfile.TemporaryDirectory() as folder:
            root, query = self.fixture(folder)
            name = "store/" + "a" * 64 + "/hia-agent-store-init"
            (root / name).unlink(); query["inventory"]["files"] = [row for row in query["inventory"]["files"] if row["path"] != name]
            self.assertNotEqual(self.observe(query).returncode, 0)

    def test_changed_bytes_link_or_unlisted_file_cannot_pass_installation_observation(self):
        for mutation in ("bytes", "link", "extra"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as folder:
                root, query = self.fixture(folder)
                file = root / "worker.json"
                if mutation == "bytes": file.chmod(0o600); file.write_bytes(b"other\n"); file.chmod(0o400)
                elif mutation == "link": file.unlink(); file.symlink_to(root / "evaluate-full-worker.json")
                else: (root / "unlisted").write_bytes(b"extra")
                self.assertNotEqual(self.observe(query).returncode, 0)


class ActualControllerControls(unittest.TestCase):
    def campaign(self, folder, body):
        stderr = tempfile.TemporaryFile()
        proc = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", body], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
        def close():
            self.assertIsNotNone(proc.poll())
            if not proc.stdin.closed: proc.stdin.close()
            proc.stdout.close(); stderr.close()
        c = business.Campaign.__new__(business.Campaign)
        c.output = Path(folder); c.report = {"sessions": []}
        c.transport = SimpleNamespace(process=proc, pending_bytes=b"", stderr_file=stderr, protocol_records=[], close=close)
        c.controller_pidfd = os.pidfd_open(proc.pid)
        c.controller_identity = {"pid": proc.pid}; c.controller_record = None; c.controller_cleanup_deadline = None
        return c, proc

    def test_actual_original_controller_eof_reaps_within_original_three_seconds(self):
        with tempfile.TemporaryDirectory() as folder:
            c, proc = self.campaign(folder, "import sys;sys.stdin.buffer.read()")
            c.controller_close()
            self.assertEqual(proc.returncode, 0); self.assertIsNone(c.transport)
            self.assertTrue(c.report["sessions"][0]["complete_streams"])
            self.assertEqual((Path(folder) / "controller-01.tail").read_bytes(), b"")

    def test_actual_owned_pidfd_sigkill_is_recorded_separately_from_normal_close(self):
        with tempfile.TemporaryDirectory() as folder:
            c, proc = self.campaign(folder, "import sys;sys.stdin.buffer.read()")
            c.controller_close(crash=True)
            self.assertEqual(proc.returncode, -9); self.assertIsNone(c.transport)
            self.assertTrue(c.report["sessions"][0]["intentional_sigkill"])

    def test_unconsumed_real_stdout_is_retained_but_never_claimed_normal_success(self):
        with tempfile.TemporaryDirectory() as folder:
            c, proc = self.campaign(folder, "import sys;sys.stdin.buffer.read();print('unconsumed')")
            with self.assertRaisesRegex(ValueError, "unconsumed"):
                c.controller_close()
            self.assertEqual(proc.returncode, 0); self.assertIsNone(c.transport)
            self.assertEqual((Path(folder) / "controller-01.tail").read_bytes(), b"unconsumed\n")


if __name__ == "__main__":
    unittest.main()
