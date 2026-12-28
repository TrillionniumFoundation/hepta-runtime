#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Negative boundary controls; these synthetic records are not Worker evidence."""
import copy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).with_name("hia_cross_host_selected.py")
spec = importlib.util.spec_from_file_location("selected_controls", path)
selected = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), selected.__dict__)
wire = selected.wire


class SelectedControls(unittest.TestCase):
    def config(self):
        return {"state_dir": "/controller/scene.controller-state", "controller_workspace_roots": ["/controller/scene"],
            "hosts": {"worker": {"ssh_target": "already-authorized-worker", "remote_state_dir": "/private/owner-state",
                "platform": "linux", "execution_mode": "operator", "allow_execute": True, "allow_write": True,
                "allow_job_network": True, "allow_detached_fallback": False,
                "allowed_read_path_prefixes": ["/installation", "/private", "/source"],
                "allowed_write_path_prefixes": ["/private"]}},
            "hia_worker": {"host": "worker", "python_executable": "/installation/a/hia-agent-worker",
                "working_directory": "/source", "state_root": "/private/worker-state", "artifact_roots": [],
                "worker_sha256": "1" * 64, "backend_sha256": "2" * 64, "catalog_sha256": "3" * 64,
                "native_helpers_sha256": "4" * 64, "native_helpers_manifest": "/installation/a/worker.json",
                "worker_release_manifest": "/private/a-subject.json", "worker_release_sha256": "5" * 64,
                "worker_release_ledger_config": "/private/a-config.json", "worker_release_ledger_sha256": "6" * 64,
                "timeout_seconds": 120, "memory_max_bytes": 1 << 30}}

    def pair(self):
        one = self.config(); two = copy.deepcopy(one)
        two["hia_worker"]["worker_release_sha256"] = "7" * 64
        two["hia_worker"]["worker_release_manifest"] = "/private/b-subject.json"
        two["hia_worker"]["worker_release_ledger_config"] = "/private/b-config.json"
        return {"a": one, "b": two}

    def test_upgrade_cannot_change_host_namespace_budget_or_permissions(self):
        pair = self.pair()
        selected.validate_pair(pair, Path("/controller/scene"), Path("/private"))
        for key, value in (("state_root", "/other/state"), ("working_directory", "/other/source"),
                ("artifact_roots", ["/more-inputs"]), ("timeout_seconds", 121), ("catalog_sha256", "8" * 64)):
            changed = copy.deepcopy(pair); changed["b"]["hia_worker"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                selected.validate_pair(changed, Path("/controller/scene"), Path("/private"))
        for key, value in (("ssh_target", "replacement-host"), ("allow_execute", False),
                           ("allowed_write_path_prefixes", ["/"])):
            changed = copy.deepcopy(pair); changed["b"]["hosts"]["worker"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                selected.validate_pair(changed, Path("/controller/scene"), Path("/private"))

    def subject(self, config):
        worker = config["hia_worker"]
        inventory = {"files": [{"path": "boundary-control-only"}], "directories": [{"path": ""}]}
        return {"schema": "hepta.hia.worker-release-subject.v1",
            "profile": "linux-x86_64-native-worker-operator-snapshot-v1", "selection_kind": "operator-pinned-manifest-v1",
            "collection": {"format": "HIASET01", "bytes": 128, "volumes": 1, "members": 1, "sha256": "a" * 64},
            "worker": {"installation_root": "/installation/a", "inventory": inventory,
                       "inventory_sha256": sha256(wire(inventory) + b"\n").hexdigest()},
            "identity": {name: worker[name] for name in (*selected.gate.PIN_FIELDS, "native_helpers_sha256")},
            "artifact_roots": [], "profile_overrides": {name: worker[name] for name in selected.prep.OVERRIDE_FIELDS}}

    def test_subject_preserves_actual_roots_catalog_and_original_limits(self):
        config = self.config(); subject = self.subject(config)
        raw = wire(subject) + b"\n"
        selected.prep.parse_subject(raw, sha256(raw).hexdigest(), config["hia_worker"])
        for key, value in (("artifact_roots", ["/different"]),
                ("identity", {**subject["identity"], "catalog_sha256": "9" * 64}),
                ("collection", {**subject["collection"], "bytes": (512 << 20) + 1})):
            changed = {**subject, key: value}; raw = wire(changed) + b"\n"
            with self.subTest(key=key), self.assertRaises(ValueError):
                selected.prep.parse_subject(raw, sha256(raw).hexdigest(), config["hia_worker"])
        raw = wire(subject)
        with self.assertRaises(ValueError):
            selected.prep.parse_subject(raw, sha256(raw).hexdigest(), config["hia_worker"])

    def test_subject_total_and_per_volume_capacity_are_separate_closed_domains(self):
        config = self.config(); subject = self.subject(config)
        for volumes, members in [(1, 1), (1, 384), (2, 389), (2, 400), (4, 400)]:
            changed = copy.deepcopy(subject)
            changed["collection"].update(volumes=volumes, members=members)
            raw = wire(changed) + b"\n"
            with self.subTest(volumes=volumes, members=members):
                selected.prep.parse_subject(raw, sha256(raw).hexdigest(), config["hia_worker"])
        for volumes, members in [(1, 385), (2, 401), (0, 1), (5, 400), (4, 3),
                                  (True, 1), (1, True), (1.0, 1), (1, 1.0),
                                  (2**64 - 1, 400), (2, 2**64 - 1)]:
            changed = copy.deepcopy(subject)
            changed["collection"].update(volumes=volumes, members=members)
            raw = wire(changed) + b"\n"
            with self.subTest(volumes=volumes, members=members), self.assertRaises(ValueError):
                selected.prep.parse_subject(raw, sha256(raw).hexdigest(), config["hia_worker"])

    def test_frozen_owner_cannot_change_original_stdin_profile_or_authority(self):
        config = self.config(); profile = config["hia_worker"]
        subject = self.subject(config); subject_raw = wire(subject) + b"\n"
        profile["worker_release_sha256"] = sha256(subject_raw).hexdigest()
        ledger_raw = wire({"synthetic_boundary_only": True}) + b"\n"
        profile["worker_release_ledger_sha256"] = sha256(ledger_raw).hexdigest()
        arguments = {"request_key": "original/key", "source": {"kind": "utf8", "text": "original"}}
        body = {"schema": "hia-agent-worker-request-v1", "tool": "hia_artifact", "arguments": arguments,
                "profile_sha256": sha256(wire(profile)).hexdigest(), "catalog_sha256": profile["catalog_sha256"]}
        request = {**body, "request_sha256": sha256(wire(body)).hexdigest()}
        key = "hia-agent-" + sha256(wire({"tool": "hia_artifact", "key": arguments["request_key"]})).hexdigest()
        argv = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", profile["state_root"]]
        for name in selected.gate.PIN_FIELDS:
            argv.extend(["--expected-" + name.replace("_", "-"), profile[name]])
        argv.extend(["--native-helpers-manifest", profile["native_helpers_manifest"],
                     "--expected-native-helpers-sha256", profile["native_helpers_sha256"], "--request-json-stdin"])
        native = {"args": argv, "cpu_quota_percent": 100, "cwd": profile["working_directory"],
            "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": sha256(wire(arguments)).hexdigest()},
            "executable": profile["python_executable"], "host": "worker", "memory_max_bytes": 1 << 30,
            "nice": 0, "stdin": (wire(request) + b"\n").decode(), "timeout_seconds": 120}
        authority = selected.prep.authority(config)
        value = {"schema": "hepta.hia.worker-release-request-owner.v1", "job_id": "original", "owner_key": key,
            "authority": authority, "tool": "hia_artifact", "transport_arguments": arguments,
            "prepared": {"worker": request, "profile": profile, "params": {**native, "idempotency_key": key}},
            "capture": {"subject_json": subject_raw.decode(), "subject_sha256": sha256(subject_raw).hexdigest(),
                        "profile_json": wire(profile).decode()},
            "ledger": {"config_path": profile["worker_release_ledger_config"], "config_sha256": sha256(ledger_raw).hexdigest(),
                       "config_json": ledger_raw.decode()},
            "lease_subject": {"subject_sha256": sha256(subject_raw).hexdigest(), "collection_sha256": subject["collection"]["sha256"],
                "inventory_sha256": subject["worker"]["inventory_sha256"], "authority_sha256": sha256(wire(authority)).hexdigest()}}
        job = {"id": "original", "idempotency_key": key, "request_digest": sha256(wire(native)).hexdigest(),
               "remote_job_dir": "/private/owner-state/jobs/original", "unit": "hepta-runtime-job-original"}
        selected.validate_frozen(value, wire(value), job, config, subject_raw, ledger_raw)
        for field, replacement in (("stdin", "replacement"), ("timeout_seconds", 121), ("env", {})):
            changed = copy.deepcopy(value); changed["prepared"]["params"][field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                selected.validate_frozen(changed, wire(changed), job, config, subject_raw, ledger_raw)
        changed = copy.deepcopy(value); changed["authority"]["ssh_target"] = "another-worker"
        with self.assertRaises(ValueError):
            selected.validate_frozen(changed, wire(changed), job, config, subject_raw, ledger_raw)

    def release(self):
        binding = {name: str(index + 1) * 64 for index, name in enumerate(("owner_sha256", "request_digest",
            "subject_sha256", "collection_sha256", "inventory_sha256", "authority_sha256", "lease_sha256", "job_sha256"))}
        binding.update(owner_key="hia-agent-" + "c" * 64, job_id="original", job_dir="/private/jobs/original",
                       unit="hepta-runtime-job-original")
        files = {name: (name + " exact synthetic boundary bytes").encode() for name in
                 ("request.json", "started.json", "worker-release-cgroup.json", "exit.json", "exit.witness.json", "ledger.bin")}
        proof = {"schema": "hepta.hia.worker-release-terminal-proof.v1", "bindings": binding,
            "request_sha256": sha256(files["request.json"]).hexdigest(),
            "started_sha256": sha256(files["started.json"]).hexdigest(),
            "evidence": {"schema": "hepta.hia.worker-cgroup-observation.v1",
                **{key: binding[key] for key in ("job_id", "request_digest", "subject_sha256")},
                "kernel_cgroup_empty": True, "origin_sha256": sha256(files["worker-release-cgroup.json"]).hexdigest(),
                "exit_sha256": sha256(files["exit.json"]).hexdigest(), "witness_sha256": sha256(files["exit.witness.json"]).hexdigest(),
                **{key: False for key in ("lease_release_authorized", "installed_release_deletion_authorized",
                    "business_effect_success_claimed", "hostile_operator_containment_claimed")}}}
        files["worker-release-terminal.json"] = wire(proof) + b"\n"
        ledger = {name: {"sha256": "e" * 64} for name in ("helper", "policy_image", "policy_source")}
        ledger["modules"] = {"test-boundary-only": {"sha256": "d" * 64}}
        observed = {"schema": "hepta.hia.installed-release-ledger-helper-result.v1", "operation": "observe", "status": "OBSERVED",
            "subject_sha256": binding["subject_sha256"], "collection_sha256": binding["collection_sha256"],
            "worker_inventory_sha256": binding["inventory_sha256"], "authority_sha256": binding["authority_sha256"],
            "lease_sha256": binding["lease_sha256"], "body_sha256": binding["request_digest"], "job_sha256": binding["job_sha256"],
            "retained_lease": {"lease": binding["lease_sha256"], "body": binding["request_digest"], "job": binding["job_sha256"],
                "receipt": sha256(files["worker-release-terminal.json"]).hexdigest(), "state": 3},
            "state_sha256": sha256(files["ledger.bin"]).hexdigest(), "state_bytes": len(files["ledger.bin"]), "sequence": 4, "phase": 1,
            **{name: False for name in ("changed", "pending_intent", "recovered_original_update", "process_launch_authorized",
                                        "installed_release_deletion_authorized")},
            "native_policy": True, "captured_sources_rechecked": True, "config_sha256": "f" * 64,
            **{name + "_sha256": ledger[name]["sha256"] for name in ("helper", "policy_image", "policy_source")},
            "module_sha256": {name: row["sha256"] for name, row in ledger["modules"].items()}}
        return binding, files, observed, ledger, "f" * 64

    def test_completed_domain_response_does_not_substitute_for_native_release(self):
        binding, files, observed, ledger, pin = self.release()
        selected.validate_release(binding, files, observed, ledger, pin)
        for state in (1, 2, 4):
            changed = copy.deepcopy(observed); changed["retained_lease"]["state"] = state
            with self.subTest(state=state), self.assertRaises(ValueError):
                selected.validate_release(binding, files, changed, ledger, pin)
        changed = {**files, "worker-release-terminal.json": None}
        with self.assertRaises(ValueError): selected.validate_release(binding, changed, observed, ledger, pin)

    def test_old_proof_cannot_release_another_owner_or_changed_ledger(self):
        binding, files, observed, ledger, pin = self.release()
        for key in ("job_id", "owner_sha256", "subject_sha256", "authority_sha256", "lease_sha256"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                selected.validate_release({**binding, key: "replacement"}, files, observed, ledger, pin)
        for name in ("request.json", "started.json", "worker-release-cgroup.json", "exit.json", "exit.witness.json", "ledger.bin"):
            changed = {**files, name: files[name] + b"changed"}
            with self.subTest(name=name), self.assertRaises(ValueError):
                selected.validate_release(binding, changed, observed, ledger, pin)

    def test_observer_must_not_mutate_recover_launch_or_delete(self):
        binding, files, observed, ledger, pin = self.release()
        for key in ("changed", "pending_intent", "recovered_original_update", "process_launch_authorized",
                    "installed_release_deletion_authorized"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                selected.validate_release(binding, files, {**observed, key: True}, ledger, pin)
        with self.assertRaises(ValueError):
            selected.validate_release(binding, files, {**observed, "module_sha256": {}}, ledger, pin)


if __name__ == "__main__":
    unittest.main()
