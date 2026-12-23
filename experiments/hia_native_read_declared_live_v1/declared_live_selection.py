"""Declared live selection bound to independently captured domain bytes.

The selected Core, owner and native custody checks share the original protocol.
These data checks do not run a Worker or authorize a lease.
"""
from __future__ import annotations
import copy
import declared_live_input_contract as contract
from live_input_common import absolute, decode, digest, pin, require, wire

SCOPE = "declared-native-read-current-core-original-manager-v1"
STAGING_SCOPE = "declared business and helper Core / independently pinned native components"
PLAN_SCHEMA = "hepta.native-read.declared-live-plan.v1"
STAGING_SCHEMA = "hepta.hia.native-read-declared-success-manager-staging.v1"
CAPTURE_FIELDS = {"subject_json", "subject_sha256", "profile_json", "entry_json", "domain_json"}


class DeclaredLiveSelection:
    def __init__(self, raw, selected):
        expected = contract.pin_row(selected, 65536, external=True)
        require(type(raw) is bytes and pin(raw) == expected,
                "complete independent live declaration differs")
        self.raw = raw
        self.selected = dict(selected)
        self.domain = contract.validate_declaration(raw, selected["sha256"])
        self.catalog = self.domain["source"]["catalog"]["sha256"]
        self.core = dict(self.domain["source"]["core"])

    @property
    def locator(self):
        return {key: self.selected[key] for key in ("path", "sha256")}

    def check_business_pair(self, raw, canonical):
        return canonical.check_business_pair_for_core(raw, self.core)

    def check_inputs(self, subject_raw, profile, ledger_raw, canonical):
        subject, ledger = decode(subject_raw), decode(ledger_raw)
        require(wire(subject) == subject_raw and wire(ledger) == ledger_raw,
                "complete canonical subject and ledger bytes required")
        require(subject.get("schema") == "hepta.hia.worker-release-subject.v2"
                and subject.get("profile") == contract.PROFILE
                and subject.get("selection_kind") == contract.SELECTION
                and subject.get("implementation") == "native-hia-read"
                and subject.get("target") == "linux-x86_64-lp64",
                "declared subject identity differs")
        require(subject.get("source") == self.domain["source"]
                and subject.get("evidence_domain") == {
                    "bytes": len(self.raw), "sha256": self.selected["sha256"],
                    "declaration": self.domain},
                "subject cannot replace the independent declaration")
        require(type(profile) is dict
                and set(profile) == {"schema", "implementation", "host", "state_root",
                                     "artifact_roots", "selection", "identity", "limits"}
                and profile["schema"] == "hepta.hia.native-read-operator-profile.v2"
                and profile["implementation"] == "native-hia-read"
                and profile["identity"] == subject["identity"]
                and profile["identity"]["catalog_sha256"] == self.catalog,
                "declared operator identity differs")
        for limits in (subject["limits"], profile["limits"]):
            require(limits == canonical.LIMITS
                    and all(type(limits[k]) is int for k in limits if k != "nofile"),
                    "original live resource limits differ")
        require(profile["artifact_roots"] == [], "external artifact roots are unavailable")
        absolute(profile["state_root"])
        selection = contract.closed(profile["selection"],
            ("profile", "subject", "ledger", "evidence_domain"), "declared live selection")
        require(selection["profile"] == contract.PROFILE
                and selection["evidence_domain"] == self.locator,
                "selected independent declaration locator differs")
        for name, raw in (("subject", subject_raw), ("ledger", ledger_raw)):
            row = contract.closed(selection[name], ("path", "sha256"), "selected " + name)
            absolute(row["path"])
            require(row["sha256"] == digest(raw), "selected original " + name + " differs")
        require(type(ledger) is dict and set(ledger) == {"schema", "evidence_domain", "subject",
                    "policy_image", "policy_source", "helper", "authority_sha256", "journal_root", "modules"}
                and ledger["schema"] == "hepta.hia.installed-release-ledger-helper-config.v3"
                and ledger["evidence_domain"] == self.locator
                and ledger["subject"] == selection["subject"]
                and type(ledger["modules"]) is dict and len(ledger["modules"]) == 9,
                "original v3 journal configuration differs")
        absolute(ledger["journal_root"])
        contract.hexadecimal(ledger["authority_sha256"], 64)
        components = contract.closed(subject["evidence"], contract.REPORTS, "declared subject components")
        for name, value in components.items():
            contract.closed(value, ("schema", "producer", "report"), "declared subject component")
            expected = self.domain["evidence"][name]
            require(value["schema"] == expected["schema"] and value["producer"] == expected["producer"],
                    "original declared component producer or protocol differs")
            report = contract.closed(value["report"], ("path", "bytes", "mode", "sha256"),
                                     "captured component report")
            contract.pin_row({k: report[k] for k in ("path", "bytes", "sha256")},
                             4 << 20, external=True)
            require(type(report["mode"]) is int and report["mode"] in (0o400, 0o600),
                    "original component report mode differs")
        return subject, ledger

    def check_owner(self, raw, job, tool, arguments, config, subject_raw,
                    profile, entry, ledger_raw, canonical):
        subject, _ = self.check_inputs(subject_raw, profile, ledger_raw, canonical)
        owner = canonical.check_owner_for_catalog(raw, job, tool, arguments, config,
                                                  subject_raw, profile, entry, self.catalog)
        captured = contract.closed(owner["capture"], CAPTURE_FIELDS, "declared original owner capture")
        require(type(captured["domain_json"]) is str
                and captured["domain_json"].encode("utf-8") == self.raw,
                "original owner captured a different independent declaration")
        require(entry["profile"] == contract.PROFILE
                and entry["subject_sha256"] == digest(subject_raw)
                and entry["identity"] == subject["identity"]
                and entry["limits"] == canonical.LIMITS,
                "declared original entry binding differs")
        require(owner["prepared"]["params"]["env"]
                == {"PATH": "", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"},
                "original native environment differs")
        return owner

    def check_staging(self, local, config, profile, ledger_raw, canonical):
        subject, ledger = self.check_inputs(local["subject"], profile, ledger_raw, canonical)
        staged = decode(local["staging"])
        require(staged.get("schema") == STAGING_SCHEMA
                and staged.get("phase") == "LOCAL_DATA_PREPARED"
                and staged.get("scope") == STAGING_SCOPE,
                "explicit declared manager staging required")
        require(staged.get("evidence_domain") == self.selected
                and staged.get("business_source") == self.domain["source"]
                and staged.get("helper_core") == self.core
                and staged.get("component_evidence") == subject["evidence"],
                "complete independently selected staging domain differs")
        false_fields = ("current_host_authority_observed", "lease_acquired", "lease_released",
            "live_read_qualified", "live_release_qualified", "manager_invoked", "manager_success_qualified",
            "remote_staging_written", "runtime_binary_selected", "runtime_provider_invoked",
            "rust_start_golden_verified", "whole_worker_release_qualified")
        require(all(staged.get(name) is False for name in false_fields),
                "source staging cannot claim live authority")
        require(staged.get("profile") == canonical.PROFILE
                and staged.get("manager_scope") == canonical.MANAGER_SCOPE
                and staged.get("limits") == canonical.LIMITS
                and staged.get("journal_root") == ledger["journal_root"]
                and staged.get("authority_sha256") == ledger["authority_sha256"]
                and staged.get("original_subject_profile_ledger_entry_unchanged") is True
                and staged.get("source_before_after_equal") is True,
                "original staging bindings differ")
        host = config["hosts"][profile["host"]]
        authority = {"controller_state_dir": config["state_dir"],
            "execution_mode": host["execution_mode"], "host": profile["host"],
            "remote_state_dir": host["remote_state_dir"], "ssh_target": host["ssh_target"],
            "worker_state_root": profile["state_root"]}
        require(staged.get("authority") == authority
                and ledger["authority_sha256"] == digest(wire(authority, False)),
                "staging selected a different original authority")
        for name in ("subject", "profile", "ledger", "entry"):
            require(staged["original_inputs"]["selection/" + name + ".json"] == pin(local[name]),
                    "original declared staging input changed")
        require(staged["outputs"]["runtime-config.json"] == pin(local["config"])
                and staged["outputs"]["success-manifest.original.json"] == pin(local["success_manifest"]),
                "original declared staging output changed")
        selected = config["hia_worker_terminal"]
        require(set(selected) == {"profile", "manifest", "manifest_sha256"}
                and selected["profile"] == canonical.PROFILE
                and selected["manifest_sha256"] == digest(local["success_manifest"]),
                "selected original success manifest differs")
        policy_root = absolute(selected["manifest"]).rsplit("/", 1)[0]
        restored = copy.deepcopy(config)
        del restored["hia_worker_terminal"]
        prefixes = restored["hosts"][profile["host"]]["allowed_read_path_prefixes"]
        require(prefixes[-1:] == [policy_root] and prefixes.count(policy_root) == 1,
                "one explicit original policy prefix required")
        prefixes.pop()
        require(pin(wire(restored)) == staged["original_inputs"]["selection/runtime-config.json"]
                and staged["configuration_changes"] == ["hia_worker_terminal",
                    "hosts." + profile["host"] + ".allowed_read_path_prefixes:+" + policy_root],
                "staging does not invert to the original complete configuration")
        return staged
