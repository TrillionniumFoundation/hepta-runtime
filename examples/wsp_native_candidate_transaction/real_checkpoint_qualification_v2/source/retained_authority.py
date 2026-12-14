"""Source-bound historical execution authority; no new network evaluation.

Trust assumption: the pinned original executors and their complete retained
evidence are truthful. SHA binds bytes, not the identity or honesty of a signer.
We authenticate whole archives and their manifests and check the complete
declared coverage. We DO NOT recompute per-state logits, Bellman values, or
native margin arithmetic. The original full evidence remains available to an
independent reviewer; a user-supplied replacement summary cannot be admitted.
"""
from fractions import Fraction as F
from fixture_io import canonical, exact_bytes, load_json, manifest_links, need, sealed_zip, sha

LAWS = ("learned", "independent")

def known_success(status, expected):
    need(type(status) is str and status == expected, "missing/unknown/failed execution status")

class RetainedAuthority:
    def __init__(self, kind, archive_raw, source_raw, pins):
        need(kind in ("Q26", "B35"), "unregistered authority kind")
        self.kind, self.pins = kind, pins
        source = sealed_zip(source_raw, pins["authority_sources"], pins["authority_sources"]["members"])
        self.source = source
        self.protocol_raw = source[("wsp32" if kind == "Q26" else "four_arm") + "/PROTOCOL_FROZEN.json"]
        self.protocol = load_json(self.protocol_raw)
        ap = pins["archives"][kind]
        self.members = sealed_zip(archive_raw, ap, ap["members"])
        self.archive_raw, self.source_raw = archive_raw, source_raw
        self.prefix = "run/" if kind == "Q26" else "evidence/"
        self.complete = manifest_links(self.members, self.prefix + "COMPLETE.json", self.prefix)
        self.receipt_raw = self.members["HOST_TRANSPORT_RECEIPT.json"]
        self.receipt = load_json(self.receipt_raw)
        self.results_raw = self.members[self.prefix + "RESULTS.json"]
        self.results = load_json(self.results_raw)
        self.forward_raw = self.members[self.prefix + "COMPLETE_FORWARD.json"]
        self.forward = load_json(self.forward_raw)
        self.worlds = pins["world_identity"]
        need(self.protocol["world_identity"] == self.worlds, "world/law/H identity differs")
        need(sha(self.protocol_raw) == ap["protocol_sha256"], "authority protocol identity")
        need(self.results["protocol_sha256"] == ap["protocol_sha256"], "results protocol identity")
        need(self.receipt["protocol_sha256"] == ap["protocol_sha256"], "execution protocol identity")
        need(self.receipt["publication_commit"] == ap["source_publication_commit"], "dispatch source commit")
        self._sources()
        self._profiles()
        self._q26() if kind == "Q26" else self._b35()

    def _sources(self):
        prefix = "wsp32/" if self.kind == "Q26" else "four_arm/"
        for name, digest in self.protocol["source_sha256"].items():
            need(sha(self.source[prefix + name]) == digest, "original source identity: " + name)
        # This map includes full40 commit and per-file hashes of historical
        # policy/law sources. We bind it but do not import or execute those files.
        need(self.protocol["source_binding"] == self.pins["historical_source_binding"],
             "policy/law implementation lineage differs")
        need(self.protocol["baseline_canonical_sha256"] == self.pins["checkpoints"]["A"]["canonical_sha256"],
             "parent canonical lineage differs")

    def _profiles(self):
        p = self.pins["numeric_profile"]
        for suffix in ("BEFORE", "AFTER"):
            need(sha(self.members[self.prefix + "PROFILE_" + suffix + ".json"]) == p["public_report_sha256"],
                 "retained profile report differs")
            need(sha(self.members["private/RUNTIME_" + suffix + ".json"]) == p["private_report_sha256"],
                 "retained private runtime report differs")
            report = self.results["numeric_profile_" + suffix.lower()]
            need(report["all_declared_profile_gates_pass"] is True, "original profile gates")
            need(report["selected_public_sha256"] == p["selected_public_sha256"] and
                 report["selected_private_sha256"] == p["selected_private_sha256"], "selected profile identity")
            need(report["checks"] and all(v is True for v in report["checks"].values()), "profile checks incomplete")
        need(self.results["numeric_profile_before"] == self.results["numeric_profile_after"], "numeric profile changed")

    def _world_forward(self, w, expected):
        need(w["world_id"] == expected["world_id"] and w["states"] == expected["states"], "full-state support")
        need(w["hidden_audit_sha256"] == expected["snapshot_H_sha256"], "current H identity")
        need(expected["snapshot_H_sha256"] != expected["original_frozen_H_sha256"], "old H failure distinction lost")

    def _q26(self):
        r, f, receipt = self.results, self.forward, self.receipt
        known_success(r["status"], "completed")
        known_success(self.complete["status"], "completed_all_declared_gates_pass")
        known_success(receipt["scientific_status"], "completed_all_declared_gates_pass")
        need(receipt["scientific_process_return_code"] == 0 and receipt["collection_complete"] is True,
             "original child completion")
        need(receipt["all_declared_scientific_gates_pass"] is True and receipt["fixed_input_preflight_pass"] is True,
             "original execution preflight")
        for role, key in (("mother_gzip", "A"), ("candidate_gzip", "Q26")):
            need(receipt["checked_input_files"][role]["sha256"] == self.pins["checkpoints"][key]["sha256"],
                 "historical checkpoint input identity")
        need(r["snapshot_archive_sha256"] == self.pins["snapshot_archive_sha256"], "snapshot identity")
        need(r["all_declared_gates_pass"] is True and r["inputs_unchanged"] is True, "original gates/input retention")
        for key in ("optimizer_calls", "parameter_edits", "original_prepare_world_calls", "new_candidate_generation"):
            need(r[key] == 0, "unexpected original operation: " + key)
        need(r["original_H_identity_still_differs"] is True and r["original_wsp28_failure_unchanged"] is True,
             "historical H failure must remain")
        need(canonical(r["complete_candidate_forward"]) == canonical(f), "full-forward report link")
        need(f["candidate_predict_calls"] == f["additional_single_layer_hidden_audits"] == f["states"] == 1004,
             "complete predict coverage")
        need(f["full_original_numpy_predict"] is True and f["all_execution_gates_pass"] is True,
             "complete original forward required")
        need(f["additional_represent_calls"] == 0 and f["no_monkeypatch_or_trace_hook"] is True,
             "original forward contract")
        for k in ("candidate_predict_calls_started", "candidate_predict_calls_completed", "hidden_audit_calls_started", "hidden_audit_calls_completed"):
            need(r["progress"][k] == 1004 and self.complete["progress"][k] == 1004, "forward counters")
        for name, count in (("Q", 1500), ("terminal", 1284)):
            n = load_json(self.members[self.prefix + "NATIVE_" + name + ".json"])
            need(n == r["native_rows"][name], "native report link")
            need(n["all_native_gates_pass"] is True, "original native gate failed")
            for k in ("rows", "native_calls", "native_acceptances", "semantic_acceptances", "requested_margin_acceptances"):
                need(n[k] == count, "original native full row coverage")
            for k in ("native_refusals", "false_acceptances", "oracle_mismatches", "enclosure_failures", "width_bound_failures"):
                need(n[k] == 0, "original native disagreement")
        need(len(f["worlds"]) == len(self.worlds) == 2, "two fixed worlds required")
        self.objective_rows = []
        for w, e in zip(f["worlds"], self.worlds, strict=True):
            self._world_forward(w, e)
            for key in ("actual_action_sha256", "target_action_sha256"):
                need(w[key] == e["fixed_target_action_sha256"], "original masked action identity")
            for key in ("target_action_mismatches", "original_tie_rule_failures", "fixed_terminal_word_changes", "hidden_audit_changed_words"):
                need(w[key] == 0, "original forward disagreement")
            need(w["actual_margin_gate_exact"] == self.protocol["actual_margin_gate"], "machine margin threshold")
            need(F(w["actual_editable_margin_exact"]) >= F(self.protocol["actual_margin_gate"]), "machine margin inadequate")
            need(set(w["evaluations"]) == set(LAWS), "both fixed laws required")
            for law in LAWS:
                v = w["evaluations"][law]
                need(v["exact_value_sha256"] == e["exact_value_sha256"][law], "complete exact value identity")
                need(w["exact_target_value_hash_matches"][law] is True, "original exact value readback")
                need(sum(v["all_state_" + n + "_count"] for n in ("negative", "positive", "zero")) == e["states"], "all-state count")
                self.objective_rows.append({"world_id": e["world_id"], "law": law, "states": e["states"],
                    "negative": v["all_state_negative_count"], "minimum_exact": v["all_state_min_delta_exact"],
                    "value_vector_sha256": v["exact_value_sha256"]})
        self.measurement_complete = True

    def _b35(self):
        r, f, receipt = self.results, self.forward, self.receipt
        known_success(r["status"], "measurement_complete")
        known_success(self.complete["status"], "measurement_complete")
        need(receipt["child_returncode"] == 0 and receipt["completed_measurement"] is True and
             receipt["timed_out"] is False and receipt["failure"] is None, "original B35 execution incomplete")
        need(sha(self.results_raw) == self.complete["results_sha256"], "complete results link")
        need(receipt["input_sha256_before"] == receipt["input_sha256_after"], "original immutable inputs changed")
        expected_inputs = {"baseline": self.pins["checkpoints"]["A"]["sha256"],
            "q26-checkpoint": self.pins["checkpoints"]["Q26"]["sha256"],
            "q26-forward-archive": self.pins["archives"]["Q26"]["sha256"],
            "snapshot": self.pins["snapshot_archive_sha256"],
            "b35-archive": self.protocol["B35_archive"]["sha256"]}
        need(receipt["input_sha256_before"] == expected_inputs, "B35 input lineage")
        need(r["structural_execution_gates_pass"] is True and r["source_checkpoint_unchanged"] is True and
             r["frozen_archives_unchanged"] is True, "original structural gates")
        need(r["production_adoption"] is False and r["efficacy_selected"] is False, "measurement is not adoption")
        need(canonical(r["complete_forward"]) == canonical(f), "B35 complete forward report link")
        need(f["new_full_predict_calls"] == f["independent_hidden_audits"] == 2008 and
             f["full_original_predict"] is True and f["no_affine_surrogate_used_as_complete_predict"] is True,
             "B35/QB complete original predicts")
        for k in ("candidate_predict_calls_started", "candidate_predict_calls_completed", "hidden_audit_calls_started", "hidden_audit_calls_completed"):
            need(r["progress"][k] == receipt["progress"][k] == 2008, "B35 execution counters")
        for k in ("LP_calls", "native_calls", "gradient_updates", "original_prepare_calls", "new_holdout", "scale_searches"):
            need(r["progress"][k] == 0, "unexpected B35 operation")
        need(len(f["worlds"]) == 2 and len(r["evaluations"]) == 4, "two worlds and two laws")
        edits = load_json(self.members["evidence/STORED_WORD_EDITS.json"])
        need(edits == r["stored_word_edits"], "stored-word report link")
        b = edits["B35"]
        cp = self.pins["checkpoints"]["B35"]
        need(b["checkpoint_gzip_sha256"] == cp["sha256"] and
             b["canonical_checkpoint_sha256"] == cp["canonical_sha256"], "actual B35 artifact identity")
        need(b["changed_B_words"] == 49 and b["Q_words_unchanged"] is True and
             b["outside_B_canonical_content_unchanged"] is True, "physical B support")
        exact_bytes(self.members["private/B35_CHECKPOINT.json.gz"], cp)
        for w, e in zip(f["worlds"], self.worlds, strict=True):
            need(w["world_id"] == e["world_id"] and set(w["arms"]) == {"B35", "Q26_B35"}, "B35 fixed world arms")
            for arm in ("B35", "Q26_B35"):
                v = dict(w["arms"][arm], world_id=w["world_id"])
                self._world_forward(v, e)
                need(v["fixed_H_words_unchanged"] is True and v["original_masked_argmax_first_index_ties"] is True,
                     "original H/legal action contract")
        self.objective_rows = []
        expected_pairs = {(e["world_id"], l): e for e in self.worlds for l in LAWS}
        need({(x["world_id"], x["law"]) for x in r["evaluations"]} == set(expected_pairs), "exact world-law coverage")
        for item in r["evaluations"]:
            e = expected_pairs[(item["world_id"], item["law"])]
            raw = self.members["evidence/" + item["public_file"]]
            need(sha(raw) == item["public_sha256"], "complete per-world report identity")
            world = load_json(raw)
            need(world["world_id"] == e["world_id"] and world["law"] == item["law"] and world["states"] == e["states"],
                 "per-world/law report scope")
            need(world["primary_scope"] == "exact frozen normalized finite point-law graph", "normalized objective scope")
            delta = world["arms"]["B35"]["normalized_delta_from_A"]
            need(delta == world["contrasts"]["B35-A"]["normalized_delta"], "full B35 contrast link")
            need(delta["count"] == e["states"] and sum(delta[k] for k in ("negative", "positive", "zero")) == e["states"],
                 "B35 all-state coverage")
            need(delta["negative"] == item["arms"]["B35"]["all_state_negative_delta_from_A"], "B35 summary count link")
            need(delta["root_exact"] == item["arms"]["B35"]["root_delta_from_A_exact"], "B35 root value link")
            need((F(delta["minimum_exact"]) < 0) == (delta["negative"] > 0), "B35 sign/count consistency")
            self.objective_rows.append({"world_id": e["world_id"], "law": item["law"], "states": e["states"],
                "negative": delta["negative"], "minimum_exact": delta["minimum_exact"],
                "delta_vector_sha256": delta["exact_vector_sha256"]})
        self.measurement_complete = True

    def finite_value_pass(self):
        return (len(self.objective_rows) == 4 and
                all(x["negative"] == 0 and F(x["minimum_exact"]) >= 0 for x in self.objective_rows))

    def base_bundle_members(self):
        # Duplicate original receipts are deliberate explicit evidence roles.
        # The complete archive is always retained, not replaced by these views.
        return {"EXECUTION_ARCHIVE.zip": self.archive_raw,
                "AUTHORITY_SOURCES.zip": self.source_raw,
                "ORIGINAL_PROTOCOL.json": self.protocol_raw,
                "EXECUTION_RECEIPT.json": self.receipt_raw,
                "COMPLETE_FORWARD.json": self.forward_raw,
                "OBJECTIVE_REPORT.json": self.results_raw}
