"""Owner-installed closed evidence registry. No request-supplied verdicts."""
from fractions import Fraction
from installed_profile import canonical, checked, decode, need, sha

LAWS = ("independent", "learned")


class TrustedVerifier:
    def __init__(self, profile, store):
        self.profile, self.store = profile, store

    def guard(self, name):
        reports = decode(checked(self.profile.spec["evidence"]["guards"]))
        report = reports[name]
        radius = Fraction(report["full196_parent_norm_squared_exact"]) <= 16
        need(radius == report["original_parent_R4_pass"], "retained R4 result consistency")
        original_pass = not report["old_failed_indices"] and not report["new_failed_indices"] and radius
        need(original_pass == report["passed"], "retained guard failure decomposition")
        box_pass = not report["original_Fraction_outer_box_failed_coordinates"]
        need(box_pass == report["outer_box_passed"], "retained outer box consistency")
        need(report["all_original_constraint_checks_including_radius"] == 46686,
             "complete original46686 predicate count")
        return {"original46686_passed": original_pass, "original_R4_passed": radius,
                "outer_box_passed": box_pass,
                "old_failed_indices": report["old_failed_indices"],
                "new_failed_indices": report["new_failed_indices"],
                "outer_box_failed_coordinates": report["original_Fraction_outer_box_failed_coordinates"]}

    def assess_registered_candidate(self, source_id, target_id, name):
        source, target = self.store.read_version(source_id), self.store.read_version(target_id)
        expected = self.profile.spec["models"][name]
        need(sha(target["gzip"]) == expected["sha256"], "candidate and installed evidence identity")
        decision = {"schema": "hepta.owner-installed-decision.v1",
                    "owner_scope": self.profile.scope_id, "mode": self.profile.mode,
                    "source_version": source_id, "target_version": target_id,
                    "source_gzip_sha256": sha(source["gzip"]),
                    "target_gzip_sha256": sha(target["gzip"]),
                    "candidate_id": name, "Actor_calls": 0, "DP_recomputations": 0,
                    "fit_calls": 0, "new_scientific_evaluation": False,
                    "production_eligible": False, "allowed": False,
                    "actor_identity": self.profile.actor_identity,
                    "qualification_only": self.profile.mode == "fixture_transaction"}
        if source_id == target_id:
            decision.update(status="RETAINED_NOOP", reasons=["retained_original_bytes_not_quality_acceptance"])
            if self.profile.mode == "trusted177":
                decision["retained_original_guard"] = self.guard(name)
            return decision
        self.store.check_only_Q_changed(source_id, target_id)
        if self.profile.mode == "fixture_transaction":
            return self.fixture(decision, source, target, name)
        return self.real(decision, name)

    def fixture(self, decision, source, target, name):
        need(name == "e6", "fixture target is installed existing E6 only")
        need(sha(source["gzip"]) == self.profile.spec["models"]["parent"]["sha256"],
             "fixture begins from exact retained parent")
        import struct
        goal = self.profile.artifact_bytes("e6")
        model = self.store.codec.read_model(goal, sha(goal))
        goal_head = self.store.codec.word_bytes(self.store.codec.extract_head(model))
        def distance(head):
            return sum((Fraction(x) - Fraction(y)) ** 2 for x, y in
                       zip(struct.unpack("<147d", head[:1176]), struct.unpack("<147d", goal_head[:1176])))
        before, after = distance(source["head"]), distance(target["head"])
        allowed = after < before
        decision.update(status="FIXTURE_ACCEPTED" if allowed else "FIXTURE_REJECTED",
                        allowed=allowed, reasons=[] if allowed else ["fixture_fixed_distance_not_improved"],
                        fixture_objective="Exact Q distance to operator-installed existing E6 bytes",
                        fixture_before_exact=str(before), fixture_after_exact=str(after),
                        real_task_quality_accepted=False, priced_NDU_claimed=False)
        return decision

    def real(self, decision, name):
        spec = self.profile.spec
        need(decision["source_gzip_sha256"] == spec["models"]["parent"]["sha256"],
             "registered177 evidence uses exact parent source")
        for pin in spec["evidence"].values():
            checked(pin)
        frozen = decode(checked(spec["evidence"]["candidate_freeze"]))
        need(frozen["actual_profile_sha256"] == spec["numeric_profile"]["sha256"],
             "same frozen numeric epoch")
        selected = decode(checked(spec["evidence"]["selection"]))
        need(selected["train_values_used_for_selection"] is False and
             selected["audit_values_used_for_selection"] is False, "original selection roles")
        rows = decode(checked(spec["evidence"]["development"]))
        validation = [row for row in rows if row["role"] == "validation"]
        need(len(validation) == 16 and sum(row["states"] for row in validation) == 7100,
             "exact validation16 state support")
        guard = self.guard(name)
        negatives = {law: 0 for law in LAWS}
        structural_cases, path_failures, roots = [], [], {law: [] for law in LAWS}
        for row in validation:
            arm = row["arms"][name]
            structure = arm["structural"]
            any_violation = any(structure["violations"].values())
            need((not any_violation) == structure["all_original_structural_predicates"],
                 "individual structural predicate consistency")
            if any_violation:
                structural_cases.append(row["case_id"])
            for failure in structure["required_path_failures"]:
                path_failures.append({"case_id": row["case_id"], "failure": failure})
            for law in LAWS:
                paired = arm["paired"][law]["parent"]
                need(paired["negative"] == len(paired["negative_state_indices"]),
                     "negative state indices and count")
                negatives[law] += paired["negative"]
                roots[law].append(Fraction(paired["root_delta_exact"]))
        reasons = []
        if not guard["original46686_passed"]:
            reasons.append("original46686_failure")
        if not guard["outer_box_passed"]:
            reasons.append("original_Fraction_outer_box_failure")
        if any(negatives.values()):
            reasons.append("validation_any_state_value_regression")
        if structural_cases or path_failures:
            reasons.append("validation_actual_original_structural_or_path_failure")
        if name in selected["outcomes"]:
            need(reasons == selected["outcomes"][name]["reasons"], "original exact rejection reconstruction")
        need(spec["ndu_pricing"] is None, "this frozen profile has no admitted pricing implementation")
        owner_reasons = ["UNPRICED_no_installed_NDU_price_and_amortization"]
        if name not in spec["main_fit_arms"]:
            owner_reasons.append("original_reference_control_not_main_fit")
        means = {law: sum(values, Fraction(0)) / 16 for law, values in roots.items()}
        if min(means.values()) <= 0:
            owner_reasons.append("no_strict_common_mean_task_gain")
        allowed = not reasons and not owner_reasons
        decision.update(status="REAL_EVIDENCE_ACCEPTED" if allowed else "REAL_EVIDENCE_REJECTED",
                        allowed=allowed,
                        reasons=reasons + owner_reasons, original_selection_reasons=reasons,
                        owner_additional_reasons=owner_reasons, guard=guard,
                        validation_negative_state_counts=negatives,
                        validation_structural_failed_cases=structural_cases,
                        validation_required_path_failures=path_failures,
                        validation_required_path_failure_count=len(path_failures),
                        law_mean_root_deltas_exact={k: str(v) for k, v in means.items()},
                        NDU_price_status="UNPRICED", real_task_quality_accepted=False,
                        evidence_pins=spec["evidence"], audit_used_for_admission=False)
        return decision
