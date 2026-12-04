#!/usr/bin/env python3
"""Offline original-byte controls; fabricated provider evidence, no network."""
import copy
import json
from pathlib import Path
import unittest

import hia_maintenance_execution_readback as r

TOOLS = json.loads((Path(__file__).parent / "frozen-tools.json").read_text())
CONTEXT = "maintenance:offline-control-only"


def identity(arm="ordinary"):
    return {
        "campaign_sha256": "1" * 64, "cohort_sha256": "2" * 64,
        "task_index": 0, "task_id": "synthetic-offline-control",
        "parent_commit": "3" * 40, "public_requirement_sha256": "4" * 64,
        "private_oracle_authority_sha256": "5" * 64, "runtime_commit": "6" * 40,
        "derived_cli_sha256": "7" * 64, "native_evaluator_sha256": "8" * 64,
        "arm": arm, "model": r.MODEL, "reasoning_effort": "high",
        "token_limit": 125000, "feedback_rounds": 4, "work_seconds": 1800,
        "cleanup_seconds": 3,
    }


def events_bytes(events, crlf=False):
    raw = b"".join(b"event: " + event["type"].encode() + b"\ndata: " + r.encoded(event) + b"\n\n"
                   for event in events) + b"data: [DONE]\n\n"
    return raw.replace(b"\n", b"\r\n") if crlf else raw


def journal_bytes(events):
    return b"".join(r.encoded({"sequence": index, "elapsed_ns": index * 1000, "event": event}) + b"\n"
                    for index, event in enumerate(events))


def rebind(bundle, ident=None):
    ident = ident or identity()
    records = [json.loads(line) for line in bundle["journal"].splitlines()]
    request = next(row for row in reversed(records) if row["event"]["kind"] == "request")
    complete = next(row for row in reversed(records) if row["event"]["kind"] == "completed")
    charged = sum(row["event"]["conservative_charge"] for row in records
                  if row["event"]["kind"] == "completed")
    original = json.loads(bundle["original_request"])
    adapted = {key: value for key, value in original.items()
               if key not in ("client_metadata", "stream_options")}
    receipt = {
        "schema": "hepta.runtime.maintenance-execution-delivery.v1",
        "identity_sha256": r.sha(r.encoded(ident)),
        "adapted_request_sha256": r.sha(r.encoded(adapted)),
        "journal_prefix_sha256": r.sha(bundle["journal"]),
        "journal_prefix_bytes": len(bundle["journal"]),
        "request_sequence": request["sequence"],
        "completed_sequence": complete["sequence"],
        "response_id": complete["event"]["response_id"],
        "observed_charge": complete["event"]["conservative_charge"],
        "cumulative_charge": charged,
        "completion_elapsed_ns": complete["elapsed_ns"],
    }
    for name in ("original_request", "count_request", "count_response",
                 "generation_request", "generation_response"):
        receipt[name + "_sha256"] = r.sha(bundle[name])
    bundle["receipt"] = r.encoded(receipt)
    return bundle


def fixture(arm="ordinary"):
    ident = identity(arm)
    original = {"model": r.MODEL, "input": [], "instructions": "synthetic offline control",
                "tools": copy.deepcopy(TOOLS), "reasoning": {"effort": "high"},
                "store": False, "stream": True, "client_metadata": {"control": "no provider"},
                "stream_options": {"include_usage": True}}
    adapted = {key: value for key, value in original.items()
               if key not in ("client_metadata", "stream_options")}
    wire = {**adapted, "max_output_tokens": 64, "truncation": "disabled"}
    count = {"object": "response.input_tokens", "input_tokens": 100}
    usage = {"input_tokens": 100, "input_tokens_details": {"cached_tokens": 30},
             "output_tokens": 20, "output_tokens_details": {"reasoning_tokens": 7},
             "total_tokens": 120}
    output = {"id": "fc_offline_1", "type": "function_call", "call_id": "call_offline_1",
              "namespace": r.NAMESPACE, "name": "maintenance_describe",
              "arguments": json.dumps({"idempotency_key": "offline-control-1"}, separators=(",", ":")),
              "status": "completed"}
    initial = {**output, "arguments": "", "status": "in_progress"}
    terminal = {"id": "resp_offline_1", "model": r.MODEL, "status": "completed",
                "reasoning": {"effort": "high"}, "max_output_tokens": 64,
                "output": [output], "usage": usage}
    stream = [
        {"type": "response.created", "response": {"id": "resp_offline_1", "model": r.MODEL,
                                                 "status": "in_progress"}},
        {"type": "response.output_item.added", "output_index": 0, "item": initial},
        {"type": "response.output_item.done", "output_index": 0, "item": copy.deepcopy(output)},
        {"type": "response.completed", "response": copy.deepcopy(terminal)},
    ]
    events = [
        {"kind": "claim", "identity": ident},
        {"kind": "request", "round": 1, "original": adapted},
        {"kind": "reserved", "count": count, "wire_body": wire, "maximum_charge": 228},
        {"kind": "completed", "response_id": "resp_offline_1", "usage": usage,
         "conservative_charge": 127},
    ]
    bundle = {
        "journal": journal_bytes(events), "original_request": r.encoded(original),
        "count_request": r.encoded(r.count_body(adapted, TOOLS)),
        "count_response": r.encoded(count), "generation_request": r.encoded(wire),
        "generation_response": events_bytes(stream), "receipt": b"{}",
    }
    return rebind(bundle, ident), events, stream


class OriginalByteControls(unittest.TestCase):
    def accept(self, bundle, ident=None):
        return r.verify_delivery(bundle, ident or identity(), TOOLS, CONTEXT)

    def reject(self, bundle, ident=None):
        with self.assertRaises(r.Refused):
            self.accept(bundle, ident)

    def stream_change(self, mutate):
        bundle, _events, stream = fixture()
        mutate(stream)
        bundle["generation_response"] = events_bytes(stream)
        self.reject(rebind(bundle))

    def journal_change(self, mutate):
        bundle, events, _stream = fixture()
        mutate(events)
        bundle["journal"] = journal_bytes(events)
        self.reject(rebind(bundle))

    def test_complete_original_bytes_both_arms_keep_explicit_no_provider_claim(self):
        for arm in ("ordinary", "ndu"):
            bundle, _, _ = fixture(arm)
            result = self.accept(bundle, identity(arm))
            self.assertEqual(result["status"], "PASS_ORIGINAL_BYTES_ONLY")
            self.assertFalse(result["generation_admitted"])
            self.assertFalse(result["provider_qualification"])
            self.assertEqual(result["observed_usage"]["conservative_charge"], 127)
            self.assertEqual(result["observed_usage"]["cached_input_tokens"], 30)
            self.assertEqual(result["remaining_tokens"], 124873)
            self.assertEqual(result["permits"][0]["name"], "maintenance_describe")
            self.assertIsNone(result["money"])

    def test_full_original_catalog_is_preserved_and_not_an_eight_name_allowlist(self):
        bundle, _, _ = fixture()
        modified = copy.deepcopy(TOOLS)
        modified[0]["tools"][0]["parameters"]["additionalProperties"] = True
        with self.assertRaises(r.Refused):
            r.verify_delivery(bundle, identity(), modified, CONTEXT)
        self.assertEqual(len(TOOLS[0]["tools"]), 8)

    def test_raw_wire_change_fails_before_semantic_equivalence(self):
        for name in ("original_request", "count_request", "count_response",
                     "generation_request", "generation_response"):
            bundle, _, _ = fixture()
            bundle[name] += b" "
            self.reject(bundle)

    def test_wrong_cohort_arm_parent_cli_or_model_cannot_self_select_authority(self):
        for key, value in (("cohort_sha256", "a" * 64), ("arm", "ndu"),
                           ("parent_commit", "b" * 40), ("derived_cli_sha256", "c" * 64),
                           ("model", "another-model"), ("reasoning_effort", "medium"),
                           ("token_limit", 125001), ("feedback_rounds", 5)):
            bundle, _, _ = fixture()
            altered = identity(); altered[key] = value
            self.reject(bundle, altered)

    def test_duplicate_json_fields_are_not_silently_reduced(self):
        bundle, _, _ = fixture()
        bundle["count_response"] = b'{"object":"response.input_tokens","input_tokens":1,"input_tokens":100}'
        self.reject(rebind(bundle))
        with self.assertRaises(r.Refused):
            r.strict(b'{"x":1,"x":2}')

    def test_partial_and_empty_journals_never_reset_allowance(self):
        bundle, _, _ = fixture()
        for raw in (b"", bundle["journal"][:-1], bundle["journal"][:-20], b"\n"):
            candidate = copy.deepcopy(bundle); candidate["journal"] = raw
            self.reject(candidate)

    def test_unknown_or_reordered_journal_records_refused(self):
        for change in (
            lambda e: e[1].update(kind="unknown"),
            lambda e: e.reverse(),
            lambda e: e.insert(1, copy.deepcopy(e[0])),
        ):
            bundle, events, _ = fixture(); change(events)
            with self.assertRaises(r.Refused):
                r.read_budget(journal_bytes(events), identity(), TOOLS)

    def test_sequence_and_elapsed_time_are_monotonic_and_bounded(self):
        bundle, _, _ = fixture()
        for field, value in (("sequence", 2), ("elapsed_ns", -1),
                             ("elapsed_ns", 1800000000001), ("sequence", True)):
            rows = [json.loads(line) for line in bundle["journal"].splitlines()]
            rows[1][field] = value
            raw = b"".join(r.encoded(row) + b"\n" for row in rows)
            with self.assertRaises(r.Refused):
                r.read_budget(raw, identity(), TOOLS)
        rows = [json.loads(line) for line in bundle["journal"].splitlines()]
        rows[3]["elapsed_ns"] = 0
        with self.assertRaises(r.Refused):
            r.read_budget(b"".join(r.encoded(row)+b"\n" for row in rows), identity(), TOOLS)

    def test_missing_count_bool_count_and_zero_count_are_refused(self):
        for count in ({}, {"object": "wrong", "input_tokens": 100},
                      {"object": "response.input_tokens", "input_tokens": 0},
                      {"object": "response.input_tokens", "input_tokens": True}):
            self.journal_change(lambda e, count=count: e[2].update(count=count))

    def test_new_input_or_schema_after_count_is_refused(self):
        self.journal_change(lambda e: e[2]["wire_body"].update(instructions="changed after count"))
        self.journal_change(lambda e: e[2]["wire_body"].update(truncation="auto"))
        self.journal_change(lambda e: e[2]["wire_body"].update(max_output_tokens=65))

    def test_full_all_token_reservation_is_enforced_before_completion(self):
        self.journal_change(lambda e: e[2].update(maximum_charge=227))
        self.journal_change(lambda e: e[2]["wire_body"].update(max_output_tokens=62500))
        self.journal_change(lambda e: e[2]["wire_body"].update(max_output_tokens=15))

    def test_missing_reasoning_or_cached_fields_do_not_become_zero(self):
        for part, key in (("input_tokens_details", "cached_tokens"),
                          ("output_tokens_details", "reasoning_tokens")):
            self.journal_change(lambda e, part=part, key=key: e[3]["usage"][part].pop(key))

    def test_bad_usage_components_and_total_are_refused(self):
        mutations = [
            lambda u: u.update(input_tokens=101),
            lambda u: u["input_tokens_details"].update(cached_tokens=101),
            lambda u: u.update(output_tokens=65),
            lambda u: u["output_tokens_details"].update(reasoning_tokens=21),
            lambda u: u.update(total_tokens=121),
            lambda u: u.update(input_tokens=True),
        ]
        for mutate in mutations:
            self.journal_change(lambda e, mutate=mutate: mutate(e[3]["usage"]))

    def test_reasoning_charge_cannot_be_reduced_to_input_plus_output(self):
        self.journal_change(lambda e: e[3].update(conservative_charge=120))

    def test_pending_or_halted_journal_cannot_release_previous_output(self):
        bundle, events, _ = fixture()
        for suffix in ([{"kind": "halted"}],
                       [{"kind": "request", "round": 2, "original": events[1]["original"]}]):
            candidate = copy.deepcopy(bundle)
            candidate["journal"] = journal_bytes(events + suffix)
            self.reject(candidate)
            view = r.read_budget(candidate["journal"], identity(), TOOLS)
            self.assertEqual(view["charged"], 127)

    def test_unknown_usage_keeps_original_reservation_held(self):
        _, events, _ = fixture()
        raw = journal_bytes(events[:3] + [{"kind": "halted"}])
        view = r.read_budget(raw, identity(), TOOLS)
        self.assertEqual(view["held_or_charged"], 228)
        self.assertEqual(view["state"], "halted")
        self.assertFalse(view["generation_admitted"])

    def test_multi_request_accounting_and_four_round_limit(self):
        _, events, _ = fixture()
        all_events = events[:1]
        for index in range(4):
            group = copy.deepcopy(events[1:])
            group[0]["round"] = index + 1
            group[-1]["response_id"] = "response-" + str(index)
            all_events.extend(group)
        view = r.read_budget(journal_bytes(all_events), identity(), TOOLS)
        self.assertEqual(view["charged"], 508)
        self.assertEqual(len(view["completed"]), 4)
        for bad_round in (0, 5, True):
            altered = copy.deepcopy(all_events)
            altered[1]["round"] = bad_round
            with self.assertRaises(r.Refused):
                r.read_budget(journal_bytes(altered), identity(), TOOLS)

    def test_response_id_replay_is_refused_across_requests(self):
        _, events, _ = fixture()
        second = copy.deepcopy(events[1:]); second[0]["round"] = 2
        with self.assertRaises(r.Refused):
            r.read_budget(journal_bytes(events + second), identity(), TOOLS)

    def test_old_completion_or_wrong_prefix_cannot_release(self):
        for key, value in (("request_sequence", 2), ("completed_sequence", 2),
                           ("journal_prefix_bytes", 1), ("journal_prefix_sha256", "0"*64),
                           ("cumulative_charge", 0), ("completion_elapsed_ns", 0)):
            bundle, _, _ = fixture()
            receipt = json.loads(bundle["receipt"]); receipt[key] = value
            bundle["receipt"] = r.encoded(receipt)
            self.reject(bundle)

    def test_implicit_remote_inputs_are_refused(self):
        for external in ({"file_id": "file-1"}, {"previous_response_id": "r"},
                         {"type": "input_image", "image_url": "https://invalid"},
                         {"type": "mcp"}, {"conversation": "c"}):
            self.journal_change(lambda e, external=external: e[1]["original"]["input"].append(external))

    def test_only_two_documented_delivery_fields_may_be_removed(self):
        bundle, _, _ = fixture()
        original = json.loads(bundle["original_request"]); original["extra_client_option"] = True
        bundle["original_request"] = r.encoded(original)
        self.reject(rebind(bundle))

    def test_crlf_stream_preserves_full_terminal_binding(self):
        bundle, _, stream = fixture()
        bundle["generation_response"] = events_bytes(stream, crlf=True)
        self.assertEqual(len(self.accept(rebind(bundle))["permits"]), 1)

    def test_missing_or_duplicate_terminal_refused(self):
        self.stream_change(lambda s: s.pop())
        self.stream_change(lambda s: s.append(copy.deepcopy(s[-1])))
        self.stream_change(lambda s: s.insert(1, copy.deepcopy(s[0])))

    def test_foreign_model_response_and_increased_output_cap_refused(self):
        for key, value in (("id", "other"), ("model", "other"), ("max_output_tokens", 65)):
            self.stream_change(lambda s, key=key, value=value: s[-1]["response"].update({key: value}))

    def test_partial_sse_or_event_data_disagreement_refused(self):
        bundle, _, _ = fixture()
        for raw in (bundle["generation_response"][:-1],
                    bundle["generation_response"].replace(b"event: response.created", b"event: response.failed", 1),
                    b"data: [DONE]\n\n" + bundle["generation_response"]):
            candidate = copy.deepcopy(bundle); candidate["generation_response"] = raw
            self.reject(rebind(candidate))

    def test_streamed_tool_cannot_differ_from_terminal(self):
        self.stream_change(lambda s: s[2]["item"].update(name="maintenance_status"))
        self.stream_change(lambda s: s[2]["item"].update(arguments='{"idempotency_key":"changed"}'))

    def test_unregistered_tool_namespace_and_hidden_executable_kinds_refused(self):
        for key, value in (("namespace", "mcp__foreign"), ("name", "shell_command"),
                           ("type", "custom_tool_call")):
            def mutate(s, key=key, value=value):
                for item in (s[1]["item"], s[2]["item"], s[-1]["response"]["output"][0]):
                    item[key] = value
            self.stream_change(mutate)

    def test_added_foreign_item_cannot_disappear_at_terminal(self):
        self.stream_change(lambda s: s.insert(2, {"type": "response.output_item.added", "output_index": 1,
            "item": {"id": "hidden", "type": "function_call", "name": "shell_command"}}))

    def test_initial_tool_identity_cannot_switch_later(self):
        self.stream_change(lambda s: s[1]["item"].update(namespace="mcp__foreign"))

    def test_duplicate_tool_call_identity_and_key_are_refused(self):
        def mutate(s):
            s.insert(-1, {"type": "response.output_item.done", "output_index": 1,
                          "item": copy.deepcopy(s[2]["item"])})
            s[-1]["response"]["output"].append(copy.deepcopy(s[-1]["response"]["output"][0]))
        self.stream_change(mutate)

    def test_tool_arguments_cannot_supply_foreign_context(self):
        def mutate(s):
            for item in (s[1]["item"], s[2]["item"], s[-1]["response"]["output"][0]):
                item["name"] = "maintenance_status"
                item["arguments"] = '{"context":"foreign","idempotency_key":"offline-control-1"}'
        self.stream_change(mutate)

    def test_two_plans_cannot_skip_a_feedback_round(self):
        def mutate(s):
            first = s[-1]["response"]["output"][0]
            first.update(name="maintenance_plan", arguments=json.dumps(
                {"context": CONTEXT, "idempotency_key": "plan-one"}))
            s[2]["item"] = copy.deepcopy(first)
            s[1]["item"] = {**first, "arguments": "", "status": "in_progress"}
            second = {**first, "id": "fc2", "call_id": "call2",
                      "arguments": json.dumps({"context": CONTEXT, "idempotency_key": "plan-two"})}
            s.insert(-1, {"type": "response.output_item.done", "output_index": 1, "item": second})
            s[-1]["response"]["output"].append(second)
        self.stream_change(mutate)

    def test_terminal_and_journal_usage_must_match_exactly(self):
        self.stream_change(lambda s: s[-1]["response"]["usage"].update(total_tokens=999))

    def test_extra_bundle_or_receipt_members_are_refused(self):
        bundle, _, _ = fixture(); bundle["provider_api_key"] = b"not-a-real-key"
        self.reject(bundle)
        bundle, _, _ = fixture()
        receipt = json.loads(bundle["receipt"]); receipt["provider_admitted"] = True
        bundle["receipt"] = r.encoded(receipt)
        self.reject(bundle)

    def test_nonfinite_numbers_and_nonstrict_json_are_refused(self):
        for raw in (b'{"x":NaN}', b'{"x":Infinity}', b'{"x":1e10000}', b'{"x":1,}'):
            with self.assertRaises(r.Refused):
                r.strict(raw)


    def test_python_boolean_number_equality_cannot_change_receipt_identity(self):
        bundle, _, _ = fixture()
        receipt = json.loads(bundle["receipt"]); receipt["request_sequence"] = True
        bundle["receipt"] = r.encoded(receipt)
        self.reject(bundle)
        bundle, _, _ = fixture()
        receipt = json.loads(bundle["receipt"]); receipt["journal_prefix_bytes"] = float(receipt["journal_prefix_bytes"])
        bundle["receipt"] = r.encoded(receipt)
        self.reject(bundle)

    def test_json_number_spelling_cannot_replace_count_or_tool_schema_authority(self):
        bundle, _, _ = fixture()
        count = json.loads(bundle["count_response"]); count["input_tokens"] = 100.0
        bundle["count_response"] = r.encoded(count)
        self.reject(rebind(bundle))
        bundle, _, _ = fixture()
        original = json.loads(bundle["original_request"])
        member = original["tools"][0]["tools"][0]["parameters"]
        self.assertIs(member["additionalProperties"], False)
        member["additionalProperties"] = 0
        bundle["original_request"] = r.encoded(original)
        self.reject(rebind(bundle))
        bundle, _, _ = fixture()
        altered = copy.deepcopy(TOOLS)
        altered[0]["tools"][0]["parameters"]["additionalProperties"] = 0
        with self.assertRaises(r.Refused):
            r.verify_delivery(bundle, identity(), altered, CONTEXT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
