"""SOURCE_ONLY binding of completed all147 byte records for H26 projection.

The future runner must supply immutable complete bytes from its frozen,
root-reviewed manifest and separately bind the original outer tool terminal.
No function here launches a process, loads an ELF, or evaluates a model.
"""
from dataclasses import dataclass
import json
import struct
from saved_projection_adapter import (ACTIVE, STATES, STATE_BYTES, PARENT_SHA,
                                      decode_geometry, digest, extract_state, need)

UPSTREAM_KEY = "wsp601614-old33-all147-shared-preimages-20261221-v1"
UPSTREAM_OUTER_KEY = "wsp601614-all147-local-fallback-20261221-v1"
UPSTREAM_PROTOCOL_SHA = "a798958e46a4b4e0c3bbfdbb51c8279a933e4fffa6733d3007a445e45d7eb2d7"
UPSTREAM_ENVELOPE_SHA = "33ecc5f1ed6100e939129e51a3b2f50a6ddd2b762c984bdf73251f6811eef9c0"
RESULT_SHA = "09ffb448197cd1eb9dd7fb709656f3c7fda5be78797baeb7322f1b2228dcb12a"
GEOMETRY_SHA = "e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be"
INDEX_SHA = "d8b52981a61803095285d987cb1e54310c80fb80507f20a078ed3a396c064238"
EVENTS_SHA = "81ceb614600828f02cd5cd3f558d5e40e85e027ac2005f849b614085f6ff5c14"
ROLE_NAMES = (
    "result", "process", "compatibility_completion", "entry", "entry_collection",
    "geometry", "state_index", "events", "admission", "evidence_manifest",
    *tuple("state_%02d" % n for n in range(10)))


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate metadata key")
        out[key] = value
    return out


def _constant(token):
    raise ValueError("nonfinite JSON token: " + token)


def metadata(raw):
    # Resource timings retain their number lexemes as text. They are not
    # numerical input to the projection and no host-FP parse is needed here.
    return json.loads(raw, parse_float=str, parse_constant=_constant, object_pairs_hook=_pairs)


def _equal_count(obj, key, expected):
    need(type(obj[key]) is int and obj[key] == expected, "exact stored count: " + key)


def _hex_sha(value):
    need(type(value) is str and len(value) == 64 and
         all(c in "0123456789abcdef" for c in value), "canonical stored SHA256")
    return value


def _pin(raw, expected):
    need(type(expected) is dict and type(expected["bytes"]) is int and
         len(raw) == expected["bytes"] and digest(raw) == _hex_sha(expected["sha256"]),
         "all complete frozen input bytes")


@dataclass(frozen=True)
class RetainedDataset:
    geometry: object
    pages: tuple
    locations: tuple
    expected_native_calls: int = 9093
    expected_product_cuts: int = 8901
    expected_bias_cuts: int = 192
    source_parent: str = PARENT_SHA

    def state_bytes(self, state):
        need(type(state) is int and 0 <= state < STATES, "complete original state axis")
        page, offset, expected_sha = self.locations[state]
        raw = self.pages[page][offset:offset + STATE_BYTES]
        need(len(raw) == STATE_BYTES, "no incomplete state prefix")
        return raw, expected_sha


def _validate_events(raw, active_coordinates):
    need(len(raw) == 505328 and raw[:32] == b"S147EV01" + struct.pack("<II", 1, 8) + bytes(16),
         "complete fixed event header and size")
    position = 32
    count = 0

    def expect(tag, state, coordinate=65535, row=255):
        nonlocal position, count
        need(raw[position:position + 8] == struct.pack("<BHHBH", tag, state, coordinate, row, 0),
             "complete retained ordered state/row/family event trace")
        position += 8
        count += 1

    for state in range(STATES):
        expect(1, state)
        for row in range(3):
            expect(2, state, row=row)
            expect(3, state, row=row)
        for coordinate in active_coordinates:
            expect(4, state, coordinate=coordinate)
            expect(5, state, coordinate=coordinate)
        expect(6, state)
    need(count == 63162 and position == len(raw), "all original events and no unindexed suffix")
    return count


def bind_retained_dataset(raw_by_role, frozen_pins):
    """Validate retained data and local receipts; not an execution admission.

    The final runner is still required to bind the authentic root tool
    dispatch/terminal, source closure, producer protocol/envelope, collection
    index and qualified H26 image. This function deliberately has no means to
    fabricate these missing outer qualifications from a boolean argument.
    """
    need(type(raw_by_role) is dict and type(frozen_pins) is dict and
         set(raw_by_role) == set(frozen_pins) == set(ROLE_NAMES), "exact twenty dataset roles")
    for role in ROLE_NAMES:
        need(type(raw_by_role[role]) is bytes, "immutable complete input role")
        _pin(raw_by_role[role], frozen_pins[role])
    for role, expected in (("result", RESULT_SHA), ("geometry", GEOMETRY_SHA),
                           ("state_index", INDEX_SHA), ("events", EVENTS_SHA)):
        need(digest(raw_by_role[role]) == expected, "original completed producer anchor: " + role)
    result = metadata(raw_by_role["result"])
    process = metadata(raw_by_role["process"])
    compatibility = metadata(raw_by_role["compatibility_completion"])
    entry = metadata(raw_by_role["entry"])
    collection = metadata(raw_by_role["entry_collection"])
    need(result["schema"] == "hepta.shared147.real-inverse-compilation-result.v1" and
         result["scientific_key"] == UPSTREAM_KEY and result["shared_input_parent"] == PARENT_SHA and
         result["status"] == "ALL147_REAL_SAVED_INPUT_INVERSES_AND_POLICY_SWITCHES_COMPLETE" and
         result["worker_passed"] is True and result["complete_mathematical_compilation"] is True and
         result["failures"] == [], "actual complete all147 result, without changing its subject")
    _equal_count(result, "completed_state_records", STATES)
    for key in ("new_native_calls", "new_Actor_calls", "new_body_or_Belief_calls",
                "new_backup_BFS_DP_training_optimizer_calls", "new_parameter_or_checkpoint_candidates",
                "new_rank_bisection_queries", "old_qualifications_reexecuted"):
        _equal_count(result, key, 0)
    counts = result["worker_cost"]["counts"]
    for key, expected in (("states_completed", 319), ("family_state_constraints_completed", 30305),
                          ("f32_halfline_projections", 9093), ("variable_product_midpoint_cuts", 8901),
                          ("bias_direct_midpoint_minus_prefix_cuts", 192),
                          ("state_trace_family_records_encoded", 30305),
                          ("state_trace_family_records_decoded", 30305)):
        _equal_count(counts, key, expected)
    need(process["schema"] == "hepta.shared147.local-process-receipt.v1" and
         process["outer_execution_key"] == UPSTREAM_OUTER_KEY and process["scientific_key"] == UPSTREAM_KEY and
         process["protocol_sha256"] == UPSTREAM_PROTOCOL_SHA and
         process["envelope_sha256"] == UPSTREAM_ENVELOPE_SHA and
         process["overall_passed"] is True and process["all_ending_bytes_unchanged"] is True and
         process["stream_prefix_complete"] is True and process["errors"] == [] and
         process["unknown_launch_or_terminal_outcome"] is False and process["automatic_retry"] is False,
         "completed local parent receipt, not a cloud attestation")
    for key, expected in (("child_returncode", 0), ("raw_wait4_status", 0), ("Popen_attempts", 1),
                          ("parent_direct_target_or_native_calls", 0), ("original_cloud_mutations", 0)):
        _equal_count(process, key, expected)
    need(type(process["flags"]) is dict and
         set(process["flags"]) == {"kill_requested", "stream_overflow", "timed_out"} and
         all(value is False for value in process["flags"].values()) and
         process["collection"]["all_collected_members_equal"] is True and
         process["original_cloud_unknown_is_not_reclassified"] is True,
         "original successful collection and unchanged cloud UNKNOWN boundary")
    need(compatibility["schema"] == "hepta.shared147.local-parent-compatibility-completion.v1" and
         compatibility["scientific_key"] == UPSTREAM_KEY and
         compatibility["outer_execution_key"] == UPSTREAM_OUTER_KEY and
         compatibility["protocol_sha256"] == UPSTREAM_PROTOCOL_SHA and
         compatibility["is_cloud_receipt"] is False and compatibility["normal_provider_attestation"] is False and
         compatibility["legacy_filename_only"] is True and compatibility["entry_returned"] is True and
         compatibility["scientific_completed"] is True and compatibility["errors"] == [] and
         compatibility["all_transport_bytes_unchanged_after"] is True and
         compatibility["original_cloud_PUT_effects"] == "UNKNOWN" and
         compatibility["original_cloud_business_state"] == "RECONCILIATION_REQUIRED",
         "real local completion; original cloud attempt remains separately unresolved")
    _equal_count(compatibility, "entry_exit_code", 0)
    need(entry["scientific_key"] == UPSTREAM_KEY and entry["protocol_sha256"] == UPSTREAM_PROTOCOL_SHA and
         entry["overall_entry_passed"] is True and entry["worker_started"] is True and
         entry["worker_returned"] is True and entry["worker_passed"] is True and
         entry["ending_source_data_readback"] is True and entry["ending_runtime_readback"] is True and
         entry["ending_resource_gate"] is True and entry["denials"] == [] and entry["errors"] == [],
         "actual successful science entry and its ending guards")
    _equal_count(entry, "new_native_or_Actor_or_DP_calls", 0)
    need(collection["scientific_key"] == UPSTREAM_KEY and collection["collection_completed"] is True and
         collection["collection_error"] is None and collection["entry_passed_before_collection"] is True and
         collection["all_denials_including_collection"] == [] and
         collection["post_collection_source_runtime_resource_and_no_denial_guards"] is True and
         collection["collection_index"]["sha256"] == process["collection"]["index_sha256"],
         "entry and parent bind the same complete retained collection")
    _equal_count(collection, "new_target_calls_by_collection", 0)
    admission_pin = result["admission"]["receipt"]
    _pin(raw_by_role["admission"], admission_pin)
    geometry = decode_geometry(raw_by_role["geometry"], GEOMETRY_SHA)
    _pin(raw_by_role["geometry"], result["admission"]["geometry"])
    evidence = metadata(raw_by_role["evidence_manifest"])
    # Its complete byte hash is frozen; source data pins must also appear in
    # the actual completed worker manifest, not just in this new caller map.
    recorded = {row["path"]: row for row in result["evidence_before_result"]["complete_readback_files"]}
    need(len(recorded) == len(result["evidence_before_result"]["complete_readback_files"]) and
         result["evidence_before_result"]["poisoned_streams"] == {} and
         result["evidence_before_result"]["compiler_event_rows_written"] == 63162,
         "complete producer readback manifest and no poison")
    for role, name in (("geometry", "GEOMETRY_DOMAINS.json"), ("state_index", "STATE_PAGE_INDEX.json"),
                       ("events", "EVENTS.bin"), ("admission", "ADMISSION.json")):
        _pin(raw_by_role[role], recorded[name])
    need(type(evidence) is dict and evidence["poisoned_streams"] == {}, "retained final evidence is not poisoned")
    index = metadata(raw_by_role["state_index"])
    need(index["schema"] == "hepta.shared147.fixed-size-state-pages.v1" and
         index["geometry_sha256"] == GEOMETRY_SHA and index["complete_full_state_axis"] is True and
         index["unindexed_partial_tail_is_not_a_completed_state"] is True and
         index["reconstruction_requires_exact_GEOMETRY_DOMAINS_json"] is True,
         "full original indexed state axis")
    for key, expected in (("state_record_bytes", STATE_BYTES), ("shared_header_bytes", 4096),
                          ("family_record_bytes", 256), ("nonempty_families_per_state", ACTIVE),
                          ("full_state_count", STATES), ("completed_state_records", STATES)):
        _equal_count(index, key, expected)
    need(type(index["pages"]) is list and len(index["pages"]) == 10 and
         type(index["locations"]) is list and len(index["locations"]) == STATES,
         "all10 page records and319 state locations")
    pages = []
    for page in range(10):
        name = "STATE_%02d.bin" % page
        raw = raw_by_role["state_%02d" % page]
        first, count = page * 32, min(32, STATES - page * 32)
        expected_header = struct.pack("<8sHHII32s12x", b"S147PG01", 1, page, first, count,
                                      bytes.fromhex(GEOMETRY_SHA))
        need(len(raw) == 64 + count * STATE_BYTES and raw[:64] == expected_header,
             "exact complete page header and no partial or trailing bytes")
        page_record = index["pages"][page]
        need(page_record["path"] == name and page_record["declared_first_state"] == first and
             page_record["declared_states"] == count and page_record["completed_state_records"] == count,
             "page index has the original exact state span")
        _pin(raw, page_record["pin"])
        _pin(raw, page_record["actual_prefix_pin"])
        _pin(raw, recorded[name])
        pages.append(raw)
    locations = []
    for state, loc in enumerate(index["locations"]):
        page, within = divmod(state, 32)
        offset = 64 + within * STATE_BYTES
        need(type(loc["state"]) is int and loc["state"] == state and loc["path"] == "STATE_%02d.bin" % page and
             loc["offset"] == offset and loc["bytes"] == STATE_BYTES, "gap-free original state locations")
        locations.append((page, offset, _hex_sha(loc["sha256"])))
    _validate_events(raw_by_role["events"], geometry.active_coordinates)
    return RetainedDataset(geometry, tuple(pages), tuple(locations))


def extract_complete_catalog(dataset):
    """Decode all original records before any future native call is admitted.

    This is a deterministic byte/word adapter, not a new half-line compiler.
    The stored numerators, closure flags, directions and expected intervals
    are never recomputed. The only reconstructed magnitude is the exact D
    whose derivation was losslessly omitted from the producer's serialization.
    """
    need(type(dataset) is RetainedDataset, "fully source-bound retained dataset")
    requests, state_records = [], []
    product_count = bias_count = constant_count = 0
    for state in range(STATES):
        raw, expected_sha = dataset.state_bytes(state)
        record = extract_state(raw, state, expected_sha, dataset.geometry)
        state_records.append(record)
        for request in record.projections:
            need(len(requests) < 9093, "at most the frozen actual9093 projected cuts")
            product_count += request.kind == 1
            bias_count += request.kind == 3
            requests.append(request)
        constant_count += len(record.constant_records)
    need(len(requests) == 9093 and product_count == 8901 and bias_count == 192 and
         constant_count == 21212 and sum(r.family_records_checked for r in state_records) == 30305,
         "all original operations and all constant branches, no selection or omitted family")
    return tuple(requests), tuple(state_records)
