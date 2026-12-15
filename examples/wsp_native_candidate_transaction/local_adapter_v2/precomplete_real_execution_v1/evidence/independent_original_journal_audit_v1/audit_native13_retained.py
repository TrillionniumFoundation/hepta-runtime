# Copyright 2026 Muvon Un Limited
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Audit retained native13 bytes using only the Python standard library.

This program never imports producer modules or loads a native image. It reads
the original journal, hashes/decodes recorded packets, and compares already
retained bytes. It performs no model forward, DP, solver, training, or native
call. The report excludes all private parameter words and patch transcripts.
"""
import argparse
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import struct
import time

REQUEST = "c36ffdcd862a9329854223d79e4cbcae0a7a24a8570566e41a9a71a58ea57137"
PROFILE = "3c99069ab896c393a5069621b7cbffdfdd3b1e39889eb1da8ced6446a82cd5d6"
ADMISSION = "d345b93849f0f42b01c6f47f1a9a392e6fa3e5a3eb4a943dba036ce09bc3c1ab"
GO = "e4d9b0c9801bb6d1f52e3b689c99a7db7444e525"
LEDGER = "704ad65e9282bdc37ffac2c73ef00eca59b520ef70ea21667f29d4009d9c361c"
QUALIFICATION = "30a8c40c71f1622af243c11ea7e28ecf81460e18db9fec3a86e8fcebc79d26a1"
ZERO = "0" * 64
BINDINGS = (
	"transaction", "protocol", "goal_recipe", "data_manifest", "model_schema",
	"allowed_support", "parent_artifact", "parent_canonical", "parent_payload",
	"candidate_artifact", "candidate_canonical", "candidate_payload",
	"plan", "forward_patch", "inverse_patch", "verifier_manifest", "owner_context",
)
PHASES = ("EMPTY", "INSPECTED", "PLANNED", "EDIT_PENDING", "STAGED",
	"VERIFYING", "VERIFIED", "ACCEPTED_LOCAL", "ROLLBACK_REQUIRED",
	"ROLLING_BACK", "ROLLED_BACK", "QUARANTINED", "CANCELLED")
OPS = {1:"INSPECT", 2:"PLAN", 3:"BEGIN_EDIT", 4:"EDIT_RESULT",
	5:"BEGIN_VERIFY", 6:"VERIFY_GATE", 7:"ACCEPT_LOCAL",
	8:"BEGIN_ROLLBACK", 9:"ROLLBACK_RESULT"}
OUTCOMES = {0:"NONE", 1:"PASS", 2:"FAIL", 3:"ERROR"}
# (op, outcome, gate, resulting phase, resulting gate mask).
EXPECTED_STEPS = (
	(1,0,0,1,0), (2,0,0,2,0), (3,0,0,3,0), (4,1,0,4,0),
	(5,0,0,5,0), (6,1,1,5,1), (6,1,2,5,3), (6,1,4,6,7),
	(7,1,0,7,7), (8,0,0,9,7), (9,1,0,10,7),
)
EXPECTED_CALLS = (
	"controller_001", "controller_002", "controller_003", "patch_001",
	"controller_004", "controller_005", "controller_006", "controller_007",
	"controller_008", "controller_009", "controller_010", "patch_002",
	"controller_011",
)
STATE_MAGIC = int.from_bytes(b"WSPTXV1\0", "little")
EVENT_MAGIC = int.from_bytes(b"WSPTEV1\0", "little")

def sha(raw):
	return hashlib.sha256(raw).hexdigest()

def canonical(value):
	return json.dumps(value, sort_keys=True, separators=(",", ":"),
		allow_nan=False).encode()

def pairs(items):
	result = {}
	for key, value in items:
		if key in result:
			raise ValueError("duplicate JSON key")
		result[key] = value
	return result

def parse(raw):
	return json.loads(raw, object_pairs_hook=pairs,
		parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

class Audit:
	def __init__(self, root, bundle):
		self.root, self.bundle = Path(root), Path(bundle)
		self.checks = []
		self.raw = {}

	def require(self, condition, name):
		if not condition:
			raise AssertionError(name)
		self.checks.append(name)

	def read_inputs(self):
		manifest = parse((self.bundle / "RECOVERY_MANIFEST.json").read_bytes())
		for spec in manifest["files"]:
			name = spec["relative"]
			self.require(not Path(name).is_absolute() and ".." not in Path(name).parts,
				"bounded_recovery_path:" + name)
			raw = (self.root / name).read_bytes()
			self.require(len(raw) == spec["bytes"] and sha(raw) == spec["sha256"],
				"original_file_identity:" + name)
			self.require(name not in self.raw, "unique_recovery_path:" + name)
			self.raw[name] = raw
		self.require(len(self.raw) == 48, "exact_48_recovered_raw_files")
		return manifest

	def data(self, name):
		return parse(self.raw[name])

	def ledger(self):
		raw = self.raw["journal/private_native/NATIVE_LEDGER.jsonl"]
		self.require(len(raw) == 5759 and sha(raw) == LEDGER, "fixed_original_full_ledger")
		lines = raw.splitlines(keepends=True)
		self.require(len(lines) == 26 and all(x.endswith(b"\n") for x in lines),
			"26_complete_jsonl_records")
		rows = [parse(x) for x in lines]
		counts = {"controller":0, "patch":0}
		previous_time = -math.inf
		for index, identity in enumerate(EXPECTED_CALLS):
			before, after = rows[2*index:2*index+2]
			kind = identity.split("_")[0]
			counts[kind] += 1
			self.require(before["event"] == "before_native" and
				after["event"] == "native_returned" and
				before["id"] == after["id"] == identity and
				before["kind"] == after["kind"] == kind and
				before["case"] == after["case"] == "local_registered_candidate",
				"reservation_return_pair:" + identity)
			self.require(before["counts_upper_bound"] == after["returned"] == counts,
				"exact_cumulative_count:" + identity)
			self.require(before["mode"] == ("transaction_transition" if kind == "controller"
				else "actual_parameter_write_or_inverse"), "fixed_call_mode:" + identity)
			self.require(type(before["monotonic"]) in (int,float) and
				math.isfinite(before["monotonic"]) and before["monotonic"] >= previous_time,
				"monotonic_reservation:" + identity)
			previous_time = before["monotonic"]
			transcript = self.raw["journal/private_native/" + identity + ".json"]
			self.require(after["transcript_sha256"] == sha(transcript),
				"raw_transcript_digest:" + identity)
		self.require(counts == {"controller":11,"patch":2}, "13_exact_returned_calls")
		return lines, rows

	def metadata(self):
		request = self.data("journal/REQUEST.json")
		q = self.data("qualification/RESULTS.json")
		intent = self.data("execution/EXEC_INTENT.json")
		claim = self.data("journal/CLAIM.json")
		failure = self.data("journal/FINALIZATION_FAILURE.json")
		accepted = self.data("journal/RESULTS.json")
		self.require(sha(self.raw["journal/REQUEST.json"]) == REQUEST and
			request["op"] == "patch" and
			request["params"]["recipe_id"] == "q26_wsp32_current_profile", "fixed_original_request")
		self.require(sha(self.raw["qualification/RESULTS.json"]) == QUALIFICATION and
			q["status"] == "PASS" and q["injected_failures"] == 1 and
			q["request_sha256"] == REQUEST and q["profile_sha256"] == PROFILE and
			q["admission_sha256"] == ADMISSION and
			q["native_counts"] == {"controller":11,"patch":2},
			"original_qualification_exact_pass_identity")
		self.require(intent["publication_commit"] == GO and
			intent["native_hard_cap"] == {"controller":11,"patch":2} and
			intent["same_pid_exec"] is True, "original_root_go_and_budget")
		for flag, expected in (("--request-sha256",REQUEST),
				("--profile-sha256",PROFILE),("--admission-sha256",ADMISSION)):
			argv = intent["argv"]
			self.require(argv.count(flag) == 1 and argv[argv.index(flag)+1] == expected,
				"exec_intent_binding:" + flag)
		self.require(claim["request_sha256"] == REQUEST and
			claim["identity"]["profile_sha256"] == PROFILE and
			claim["retry_permitted"] is False, "exclusive_original_claim_binding")
		self.require(q["cleanup"] == failure and q["journal_complete"] is False and
			failure["status"] == "RESTORED_WITHOUT_COMPLETE" and
			failure["phase"] == "ROLLED_BACK" and
			failure["terminal_visibility"] == "ABSENT" and
			failure["whole_original_gzip_restored"] is True and
			failure["cleanup_attempted"] is True and
			failure["failure_record_retained"] is True and
			failure["host_quarantined"] is False and
			failure["native_counts_upper"] == failure["native_returned"] ==
				{"controller":11,"patch":2}, "original_rollback_failure_record")
		self.require(failure["error"] == {"type":"OSError",
			"message":"fixed qualification fault before COMPLETE publication"},
			"one_fixed_precomplete_injection")
		self.require(accepted["outcome"] == "ACCEPTED_LOCAL" and
			accepted["phase"] == "ACCEPTED_LOCAL" and
			accepted["native_counts_upper"] == accepted["native_returned"] ==
				{"controller":9,"patch":1}, "pre_injection_result_is_not_final_state")
		previous = ZERO
		phases = ("ADMITTED","BOUND_EFFECT_START","RETAINED_AUTHORITY_READY","BOUND_EFFECT_RETURN")
		for i, phase in enumerate(phases, 1):
			raw = self.raw[f"journal/EVENT_{i:03d}.json"]
			event = parse(raw)
			self.require(event["sequence"] == i and event["phase"] == phase and
				event["previous_sha256"] == previous, "host_event_chain:" + str(i))
			previous = sha(raw)
		probe = parse((self.bundle / "COMPLETE_ABSENCE_READBACK.json").read_bytes())
		message = "\n".join(x.get("text","") for x in probe["content"] if x.get("type") == "text")
		self.require(probe["isError"] is True and
			"FileNotFoundError: [Errno 2] No such file or directory: 'COMPLETE.json'" in message,
			"current_readonly_complete_absence_observation")
		self.require(q["new_model_solver_DP_training_calls"] == 0 and
			q["production_adoption"] is False and
			accepted["model_calls"] == accepted["solver_calls"] == accepted["DP_calls"] ==
				accepted["training_updates"] == 0 and
			accepted["new_per_state_scientific_validation"] is False,
			"retained_evidence_only_not_new_model_quality")
		return request, q, failure, accepted

	def controls(self, request):
		context = self.data("journal/NATIVE_CONTEXT.json")
		facts = self.data("journal/REGISTERED_PARAMETER_FACTS.json")
		history = self.data("journal/FAILURE_CONTROL_HISTORY.json")
		pre = self.data("journal/CONTROL_HISTORY.json")
		receipts = self.data("journal/FAILURE_RECEIPTS.json")
		self.require(len(history) == len(receipts) == 11 and pre == history[:9],
			"11_final_controls_extend_9_original_controls")
		self.require(sha(self.raw["journal/OWNER_CONTEXT.json"]) == context["owner_context"],
			"owner_context_raw_binding")
		self.require(context["transaction"] == sha(canonical({"profile":PROFILE,
			"session":request["session_id"],"request":REQUEST})),
			"transaction_identity_from_exact_profile_session_request")
		complete = dict(context)
		for role in ("parent","candidate"):
			for field, digest in zip(("artifact","canonical","payload"), facts[role+"_triplet"]):
				complete[role+"_"+field] = digest
		complete.update(plan=facts["plan_sha256"],
			forward_patch=facts["forward_patch_sha256"],inverse_patch=facts["inverse_patch_sha256"])
		self.require(set(complete) == set(BINDINGS), "exact_17_identity_bindings")
		prev_state = bytes(800)
		outputs, public_steps = [], []
		for index, (op, outcome, gate, phase, mask) in enumerate(EXPECTED_STEPS, 1):
			identity = f"controller_{index:03d}"
			t = self.data("journal/private_native/" + identity + ".json")
			before = bytes.fromhex(t["state_before_hex"])
			event = bytes.fromhex(t["event_before_hex"])
			out = bytes.fromhex(t["output_after_hex"])
			self.require(t["extents"] == [800,768,800] and t["status"] == 800 and
				len(before) == len(out) == 800 and len(event) == 768,
				"controller_abi_return:" + identity)
			self.require(before == prev_state and bytes.fromhex(t["state_input_after_hex"]) == before and
				bytes.fromhex(t["event_input_after_hex"]) == event and
				bytes.fromhex(t["output_before_hex"]) == b"\xa5"*800,
				"controller_chained_readonly_inputs:" + identity)
			old = struct.unpack_from("<8Q", before)
			h = history[index-1]
			receipt_hash = h["receipt_sha256"]
			receipt_raw = receipts[receipt_hash].encode()
			self.require(sha(receipt_raw) == receipt_hash, "receipt_content_digest:" + identity)
			receipt = parse(receipt_raw)
			bindings = dict(complete)
			if index == 1:
				for key in ("candidate_artifact","candidate_canonical","candidate_payload",
						"plan","forward_patch","inverse_patch"):
					bindings[key] = ZERO
			observed = (facts["parent_triplet"] if op in (1,9) else
				facts["candidate_triplet"] if op in (4,6,7) else [ZERO]*3)
			expected_intent = {"schema":"wsp-offline-transition-request-v1",
				"scope":"offline_frozen_finite_evidence_only","op":OPS[op],
				"expected_phase":PHASES[old[2]],"expected_sequence":index-1,
				"outcome":OUTCOMES[outcome],"gate":gate,"bindings":bindings,
				"previous_receipt":before[608:640].hex(),
				"prior_state_sha256":sha(before),
				"observed_artifact_canonical_payload":observed}
			self.require(h["intent"] == receipt["request"] == expected_intent and
				h["transition_returned"] is True and h["returned_state_sha256"] == sha(out),
				"independent_intent_receipt_state_binding:" + identity)
			encoded = struct.pack("<8Q", EVENT_MAGIC,1,op,old[2],index-1,outcome,gate,1)
			encoded += b"".join(bytes.fromhex(bindings[k]) for k in BINDINGS)
			encoded += before[608:640] + bytes.fromhex(receipt_hash)
			encoded += b"".join(bytes.fromhex(x) for x in observed)
			self.require(event == encoded, "all_768_event_bytes:" + identity)
			expected = bytearray(before)
			expected[:64] = struct.pack("<8Q",STATE_MAGIC,1,phase,index,mask,0,1,0)
			expected[64:608] = encoded[64:608]
			expected[608:640] = bytes.fromhex(receipt_hash)
			offset = 768 if op == 4 else {1:640,2:672,4:704}[gate] if op == 6 else 736 if op == 9 else None
			if offset is not None:
				expected[offset:offset+32] = bytes.fromhex(receipt_hash)
			self.require(out == bytes(expected), "all_800_returned_state_bytes:" + identity)
			if op == 6:
				self.require(receipt["verification_mode"] == "retained_verified_execution" and
					receipt["details"]["new_model_or_solver_or_DP_calls"] == 0,
					"retained_gate_authority:" + identity)
			elif op == 9:
				details = receipt["details"]
				self.require(all(details[k] is True for k in (
					"all_196_native_words_restored","whole_canonical_parent_restored",
					"original_container_fresh_readback_exact","recompression_not_used",
					"whole_artifact_restored_by_host_io")) and
					details["native_patch_call"] == 2 and
					details["restored_whole_artifact_sha256"] == facts["parent_triplet"][0],
					"rollback_receipt_scope")
			public_steps.append({"call":identity,"op":OPS[op],"outcome":OUTCOMES[outcome],
				"gate":gate,"phase":PHASES[phase],"sequence":index,"passed_gate_mask":mask,
				"state_sha256":sha(out),"receipt_sha256":receipt_hash})
			outputs.append(out)
			prev_state = out
		self.require(self.raw["journal/FINAL_STATE.bin"] == outputs[8] and
			self.raw["journal/FAILURE_FINAL_STATE.bin"] == outputs[10],
			"two_stored_states_bind_before_and_after_injection")
		return facts, receipts, public_steps

	def patches(self, facts):
		ts = [self.data(f"journal/private_native/patch_{i:03d}.json") for i in (1,2)]
		parsed = []
		for i, t in enumerate(ts,1):
			b = bytes.fromhex(t["base_before_hex"])
			p = bytes.fromhex(t["patch_before_hex"])
			out = bytes.fromhex(t["output_after_hex"])
			self.require(t["extents"] == [1568,3528,1568] and t["status"] == 1568 and
				len(b) == len(out) == 1568 and len(p) == 3528,
				"patch_exact_196_word_147_record_abi:" + str(i))
			self.require(bytes.fromhex(t["base_after_hex"]) == b and
				bytes.fromhex(t["patch_after_hex"]) == p and
				bytes.fromhex(t["output_before_hex"]) == b"\xa5"*1568,
				"patch_readonly_inputs:" + str(i))
			records = list(struct.iter_unpack("<QQQ", p))
			self.require([x[0] for x in records] == list(range(147)),
				"fixed_Q_support_only:" + str(i))
			expected = bytearray(b)
			for word, old, new in records:
				self.require(struct.unpack_from("<Q",b,word*8)[0] == old,
					"patch_expected_old_word:" + str(i) + ":" + str(word))
				expected[word*8:word*8+8] = struct.pack("<Q",new)
			self.require(bytes(expected) == out and b[147*8:] == out[147*8:],
				"all_recorded_output_words_and_49_protected_words:" + str(i))
			parsed.append((b,p,out,records))
		base, forward, candidate, frows = parsed[0]
		b2, inverse, restored, irows = parsed[1]
		self.require(b2 == candidate and restored == base and len(base)//8 == 196,
			"all_196_raw_words_restored")
		self.require(irows == [(i,new,old) for i,old,new in frows],
			"exact_inverse_records")
		self.require(facts["head_words"] == 196 and facts["head_bytes"] == 1568 and
			facts["changed_words"] == 147 and
			facts["allowed_indices"] == facts["changed_indices"] == list(range(147)) and
			facts["outside_support_unchanged"] is True,
			"registered_facts_support_matches_actual_transcripts")
		self.require(sha(base) == facts["parent_triplet"][2] and
			sha(candidate) == facts["candidate_triplet"][2] and
			sha(forward) == facts["forward_patch_sha256"] and
			sha(inverse) == facts["inverse_patch_sha256"],
			"physical_head_and_patch_identities")
		support = {"schema":"fit53-physical-head-support-v1",
			"word_dtype":"binary64-little-endian","head_words":196,"indices":list(range(147))}
		self.require(sha(canonical(support)) == facts["support_sha256"],
			"independently_serialized_allowed_support")
		plan = {"schema":"wsp-offline-native-edit-plan-v1",
			"parent":facts["parent_triplet"],"candidate":facts["candidate_triplet"],
			"support_sha256":facts["support_sha256"],
			"forward_patch_sha256":sha(forward),"inverse_patch_sha256":sha(inverse),
			"changed_words":147,
			"container_action":"reuse exact retained target only after native payload and full canonical match",
			"production_adoption":False}
		self.require(sha(canonical(plan)) == facts["plan_sha256"],
			"independently_serialized_plan_binding")
		return base, candidate, restored

	def containers(self, facts, base, candidate, restored, q):
		original = self.raw["journal/artifact/parent_original.bin"]
		returned = self.raw["journal/artifact/returned_parent.bin"]
		self.require(len(original) == len(returned) == 162370 and original == returned and
			sha(original) == facts["parent_triplet"][0] ==
				q["whole_original_gzip_sha256"], "every_original_gzip_byte_restored")
		with gzip.GzipFile(fileobj=io.BytesIO(original)) as stream:
			decoded = stream.read(16*1024*1024+1)
		self.require(len(decoded) <= 16*1024*1024, "bounded_parent_json_decode")
		model = parse(decoded)
		self.require(model.get("schema") == "joint-policy-v1" and
			model.get("public_dimensions") == 43 and model.get("head_dimensions") == [85,48,4],
			"exact_fit53_serialization_schema")
		w, b = model["network"]["w2"], model["network"]["b2"]
		self.require(type(w) is list and type(b) is list and len(w) == len(b) == 4 and
			all(type(row) is list and len(row) == 48 for row in w), "physical_4_by_49_head_shape")
		values = [x for row,bias in zip(w,b) for x in (*row,bias)]
		self.require(all(type(x) in (float,int) and math.isfinite(x) for x in values),
			"finite_parent_words")
		self.require(struct.pack("<196d",*values) == base, "full_checkpoint_head_is_patch_parent")
		parent_canonical = canonical(model)
		self.require(sha(parent_canonical) == facts["parent_triplet"][1],
			"full_parent_canonical_identity")
		def replace_head(payload):
			copy = parse(parent_canonical)
			values = struct.unpack("<196d",payload)
			self.require(all(math.isfinite(x) for x in values), "finite_serialized_head")
			for row in range(4):
				copy["network"]["w2"][row] = list(values[row*49:row*49+48])
				copy["network"]["b2"][row] = values[row*49+48]
			return canonical(copy)
		self.require(sha(replace_head(candidate)) == facts["candidate_triplet"][1],
			"retained_native_candidate_reconstructs_whole_frozen_canonical")
		self.require(replace_head(restored) == parent_canonical,
			"restored_head_reconstructs_exact_whole_parent_canonical")
		pre = self.data("journal/STORE_HISTORY.json")
		post = self.data("journal/FAILURE_STORE_HISTORY.json")
		self.require(len(pre) == 2 and len(post) == 3 and pre == post[:2],
			"whole_container_store_history_append_only")
		expected = (("parent_original.bin",162370,facts["parent_triplet"][0]),
			("candidate_staged.bin",162369,facts["candidate_triplet"][0]),
			("returned_parent.bin",162370,facts["parent_triplet"][0]))
		for row, (name,size,digest) in zip(post,expected):
			self.require(row == {"name":name,"bytes":size,"sha256":digest,
				"write_attempted":True,"readback_completed":True},
				"exact_original_store_receipt:" + name)
		return {"original_gzip_bytes":len(original),"parent_triplet":facts["parent_triplet"],
			"candidate_triplet":facts["candidate_triplet"],
			"all_original_gzip_bytes_equal":True,"all_196_parameter_words_equal":True,
			"parent_canonical_equal":True,"candidate_canonical_reconstruction_equal":True,
			"recompression_performed_by_auditor":False}

	def original_manifest(self, ledger_lines, receipts):
		m = self.data("journal/MANIFEST.json")
		self.require(m["schema"] == "wsp-local-hia-journal-manifest-v1" and len(m["files"]) == 37,
			"exact_preinjection_37_member_manifest")
		info = parse((self.bundle / "CANDIDATE_WHOLE_FILE_INFO.json").read_bytes())
		counts = {"direct_raw_file":0,"exact_original_ledger_prefix":0,"remote_whole_file_sha256":0}
		for name, spec in m["files"].items():
			if name == "private_native/NATIVE_LEDGER.jsonl":
				raw = b"".join(ledger_lines[:20])
				method = "exact_original_ledger_prefix"
			elif name == "artifact/candidate_staged.bin":
				self.require(info["path"].endswith("/artifact/candidate_staged.bin") and
					info["size"] == spec["bytes"] and info["sha256"] == spec["sha256"],
					"current_candidate_whole_file_info_matches_original_manifest")
				counts["remote_whole_file_sha256"] += 1
				continue
			else:
				raw = self.raw["journal/" + name]
				method = "direct_raw_file"
			self.require({"bytes":len(raw),"sha256":sha(raw)} == spec,
				"original_manifest_member:" + name)
			counts[method] += 1
			if name.startswith("receipts/"):
				digest = Path(name).stem
				self.require(raw == receipts[digest].encode(), "original_receipt_matches_failure_copy:" + digest)
		self.require("COMPLETE.json" not in m["files"] and
			"FAILURE_FINAL_STATE.bin" not in m["files"], "manifest_is_preinjection_cut_not_final_commit")
		return {"original_members":37,"methods":counts,
			"original_ledger_prefix_records":20,"current_ledger_records":26,
			"all_original_member_identities_verified":True,
			"candidate_gzip_body_not_downloaded":True,
			"final_rollback_manifest_not_claimed":True}

	def run(self):
		pins = self.read_inputs()
		lines, _ = self.ledger()
		request, q, failure, accepted = self.metadata()
		facts, receipts, steps = self.controls(request)
		base, candidate, restored = self.patches(facts)
		containers = self.containers(facts,base,candidate,restored,q)
		manifest = self.original_manifest(lines,receipts)
		return {"schema":"wsp13-independent-retained-byte-audit-v1",
			"status":"PASS_INDEPENDENT_RESTORATION_AUDIT",
			"original_scientific_job":pins["original_scientific_job"],
			"original_request_sha256":REQUEST,"original_profile_sha256":PROFILE,
			"original_admission_sha256":ADMISSION,"original_go_commit":GO,
			"original_qualification_result_sha256":QUALIFICATION,
			"original_qualification_wall_seconds":q["wall_seconds"],
			"original_native_counts":{"controller":11,"patch":2},
			"original_ledger":{"bytes":5759,"sha256":LEDGER,"records":26,
				"reserved":13,"returned":13,"every_raw_transcript_digest_checked":True,
				"ordered_calls":list(EXPECTED_CALLS)},
			"controller_steps":steps,"forward_patch_records":147,"inverse_patch_records":147,
			"restored_parameter_words":196,"protected_Belief_words":49,
			"all_controller_and_patch_input_buffers_unchanged":True,
			"whole_model_and_container_readback":containers,
			"original_manifest_audit":manifest,
			"injected_failures":1,"preinjection_phase":accepted["phase"],
			"final_phase":failure["phase"],"final_outcome":failure["status"],
			"complete_absence":{"original_qualification_checked":True,
				"separate_current_readonly_FileNotFoundError_observed":True,
				"atomic_multi_file_snapshot_or_future_absence_claim":False},
			"private_parameter_words_or_patch_packets_published":False,
			"new_native_model_solver_DP_training_build_calls":0,
			"original_unknown_readonly_request_replayed":False,
			"scope":"retained exact original transcript and byte restoration audit; no new model-quality validation",
			"retained_scientific_evidence_trust":"original WSP32 current-profile execution remains the evidence owner",
			"source_read_only_pins":pins["source_read_only_pins"],
			"limitations":[
				"Recorded native transcripts are checked as original execution evidence, not independently re-executed.",
				"Producer modules and native images are not imported or loaded by this auditor.",
				"Reads have per-file identities; they are not an atomic cross-file host snapshot.",
				"Opaque digest equality does not establish semantic evidence truth or process quiescence.",
				"The preinjection MANIFEST is not a successful COMPLETE or a final rollback manifest.",
				"Candidate gzip identity uses the whole-file SHA service; its private body was not downloaded.",
				"No new forward, finite-law DP, holdout, live trading, or production adoption is inferred."],
			"checks":self.checks}

def write_new(path, value):
	raw = json.dumps(value,sort_keys=True,indent=2,allow_nan=False).encode()+b"\n"
	fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
	with os.fdopen(fd,"wb") as stream:
		stream.write(raw)
		stream.flush()
		os.fsync(stream.fileno())
	dfd = os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY)
	try:
		os.fsync(dfd)
	finally:
		os.close(dfd)
	return raw

def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--private-root",required=True)
	parser.add_argument("--bundle",required=True)
	parser.add_argument("--output",required=True)
	args = parser.parse_args()
	started = time.monotonic()
	audit = Audit(args.private_root,args.bundle)
	try:
		report = audit.run()
	except BaseException as error:
		report = {"schema":"wsp13-independent-retained-byte-audit-v1","status":"AUDIT_FAILURE",
			"error_type":type(error).__name__,"error":str(error),
			"checks_before_failure":audit.checks,
			"new_native_model_solver_DP_training_build_calls":0}
	report["audit_wall_seconds"] = time.monotonic()-started
	report["auditor_source_sha256"] = sha(Path(__file__).read_bytes())
	raw = write_new(args.output,report)
	print(json.dumps({"status":report["status"],
		"checks":len(report.get("checks",report.get("checks_before_failure",[]))),
		"bytes":len(raw),"sha256":sha(raw),"audit_wall_seconds":report["audit_wall_seconds"]}))
	if report["status"] != "PASS_INDEPENDENT_RESTORATION_AUDIT":
		raise SystemExit(2)

if __name__ == "__main__":
	main()
