"""Invoke the retained F64 kernel; preserve full pages and actual core plans."""
from dataclasses import asdict
from pathlib import Path
import os
import time
from installed_profile import canonical, checked, decode, need, read_regular, sha, write_once


class Sink:
    def __init__(self, root):
        self.root, self.events = Path(root), 0

    def put(self, name, raw):
        need(not Path(name).is_absolute() and ".." not in Path(name).parts, "native evidence path")
        path = self.root / name
        write_once(path, raw)
        return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}

    def json(self, name, value):
        return self.put(name, canonical(value))

    def event(self, value):
        self.json("EVENT_%03d.json" % self.events, value)
        self.events += 1


class NativeAdapter:
    def __init__(self, profile):
        self.profile = profile
        self.core = profile.core["artifact_transaction"]
        self.identity = self.core.LoadedKernelIdentity(
            profile.spec["native_elf"]["sha256"],
            profile.spec["native_profile"]["sha256"], "hepta.weight.hia-f64-Q147-patch.v1")

    def prepare(self, state, source, target, request_digest, direction, parent_raw):
        cap = self.profile.spec["step_squared_cap"]
        contract = self.core.FrozenContract(
            self.profile.spec["protocol_sha256"], self.profile.scope_id, request_digest,
            self.identity.kernel_sha256, self.identity.profile_sha256,
            sha(parent_raw), sha(target if direction == 0 else source),
            cap["numerator"], cap["denominator"], direction)
        return self.core.prepare_edit(state, contract, authenticated_owner_sha256=state.owner_sha256,
                                      source_gzip=source, target_gzip=target, original_R3_gzip=parent_raw)

    def execute_prepared(self, prepared, folder, before_invoke=lambda: None):
        sink = Sink(folder)
        checked(self.profile.spec["native_elf"])
        checked(self.profile.spec["native_profile"])
        sink.json("NATIVE_INTENT.json", {"prepared_state": asdict(prepared.state),
                  "contract": asdict(prepared.contract), "request_sha256": sha(prepared.request),
                  "snapshot_sha256": sha(prepared.snapshot), "kernel": asdict(self.identity),
                  "operator_installed_callback": True, "owner_mutation_in_kernel": False,
                  "process_pid": os.getpid(), "process_start_ticks": process_start_ticks(os.getpid())})
        before_invoke()
        cpu0, wall0 = time.process_time(), time.monotonic()
        plan = self.profile.core["research_transaction"].run_patch(
            Path(self.profile.spec["native_inputs_root"]), sink, prepared, self.identity, "call")
        checked(self.profile.spec["native_elf"])
        sink.json("PLAN.json", {"expected_state": asdict(plan.expected_state),
                  "next_state": asdict(plan.next_state), "receipt_sha256": sha(plan.receipt_json),
                  "target_gzip_sha256": sha(plan.exact_target_gzip),
                  "target_head_sha256": sha(plan.exact_target_head),
                  "CPU_seconds": time.process_time() - cpu0,
                  "wall_seconds": time.monotonic() - wall0})
        return plan

    def load_retained_plan(self, prepared, folder):
        """Deserialize a recorded actual call; does not claim a new native execution."""
        folder = Path(folder)
        record = decode(read_regular(folder / "PLAN.json"))
        native_intent = decode(read_regular(folder / "NATIVE_INTENT.json"))
        need(native_intent["prepared_state"] == asdict(prepared.state) and
             native_intent["contract"] == asdict(prepared.contract) and
             native_intent["request_sha256"] == sha(prepared.request), "retained complete native intent")
        call = decode(read_regular(folder / "call_patch/CALL.json"))
        need(call["status"] == 0 and call["guards"] is True, "retained native status")
        parts = (prepared.snapshot, prepared.request, prepared.trusted_expected_header,
                 prepared.expected_target_head)
        for index, part in enumerate(parts):
            extent = ((len(part) + 64 + 4095) // 4096) * 4096
            expected = bytearray(b"\xcc" * extent)
            expected[32:32 + len(part)] = part
            need(read_regular(folder / ("call_patch/after_%d.bin" % index)) == bytes(expected),
                 "retained complete native page and all guards")
        need(record["expected_state"] == asdict(prepared.state), "retained source state")
        next_state = self.core.OwnerState(prepared.state.owner_sha256, prepared.state.generation + 1,
                                         sha(prepared.target_gzip), sha(prepared.expected_target_head))
        need(record["next_state"] == asdict(next_state), "retained next state")
        receipt = read_regular(folder / "call_patch/CORE_RECEIPT.json")
        need(sha(receipt) == record["receipt_sha256"], "retained original core receipt")
        core_receipt = decode(receipt)
        expected_fields = {"direction": prepared.contract.direction,
            "owner_sha256": prepared.state.owner_sha256,
            "source_generation": prepared.state.generation, "target_generation": next_state.generation,
            "source_gzip_sha256": sha(prepared.source_gzip), "target_gzip_sha256": sha(prepared.target_gzip),
            "original_R3_gzip_sha256": sha(prepared.original_R3_gzip),
            "native_input_head_sha256": sha(prepared.snapshot), "native_request_sha256": sha(prepared.request),
            "native_output_head_sha256": sha(prepared.expected_target_head),
            "kernel_sha256": self.identity.kernel_sha256, "profile_sha256": self.identity.profile_sha256,
            "request_sha256": prepared.contract.request_sha256,
            "problem_sha256": prepared.contract.problem_sha256, "protocol_sha256": prepared.contract.protocol_sha256,
            "exact_budget_receipt_sha256": sha(prepared.exact_budget_json),
            "production_eligible": False, "behavior_evaluated": False}
        need(all(core_receipt[k] == v for k, v in expected_fields.items()), "retained core identity fields")
        need(record["target_gzip_sha256"] == sha(prepared.target_gzip) and
             record["target_head_sha256"] == sha(prepared.expected_target_head), "retained full target")
        return self.core.CommitPlan(prepared.state, next_state, prepared.target_gzip,
                                   prepared.expected_target_head, prepared.original_R3_gzip,
                                   prepared.source_gzip, receipt)


def process_start_ticks(pid):
    need(type(pid) is int and pid > 0, "recorded process id")
    try:
        raw = Path("/proc/%d/stat" % pid).read_text()
    except FileNotFoundError:
        return None
    return int(raw.rsplit(")", 1)[1].split()[19])
