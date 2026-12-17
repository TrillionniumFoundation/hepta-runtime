"""Exercise the real cohort owner, original Campaign and qualified HIA image.

All episode inputs and the entropy tape below are synthetic frozen qualification
fixtures. No real model, historical holdout or scientific independence claim is
used. Native operations are actual compiled original Rust owner calls.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    raw = canonical(value) if not isinstance(value, bytes) else value
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    return {"path":str(path), "bytes":len(raw), "sha256":sha(raw)}


class TapeInterruption(BaseException):
    pass


class FixedTape:
    def __init__(self, values):
        self.values = tuple(values)
        self.position = 0
        self.attempts = 0
        self.interrupt_next = False

    def draw(self, bits):
        assert bits == 128
        self.attempts += 1
        if self.interrupt_next:
            self.interrupt_next = False
            raise TapeInterruption("synthetic interruption after durable candidate/slot intent")
        if self.position >= len(self.values):
            raise AssertionError("qualification tape exhausted; redrawing is forbidden")
        value = self.values[self.position]
        self.position += 1
        return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--owner", type=Path, required=True)
    parser.add_argument("--expected-owner-sha256", required=True)
    parser.add_argument("--gate-install", type=Path, required=True)
    parser.add_argument("--worker-package", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.worker_package.resolve()))
    from weight_runtime.cohort_campaign import CohortCampaign, HandoffError
    import weight_runtime.cohort_campaign as handoff
    from weight_runtime import cohort_episode_fixture as provider
    output = args.output.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.umask(0o077)
    before = time.monotonic()
    owner = args.owner.resolve(strict=True)
    assert sha(owner.read_bytes()) == args.expected_owner_sha256
    (output/"inputs").mkdir(mode=0o700)
    header = json.dumps(provider.TENSOR_MAP, sort_keys=True, separators=(",", ":")).encode()
    header += b" " * ((-len(header)) % 8)
    baseline = struct.pack("<Q", len(header)) + header + struct.pack("<6f", *([0.0]*6))
    baseline_path = output/"inputs/baseline.safetensors"
    write(baseline_path, baseline)
    fixture_path = output/"inputs/episode-fixture.json"
    fixture_ref = write(fixture_path, provider.FIXTURE)
    tape_values = list(range(384))
    frozen = {
        "schema":"hepta.weight.cohort-integration-qualification-protocol.v2",
        "base_commit":"8d2cb6168d03ab03a3a0fc525342efef29c478e8",
        "case_order":["positive-native-path","positive-exact-retry","negative-and-native-restore",
                      "negative-exact-retry","same-id-changed-cohort","wrong-evaluation-identity",
                      "interrupted-seed-vector","unknown-original-id-reconcile","unknown-exact-retry",
                      "empty-response-after-real-restore","truncated-response-after-real-restore",
                      "non-utf8-response-after-real-restore","nonobject-response-after-real-restore",
                      "reported-error-after-real-restore","restore-original-id-reconcile",
                      "wrong-native-image-pin","mismatched-campaign-baseline"],
        "episodes_per_completed_slot":128,
        "tape_values":tape_values,
        "seed_mode":"predeclared synthetic deterministic tape, not a fresh scientific sample",
        "real_models_used":False,
        "source_sha256":sha(Path(__file__).read_bytes()),
        "adapter_source_sha256":sha(Path(handoff.__file__).read_bytes()),
        "provider_sha256":sha(Path(provider.__file__).read_bytes()),
        "owner_sha256":args.expected_owner_sha256,
    }
    protocol_ref = write(output/"QUALIFICATION_PROTOCOL_FROZEN.json", frozen)
    config = {"state_dir":str(output/"owner-state"),
              "controller_workspace_roots":[str(output/"inputs")],
              "hosts":{"fixture":{"ssh_target":"unused-never-contacted",
                                  "remote_state_dir":str(output/"unused-host-state"),
                                  "allow_execute":False,"allow_write":False}}}
    config_ref = write(output/"runtime-config.json", config)
    gate = args.gate_install.resolve(strict=True)
    profile = {
        "schema":"hepta.weight.cohort-campaign-handoff.v1.profile",
        "provider":"synthetic_two_step_f32_v1",
        "evaluation_mode":"synthetic_fixed_seed_qualification",
        "owner":{"binary":str(owner),"binary_sha256":args.expected_owner_sha256,
                 "config":config_ref["path"],"config_sha256":config_ref["sha256"]},
        "gate":{"reference":str(gate/"paired_ndu.py"),"reference_sha256":sha((gate/"paired_ndu.py").read_bytes()),
                "artifact":str(gate/"ndu_gate.so"),"artifact_sha256":sha((gate/"ndu_gate.so").read_bytes()),
                "qualification":str(gate/"qualification.json"),
                "qualification_sha256":sha((gate/"qualification.json").read_bytes())},
        "baseline":{"path":str(baseline_path),"sha256":sha(baseline)},
        "objective":provider.OBJECTIVE,
        "fixture":{"path":fixture_ref["path"],"sha256":fixture_ref["sha256"]},
        "provider_source_sha256":sha(Path(provider.__file__).read_bytes()),
        "tensor_map_sha256":provider.digest(provider.TENSOR_MAP),
        "spec":{"mode":"fresh_simulator_episodes","objective":provider.OBJECTIVE,
                "episodes":128,"utility_min":"-1","utility_max":"1","minimum_gain":"0",
                "quantization_scale":1,"family_alpha_bits":4,"max_candidates":8,
                "soft_wall_seconds":60},
    }
    profile_ref = write(output/"profile.json", profile)
    calls = []
    adapter = CohortCampaign(profile_ref["path"], profile_ref["sha256"], transcript=calls)
    native_calls = []
    def observed_native(result, function, arguments):
        native_calls.append({"arguments":list(arguments),"result":int(result)})
        return result
    adapter.native_gate.function.errcheck = observed_native
    campaign_root = output/"campaign"
    adapter.create(campaign_root)
    identity = {"code_sha256":profile["provider_source_sha256"],
                "tensor_map_sha256":profile["tensor_map_sha256"],
                "data_manifest_sha256":profile["fixture"]["sha256"],
                "objective_sha256":sha(canonical(profile["objective"])),
                "dependency_manifest_sha256":profile_ref["sha256"]}
    def patch(label, weight_index, weight_value, bias_value, *, identity_value=None):
        def member(name, index, value):
            return {"tensor_name":name,
                    "edits":[{"index":index,"expected_hex":"00000000",
                              "replacement_hex":struct.pack("<f", value).hex()}],
                    "maximum_update_l2_norm":2.0}
        request = {"request_id":sha(label.encode()),"path":str(baseline_path),
                   "expected_sha256":sha(baseline),"identity":identity if identity_value is None else identity_value,
                   "members":[member("weight",weight_index,weight_value),member("bias",1,bias_value)],
                   "maximum_update_l2_norm":3.0,"training":{"policy":"inference_only"}}
        receipt = adapter.owner_call({"op":"patch","params":request})
        write(output/"patches"/(label+".request.json"),request)
        write(output/"patches"/(label+".receipt.json"),receipt)
        return receipt
    good = patch("good",2,0.5,0.5)
    bad = patch("bad",3,1.0,-0.25)
    altered_identity = dict(identity, objective_sha256="0"*64)
    wrong_identity = patch("wrong-identity",2,0.5,0.5,identity_value=altered_identity)
    assert baseline_path.read_bytes() == baseline
    tape = FixedTape(tape_values)
    module = adapter.gate_module
    original_randbits = module.secrets.randbits
    records = []
    module.secrets.randbits = tape.draw
    try:
        positive = adapter.run(campaign_root,"positive",good["artifact_id"])
        assert positive["native_gate_passed"] is True and positive["restoration"] is None
        assert positive["statistical_admission_passed"] is False
        assert positive["conditional_statistical_gate_passed"] is False
        assert positive["external_outcome_authentication"] == "not provided"
        assert positive["profile_authority"] == "operator-trusted installation; not a caller-supplied authorization"
        first_receipt=json.loads((campaign_root/"slots/0001/receipt.json").read_bytes())
        assert positive["campaign_assumptions"] == first_receipt["assumptions"]
        counts = dict(provider.COUNTERS); draws = (tape.position,tape.attempts); natives=len(native_calls)
        assert adapter.run(campaign_root,"positive",good["artifact_id"]) == positive
        assert provider.COUNTERS == counts and draws == (tape.position,tape.attempts) and len(native_calls)==natives
        records.append({"case":"positive-and-exact-retry","ok":True,"result":positive,"provider_counters":counts})
        negative = adapter.run(campaign_root,"negative",bad["artifact_id"])
        assert negative["native_gate_passed"] is False and negative["restoration"]["sha256"] == sha(baseline)
        counts = dict(provider.COUNTERS); draws=(tape.position,tape.attempts); natives=len(native_calls)
        assert adapter.run(campaign_root,"negative",bad["artifact_id"]) == negative
        assert provider.COUNTERS == counts and draws == (tape.position,tape.attempts) and len(native_calls)==natives
        records.append({"case":"negative-and-exact-native-restore-retry","ok":True,"result":negative})
        for name, request_id, artifact, expected in [
            ("same-id-changed-cohort","positive",bad["artifact_id"],"HANDOFF_REQUEST_CONFLICT"),
            ("wrong-evaluation-identity","wrong-identity",wrong_identity["artifact_id"],"COHORT_EVALUATION_IDENTITY_MISMATCH"),
        ]:
            try: adapter.run(campaign_root,request_id,artifact)
            except HandoffError as error: assert str(error)==expected
            else: raise AssertionError(name)
            assert provider.COUNTERS==counts and draws==(tape.position,tape.attempts)
            records.append({"case":name,"ok":True,"expected_error":expected})
        tape.interrupt_next = True
        try: adapter.run(campaign_root,"unknown",good["artifact_id"])
        except TapeInterruption: pass
        else: raise AssertionError("expected actual interrupted reservation")
        assert (campaign_root/"slots/0003/intent.json").is_file()
        assert not (campaign_root/"slots/0003/receipt.json").exists()
        assert not (campaign_root/"slots/0003/seeds.json").exists()
        counts=dict(provider.COUNTERS);draws=(tape.position,tape.attempts);natives=len(native_calls)
        unknown = adapter.run(campaign_root,"unknown",good["artifact_id"])
        assert unknown["campaign_status"]=="unknown_consumed" and unknown["restoration"]["sha256"]==sha(baseline)
        assert adapter.run(campaign_root,"unknown",good["artifact_id"])==unknown
        assert provider.COUNTERS==counts and draws==(tape.position,tape.attempts) and len(native_calls)==natives
        records.append({"case":"unknown-consumed-original-id-and-restore","ok":True,"result":unknown})
        original_run=handoff.subprocess.run
        dropped=[]
        faults = ["empty", "truncated", "non-utf8", "nonobject", "reported-error"]
        for fault in faults:
            def corrupt_after_real_restore(*call_args, **call_kwargs):
                completed=original_run(*call_args, **call_kwargs)
                request=json.loads(call_kwargs["input"])
                if request["op"] != "restore":
                    return completed
                actual=json.loads(completed.stdout)
                assert completed.returncode==0 and actual["ok"] is True
                corrupted={"empty":b"", "truncated":completed.stdout[:-3],
                           "non-utf8":b"\xff", "nonobject":b"[]\n",
                           "reported-error":b'{"ok":false,"error":"synthetic response fault after committed restore"}\n'}[fault]
                dropped.append({"fault":fault,"request":request,
                                "actual_completed_receipt":actual["result"],
                                "actual_stdout_sha256":sha(completed.stdout),
                                "delivered_stdout_hex":corrupted.hex()})
                return type(completed)(completed.args, 2 if fault=="reported-error" else 0,
                                       corrupted, completed.stderr)
            handoff.subprocess.run=corrupt_after_real_restore
            try:
                adapter.run(campaign_root,"lost-restore-response",bad["artifact_id"])
            except handoff.OwnerOutcomeUnknown as error:
                assert str(error)=="OWNER_OUTCOME_UNKNOWN_RECONCILE_SAME_REQUEST"
                assert error.request==dropped[-1]["request"]
                assert error.request_sha256==sha(canonical(dropped[-1]["request"]))
                assert error.same_request_reconciliation_required is True
            else:
                raise AssertionError("expected unknown response after actual native restore")
            finally:
                handoff.subprocess.run=original_run
            assert not (campaign_root/"cohort-completion-lost-restore-response.json").exists()
            if len(dropped)==1:
                counts=dict(provider.COUNTERS);draws=(tape.position,tape.attempts);natives=len(native_calls)
            else:
                assert provider.COUNTERS==counts and draws==(tape.position,tape.attempts) and len(native_calls)==natives
            assert dropped[-1]["request"]==dropped[0]["request"]
            assert dropped[-1]["actual_completed_receipt"]["artifact_id"]==dropped[0]["actual_completed_receipt"]["artifact_id"]
        recovered=adapter.run(campaign_root,"lost-restore-response",bad["artifact_id"])
        assert recovered["restoration"]["request_id"]==dropped[0]["request"]["params"]["request_id"]
        assert recovered["restoration"]["artifact_id"]==dropped[0]["actual_completed_receipt"]["artifact_id"]
        assert provider.COUNTERS==counts and draws==(tape.position,tape.attempts) and len(native_calls)==natives
        records.append({"case":"actual-restore-damaged-response-reconciliation","ok":True,"result":recovered,
                        "faults":dropped,"same_native_restore_request_for_all_faults":True})
        wrong_profile=deepcopy(profile);wrong_profile["gate"]["artifact_sha256"]="0"*64
        wrong_ref=write(output/"wrong-native-profile.json",wrong_profile)
        try: CohortCampaign(wrong_ref["path"],wrong_ref["sha256"])
        except module.GateError as error: assert str(error)=="NATIVE_QUALIFICATION_BINDING"
        else: raise AssertionError("wrong native identity admitted")
        records.append({"case":"wrong-native-image-pin","ok":True})
        wrong_root=output/"wrong-baseline-empty-campaign"
        bad_bytes=(output/"owner-state/weight-artifacts-v1"/bad["artifact_id"]/"model.safetensors").read_bytes()
        module.Campaign.create(wrong_root,profile["spec"],bad_bytes,provider.evaluate,adapter.closure)
        try: adapter.run(wrong_root,"wrong-baseline",bad["artifact_id"])
        except HandoffError as error: assert str(error)=="CAMPAIGN_PROFILE_BINDING"
        else: raise AssertionError("wrong campaign baseline admitted")
        assert not list((wrong_root/"slots").iterdir())
        assert provider.COUNTERS==counts and draws==(tape.position,tape.attempts) and len(native_calls)==natives
        records.append({"case":"wrong-campaign-baseline-before-alpha","ok":True})
    finally:
        module.secrets.randbits=original_randbits
    assert tape.position==384 and tape.attempts==385
    assert len(native_calls)==3 and [x["result"] for x in native_calls]==[1,0,0]
    assert provider.COUNTERS=={"episodes":768,"forwards":1024,"checkpoint_parses":769}
    assert baseline_path.read_bytes()==baseline
    assert len(list((campaign_root/"slots").iterdir()))==4
    for slot, start in [("0001",0),("0002",128),("0004",256)]:
        assert json.loads((campaign_root/"slots"/slot/"seeds.json").read_bytes())["seeds"]==tape_values[start:start+128]
    call_refs=[]
    for i, row in enumerate(calls):
        call_refs.append(write(output/"owner-calls"/("%03d.json"%i),row))
    completed_restore_ids=[x["request"]["params"]["request_id"] for x in calls if x["request"]["op"]=="restore"]
    result={
        "schema":"hepta.weight.cohort-campaign-native-qualification.v2","ok":True,
        "protocol":protocol_ref,"profile":profile_ref,"checks":records,
        "owner_binary_sha256":args.expected_owner_sha256,
        "native_gate_sha256":profile["gate"]["artifact_sha256"],"native_gate_calls":native_calls,
        "provider_counters":provider.COUNTERS,"synthetic_seeds_emitted":tape.position,
        "synthetic_draw_attempts":tape.attempts,"alpha_slots_consumed":4,
        "unknown_slots_retained":1,"completed_paired_episode_slots":3,
        "owner_call_count":len(calls),"owner_call_files":call_refs,
        "restore_request_id_sequence":completed_restore_ids,
        "source_checkpoint_unchanged":True,"additional_negative_control_campaigns_with_zero_slots":1,
        "full_runtime_release_suite_executed":False,"public_mcp_registered":False,
        "production_activated":False,"real_model_quality_tested":False,
        "statistical_independence_claimed":False,
        "wall_seconds":time.monotonic()-before,
    }
    write(output/"QUALIFICATION_RESULT.json",result)
    print(json.dumps({"ok":True,"checks":len(records),"native_calls":len(native_calls),
                      "provider_counters":provider.COUNTERS,"owner_calls":len(calls),
                      "result":str(output/"QUALIFICATION_RESULT.json")}))


if __name__ == "__main__":
    main()
