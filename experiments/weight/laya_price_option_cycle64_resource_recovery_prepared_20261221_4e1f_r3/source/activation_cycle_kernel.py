"""Prepared fixed32 NOOP followed by one cycle, 64 full forwards maximum.
Call only after original Pocket4 admission and frozen-cell loading.
No encoder surrogate, weight edit, fit or old ACT target reuse.
"""
import sys
from original_capture_kernel import (
    Evidence, canonical, need, sha, HOOKS, INPUT_KEYS, EXPECTED_FACTORS,
    EXPECTED_CANDIDATE, EXPECTED_ADAPTER_SHA256, EXPECTED_BASE_ID, EXPECTED_JOB_SHA256,
)
from cycle_layout import INVERSE, ORDER, FLOAT_SHAPES
from cycle_metrics import summarize

SCHEMA = "wsp.laya.fixed32.option-cycle.capture.v1"
EPS_FACTOR = 32

def capture_loaded_cell(cell, batches, binding, output_directory):
    import torch
    need(sys.byteorder == "little" and torch.version.hip and torch.cuda.is_available(), "ORIGINAL_ROCM_LITTLE_ENDIAN")
    need(str(getattr(torch.cuda.get_device_properties(0),"gcnArchName","")).startswith("gfx1150"), "POCKET4_GFX1150")
    for key,expected in (("candidate_id",EXPECTED_CANDIDATE),("adapter_sha256",EXPECTED_ADAPTER_SHA256),
                         ("base_id",EXPECTED_BASE_ID),("job_sha256",EXPECTED_JOB_SHA256)):
        need(binding.get(key) == expected, "FIXED_MODEL_BINDING:"+key)
    need(cell.base_id == EXPECTED_BASE_ID and not cell.training
         and not any(module.training for module in cell.modules()), "FIXED_EVAL_CELL")
    need(type(batches) is list and len(batches) == 64 and len(binding["ordered_rows"]) == 64, "FIXED64")
    need([r["kind"] for r in batches] == ["NOOP"]*32+["CYCLE"]*32, "BASELINES_BEFORE_CYCLE")
    need(binding["factor_words"] == EXPECTED_FACTORS and binding["option_order"] == list(ORDER)
         and binding["inverse"] == list(INVERSE), "FROZEN_FACTORS_AND_ORDER")
    def raw_tensor(t):
        return t.detach().cpu().contiguous().view(torch.uint8).reshape(-1).numpy().tobytes()
    trainable = {n:p for n,p in cell.named_parameters() if p.requires_grad}
    need(set(trainable) == set(EXPECTED_FACTORS), "EXACT_SIX_FACTORS")
    factors = {}
    for name,t in trainable.items():
        raw = raw_tensor(t); e = EXPECTED_FACTORS[name]
        need(t.dtype == torch.float32 and list(t.shape) == e["shape"] and len(raw) == e["bytes"]
             and sha(raw) == e["sha256"], "FACTOR_WORDS")
        factors[name] = raw
    cell.assert_frozen()
    def buffers():
        return {n:{"shape":list(t.shape),"dtype":str(t.dtype),"sha256":sha(raw_tensor(t))} for n,t in cell.named_buffers()}
    buffer_hashes = buffers()
    rng_cpu = raw_tensor(torch.get_rng_state()); rng_gpu = raw_tensor(torch.cuda.get_rng_state(0))
    evidence = Evidence(output_directory)
    started = returned = completed = noop_passed = 0
    saved_rows = []
    evidence.write("STARTED.json",canonical({"schema":SCHEMA,"binding":binding,"forward_maximum":64,
        "NOOP_maximum":32,"CYCLE_maximum":32,"NOOP_elementwise_eps_factor":EPS_FACTOR,
        "NOOP_argmax_disagreements_required":0,"ACT_truth":None,"ACT_cost":None,
        "training_steps":0,"parameter_writes":0,"buffers_before":buffer_hashes}),control=True)
    try:
        for index,entry in enumerate(batches):
            fixed = binding["ordered_rows"][index]
            keys = ("kind","row_id","input_id","target_class")
            need({k:entry[k] for k in keys} == {k:fixed[k] for k in keys}, "ORDERED_INPUT_IDENTITY")
            need(entry["kind"] != "CYCLE" or noop_passed == 32, "ALL_NOOP_GATES_BEFORE_CYCLE")
            batch = entry["batch"]; device = next(cell.parameters()).device
            need(type(batch) is dict and tuple(batch) == INPUT_KEYS, "FIVE_ORIGINAL_KEYS")
            n = batch["input_ids"].shape[1]
            need(tuple(batch["input_ids"].shape) == (1,n) and 150 < n <= 1024
                 and tuple(batch["attention_mask"].shape) == (1,n)
                 and tuple(batch["marker_pos"].shape) == (1,7)
                 and tuple(batch["marker_mask"].shape) == (1,7)
                 and tuple(batch["qtype"].shape) == (1,), "INPUT_SHAPES")
            for k,t in batch.items():
                need(t.device == device and t.dtype == (torch.bool if k == "marker_mask" else torch.int64), "INPUT_DTYPE_DEVICE")
                need(sha(raw_tensor(t)) == fixed["input_sha256"][k], "EXACT_INPUT_WORDS")
            need(bool(batch["marker_mask"].all()) and bool((batch["attention_mask"] == 1).all())
                 and int(batch["qtype"][0]) == 0, "UNPADDED_SEVEN_CHOICE")
            captured,handles = {},[]
            try:
                for name,(path,shape) in HOOKS.items():
                    module = cell.model.get_submodule(path)
                    need(not module._forward_pre_hooks and not module._forward_hooks, "NO_PREEXISTING_HOOKS")
                    def hook(_module,args,name=name,shape=shape):
                        need(name not in captured and len(args) == 1, "SINGLE_HOOK_CALL")
                        t = args[0]
                        need(tuple(t.shape) == shape and t.dtype == torch.float32, "F32_HOOK_SHAPE")
                        captured[name] = t.detach().clone()
                    handles.append(module.register_forward_pre_hook(hook))
                evidence.write(f"{index:03d}_forward_intent.json",canonical({"index":index,"kind":entry["kind"],
                    "row_id":entry["row_id"],"forward_ordinal":started+1,"NOOP_gates_passed":noop_passed}),control=True)
                started += 1
                with torch.no_grad():
                    price,action = cell(**batch)
                    returned += 1
                    need(tuple(price.shape) == (1,7) and tuple(action.shape) == (1,2)
                         and price.dtype == action.dtype == torch.float32, "F32_OUTPUT_SHAPES")
                    raw_probs = price.softmax(-1)
            finally:
                for handle in handles: handle.remove()
            need(set(captured) == set(HOOKS), "ALL_HOOKS_CAPTURED")
            inverse = tuple(range(7)) if entry["kind"] == "NOOP" else INVERSE
            canonical_index = torch.tensor(inverse,dtype=torch.int64,device=price.device)
            tensors = {**{"input_"+k:t for k,t in batch.items()},**captured,
                "price_logits":price,"action_logits":action,"raw_price_probs":raw_probs,
                "canonical_price_logits":price.index_select(-1,canonical_index),
                "canonical_price_probs":raw_probs.index_select(-1,canonical_index)}
            records,raw_values = {},{}
            for name,t in tensors.items():
                if t.is_floating_point(): need(bool(torch.isfinite(t).all()), "FINITE_CAPTURE")
                raw = raw_tensor(t); rec = evidence.write(f"{index:03d}_{name}.bin",raw)
                records[name] = {**rec,"dtype":str(t.dtype),"shape":list(t.shape),"byte_order":"little"}
                if t.is_floating_point(): raw_values[name] = raw
            metadata = {k:entry[k] for k in keys}
            metadata.update(index=index,original_index=index%32,tensors=records,batch_rows=1,
                option_order=list(range(7)) if index < 32 else list(ORDER),canonical_inverse=list(inverse),
                forward_mode="EVAL_NO_GRAD",profile=SCHEMA,ACT_truth=None,ACT_cost=None,
                frozen_parent_probs=None,parent_correct=None,old_ACT_targets_reused=False,
                exposure="OLD32_TRAINING_EXPOSED")
            evidence.write(f"{index:03d}_receipt.json",canonical(metadata))
            completed += 1
            saved_rows.append({**{k:entry[k] for k in keys},"tensors":raw_values})
            if entry["kind"] == "NOOP":
                qualification = {}; all_pass = True
                for name,shape in FLOAT_SHAPES.items():
                    ref_raw = entry["references"][name]
                    need(sha(ref_raw) == fixed["reference_sha256"][name], "REFERENCE_PIN")
                    reference = torch.frombuffer(bytearray(ref_raw),dtype=torch.float32).clone().reshape(shape)
                    actual = tensors[name].detach().cpu()
                    need(bool(torch.isfinite(reference).all()), "FINITE_ORIGINAL_REFERENCE")
                    error = (actual.double()-reference.double()).abs()
                    tolerance = EPS_FACTOR*(2.0**-23)*reference.double().abs().clamp_min(1.0)
                    passed = bool((error <= tolerance).all())
                    qualification[name] = {"passed":passed,"max_abs_error":float(error.max()),
                        "max_error_over_tolerance":float((error/tolerance).max()),
                        "equal_F32_words":sum(raw_values[name][j:j+4] == ref_raw[j:j+4] for j in range(0,len(ref_raw),4)),
                        "total_F32_words":len(ref_raw)//4}
                    all_pass = all_pass and passed
                ref_price = torch.frombuffer(bytearray(entry["references"]["price_logits"]),dtype=torch.float32).clone().reshape(1,7)
                argmax_same = bool(torch.equal(price.detach().cpu().argmax(-1),ref_price.argmax(-1)))
                all_pass = all_pass and argmax_same
                evidence.write(f"{index:03d}_noop_qualification.json",canonical({"index":index,
                    "passed":all_pass,"elementwise_eps_factor":EPS_FACTOR,
                    "argmax_same":argmax_same,"fields":qualification}),control=True)
                need(all_pass, "NOOP_32EPS_OR_ARGMAX_FAILURE_NO_CYCLE")
                noop_passed += 1
        for name,t in trainable.items(): need(raw_tensor(t) == factors[name], "FACTOR_CHANGED")
        cell.assert_frozen()
        need(buffers() == buffer_hashes, "MODEL_BUFFER_CHANGED")
        need(raw_tensor(torch.get_rng_state()) == rng_cpu and raw_tensor(torch.cuda.get_rng_state(0)) == rng_gpu,
             "FORWARD_RNG_CHANGED")
        need(started == returned == completed == 64 and noop_passed == 32, "EXACT_COMPLETE_COUNTS")
        metrics_pin = evidence.write("PAIRED_METRICS.json",canonical(summarize(saved_rows)),control=True)
        manifest = {"schema":SCHEMA,"status":"CAPTURE_COMPLETE_DESCRIPTIVE_ONLY",
            "model_forwards_started":started,"model_forwards_returned":returned,
            "complete_row_receipts":completed,"NOOP_gates_passed":noop_passed,
            "records":evidence.records[:],"content_bytes":evidence.bytes,"training_steps":0,
            "parameter_writes":0,"new_candidates":0,"heldout_quality_claimed":False,
            "ACT_quality_claimed":False,"metrics":metrics_pin,"buffers_unchanged":True,
            "forward_RNG_unchanged":True}
        pin = evidence.write("MANIFEST.json",canonical(manifest),control=True)
        evidence.write("COMPLETE.json",canonical({"schema":SCHEMA,"manifest":pin,"model_forwards":64,"training_steps":0}),control=True)
        return manifest
    except BaseException as exc:
        failure = {"schema":SCHEMA,"status":"INCOMPLETE_NO_RETRY","exception_type":type(exc).__name__,
            "exception":str(exc)[:4096],"model_forwards_started":started,
            "model_forwards_returned":returned,"complete_row_receipts":completed,
            "NOOP_gates_passed":noop_passed,"records":evidence.records[:],
            "content_bytes_claimed":evidence.bytes,"training_steps":0,"new_candidates":0}
        try: evidence.write("FAILURE.json",canonical(failure),control=True)
        except BaseException: pass
        raise
