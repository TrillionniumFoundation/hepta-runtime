"""Create twelve real checkpoint payloads in exactly sixty qualified HIA calls."""
import argparse
import ctypes
import gc
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import signal
import stat
import struct
import sys
import time
import types

ARMS = ["original_mean", "original_ndu", "context_mean", "context_ndu"]
METHODS = ["direct_B", "projected_gradient_512", "zero_endpoint"]
ELF_SHA = "e9cd0b073c57d8d5635479d394cc09d83c2836041d39ec7f32664aaf9643915b"
CORE_SHA = "d4b2a46f0c248fabb4cf4bff2906d05a716e578dc5a3acb61c94f5463b413cb8"
BRIDGE_SHA = "34ba8715f5aed23be577f79c8e5f3395f297e112b1a9df8347dda0138b51aa3f"
MAP_SHA = "e85114ea20081dc97ccca299e80a954c3c2165de63d22b776948a1c4001ff010"
WORDS, PAYLOAD_BYTES, MAX_BLOCK_WORDS = 266240, 2129920, 65536
BLOCKS = ((0,65536), (65536,131072), (131072,196608), (196608,262144), (262144,266240))
LOCAL_NAMES = {"bulk_bridge.py", "sealed_bulk.py", "native_mapping_identity.py", "weight_f64_scale_bulk.so",
               "weight_f64_scale.hepta", "bulk_function.hepta", "combined_source.hepta", "BULK_BUILD_RECEIPT.json",
               "BULK_PROTOCOL.json", "BULK_RESULT.json", "BULK_SAVED_REVIEW.json", "qualify_bulk.py"}


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_source(path, expected):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path and 0 < expected["bytes"] <= 8 * 1024 ** 2,
            "bounded absolute source")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_size == expected["bytes"], "source file type/size")
        raw = b""
        while len(raw) <= expected["bytes"]:
            part = os.read(descriptor, min(1 << 20, expected["bytes"] + 1 - len(raw)))
            if not part:
                break
            raw += part
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    fields = lambda s: (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode)
    require(fields(before) == fields(after) == fields(path.stat()), "source changed during read")
    require(pin(raw) == {k:expected[k] for k in ("bytes","sha256")}, "source SHA/length")
    return raw


def module(raw, name, path):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), value.__dict__)
    return value


def native_candidate(function, parent_bytes, k_word, c_bytes, scalar_bytes, expected_pin, old, output, result, name):
    require(len(parent_bytes) == len(c_bytes) == len(scalar_bytes) == PAYLOAD_BYTES, "full candidate extents")
    require(c_bytes == scalar_bytes, "both original comparison files must agree")
    counts = result["counts"]
    target = output.root / "private" / old.filename(name)
    require(output.private_bytes + PAYLOAD_BYTES <= 12 * PAYLOAD_BYTES, "full private output cap")
    method_records = []
    with target.open("xb") as stream:
        for start, stop in BLOCKS:
            output.guard()
            size = (stop - start) * 8
            require(0 < size <= 524288, "frozen block extent")
            source_raw = parent_bytes[start*8:stop*8]
            source_initial = b"\xa5" * 32 + source_raw + b"\x5a" * 32
            destination_initial = b"\x96" * 32 + b"\xd3" * size + b"\x69" * 32
            source = (ctypes.c_ubyte * len(source_initial)).from_buffer_copy(source_initial)
            destination = (ctypes.c_ubyte * len(destination_initial)).from_buffer_copy(destination_initial)
            source_address, destination_address = ctypes.addressof(source) + 32, ctypes.addressof(destination) + 32
            require(source_address + size <= destination_address or destination_address + size <= source_address,
                    "owned disjoint live byte ranges")
            sequence = counts["native_dispatched"] + 1
            require(sequence <= 60, "fixed sixty native-call budget")
            request = {"candidate": name, "call_index": sequence, "word_start": start, "word_stop": stop,
                       "byte_length": size, "k_word_hex": "%016x" % k_word,
                       "source_block_sha256": hashlib.sha256(source_raw).hexdigest()}
            output.event("native_buffer_dispatch", request)
            counts["native_dispatched"] += 1
            started, cpu_started = time.monotonic(), time.process_time()
            observed = int(function(source_address, size, destination_address, size, k_word))
            elapsed, cpu_elapsed = time.monotonic() - started, time.process_time() - cpu_started
            counts["native_returned"] += 1
            returned_source, returned_destination = bytes(source), bytes(destination)
            actual = returned_destination[32:32+size]
            source_same = returned_source == source_initial
            canaries_same = (returned_destination[:32] == destination_initial[:32]
                             and returned_destination[-32:] == destination_initial[-32:])
            equal_c, equal_scalar = actual == c_bytes[start*8:stop*8], actual == scalar_bytes[start*8:stop*8]
            observation = {**request, "abi_status": observed >> 32, "core_status": observed & 0xffffffff,
                "source_allocation_unchanged": source_same, "destination_canaries_unchanged": canaries_same,
                "all_bytes_equal_C": equal_c, "all_bytes_equal_scalar_bridge": equal_scalar,
                "actual_block_sha256": hashlib.sha256(actual).hexdigest(),
                "native_seconds": elapsed, "native_CPU_seconds": cpu_elapsed}
            output.event("native_buffer_return", observation)
            method_records.append(observation)
            require(observed == 1 and source_same and canaries_same and equal_c and equal_scalar,
                    "native buffer status/ownership/dual exact-byte comparison")
            require(stream.write(actual) == size, "complete actual native block write")
            counts["generated_words"] += stop - start
            counts["source_unchanged_calls"] += 1
            counts["canary_pass_calls"] += 1
            output.private_bytes += size
        stream.flush(); os.fsync(stream.fileno())
    old.sync_directory(output.root / "private")
    completed = old.read_exact(target, expected_pin)
    require(completed == c_bytes == scalar_bytes, "whole generated file equals both originals")
    require(len(method_records) == 5, "five calls per candidate")
    return {"file":name, **pin(completed)}, method_records


def matrix(torch, function, old, protocol, stage_a, stage_c, scalar_result, output, result):
    require([r["arm"] for r in stage_a["arms"]] == [r["arm"] for r in stage_c["arms"]]
            == [r["arm"] for r in scalar_result["arms"]] == ARMS, "fixed arm order")
    counts = result["counts"]
    for row, c_arm, scalar_arm in zip(stage_a["arms"], stage_c["arms"], scalar_result["arms"]):
        output.guard()
        path = Path(stage_a["original_root"]) / row["checkpoint"]["relative_path"]
        current_raw = old.read_exact(path, row["checkpoint"])
        counts["checkpoint_loads"] += 1
        current = torch.load(io.BytesIO(current_raw), weights_only=True, map_location="cpu")
        refs = old.flatten(torch, current, row)
        original_ids = row["all_parameter_identities"]
        original_versions = {name:(id(value),value._version) for name,value in refs.items()}
        require(c_arm["original_generation"] == scalar_arm["original_generation"] == row["generation"], "same original generation")
        require(c_arm["all_original_CURRENT_tensors_unchanged"] and scalar_arm["all_original_CURRENT_tensors_unchanged"],
                "both completed original audits")
        for record in (c_arm, scalar_arm):
            require({k:record["checkpoint"][k] for k in ("bytes","sha256")} == pin(current_raw), "same complete original CURRENT")
        parent_bytes = b"".join(old.tensor_bytes(torch, refs[name]) for name in old.NAMES)
        require(len(parent_bytes) == PAYLOAD_BYTES and pin(parent_bytes) == scalar_arm["parent_selected_payload"],
                "same selected complete original payload")
        require(all((word[0] >> 52) & 2047 != 2047 for word in struct.iter_unpack("<Q", parent_bytes)), "finite original FP64 weights")
        require([m["method"] for m in c_arm["methods"]] == ["unchanged"] + METHODS
                and [m["method"] for m in scalar_arm["methods"]] == METHODS, "fixed candidate order")
        arm = {"arm":row["arm"],"original_generation":row["generation"],"checkpoint":row["checkpoint"],
               "parent_selected_payload":pin(parent_bytes),"methods":[]}
        result["arms"].append(arm)
        for c_method, scalar_method in zip(c_arm["methods"][1:], scalar_arm["methods"]):
            output.guard()
            method = c_method["method"]
            require(method == scalar_method["method"] and c_method["weight_layout"] == old.LAYOUT
                    and scalar_method["tensor_layout"] == old.LAYOUT, "exact method/layout")
            require(c_method["all_parameter_bytes_restored"] and c_method["full_restore_replay_bits_identical"]
                    and scalar_method["all_bytes_equal_C"], "completed original candidate verification")
            require(c_method["k_hex"] == scalar_method["k_hex"] and c_method["k_ratio"] == scalar_method["k_ratio"]
                    and c_method["generation"] == scalar_method["generation"], "frozen scale and candidate generation")
            scale = float.fromhex(c_method["k_hex"])
            require(scale.hex() == c_method["k_hex"] and scale == c_method["k"] and 0 <= scale <= 1, "canonical frozen finite scale")
            numerator, denominator = scale.as_integer_ratio()
            require(c_method["k_ratio"] == {"numerator":str(numerator),"denominator":str(denominator)}, "exact scale ratio")
            k_word = struct.unpack("<Q",struct.pack("<d",scale))[0]
            require("%016x" % k_word == scalar_method["k_word_hex"], "exact scale word")
            name = row["arm"] + "." + method + ".f64le"
            c_pin, scalar_pin = c_method["private_weights"], scalar_method["private_weights"]
            require(c_pin == scalar_pin and c_pin["file"] == name and c_pin["bytes"] == PAYLOAD_BYTES, "both fixed original file identities")
            c_path = Path(protocol["stage_C_private_directory"]) / old.filename(name)
            scalar_path = Path(protocol["scalar_private_directory"]) / old.filename(name)
            c_raw, scalar_raw = old.read_exact(c_path,c_pin), old.read_exact(scalar_path,scalar_pin)
            for item in old.LAYOUT:
                selected = c_raw[item["offset"]:item["offset"] + item["bytes"]]
                expected = {"shape":item["shape"],"dtype":"torch.float64","device":"cpu","sha256":hashlib.sha256(selected).hexdigest()}
                require(c_method["parameter_ids"][item["name"]] == expected, "C candidate selected parameter identities")
            new_pin, observations = native_candidate(function,parent_bytes,k_word,c_raw,scalar_raw,c_pin,old,output,result,name)
            require(old.read_exact(c_path,c_pin) == c_raw and old.read_exact(scalar_path,scalar_pin) == scalar_raw,
                    "both original comparison files unchanged")
            counts["candidate_files"] += 1
            arm["methods"].append({"method":method,"generation":c_method["generation"],"k_hex":c_method["k_hex"],
                "k_word_hex":"%016x" % k_word,"k_ratio":c_method["k_ratio"],"private_weights":new_pin,
                "source_C_weights":c_pin,"source_scalar_weights":scalar_pin,"tensor_layout":old.LAYOUT,
                "native_buffer_calls":5,"all_bytes_equal_C":True,"all_bytes_equal_scalar_bridge":True,
                "calls":observations})
        require({name:old.tensor_id(torch,value) for name,value in refs.items()} == original_ids
                and {name:(id(value),value._version) for name,value in refs.items()} == original_versions,
                "all actual original tensors/objects/versions unchanged")
        require(old.read_exact(path,row["checkpoint"]) == current_raw, "original CURRENT unchanged")
        arm["all_original_CURRENT_tensors_unchanged"] = True
        arm["all_methods_complete"] = True
        del refs,current,current_raw,parent_bytes
        gc.collect()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--protocol",required=True)
    parser.add_argument("--protocol-sha256",required=True)
    parser.add_argument("--output",required=True)
    args = parser.parse_args()
    os.umask(0o077)
    here, protocol_path = Path(__file__).resolve().parent, Path(args.protocol)
    require(protocol_path == here / "PROTOCOL.declared.public.json", "fixed protocol location")
    raw_protocol = protocol_path.read_bytes()
    require(len(raw_protocol) <= 65536 and pin(raw_protocol)["sha256"] == args.protocol_sha256, "frozen protocol identity")
    protocol = json.loads(raw_protocol)
    require(protocol["schema"] == "hepta.speech-native-bulk-bridge.protocol.v1"
            and protocol["expected_task_directory"] == str(here)
            and args.output == protocol["expected_output_directory"] == str(here / "output"), "fixed task/output")
    require(set(protocol["local_inputs"]) == LOCAL_NAMES, "complete frozen local input set")
    immutable = {name:read_source(here/name,identity) for name,identity in protocol["local_inputs"].items()}
    external = protocol["referenced_inputs"]
    require(set(external) == {"original_bridge_source","stage_A_inputs","stage_C_result","stage_C_protocol",
                              "scalar_result","scalar_protocol"}, "complete original reference set")
    originals = {name:read_source(record["path"],record) for name,record in external.items()}
    require(pin(originals["original_bridge_source"])["sha256"] == BRIDGE_SHA
            and pin(immutable["native_mapping_identity.py"])["sha256"] == MAP_SHA
            and pin(immutable["weight_f64_scale_bulk.so"])["sha256"] == ELF_SHA, "fixed executable owners")
    qualification, q_protocol, review, build = (json.loads(immutable[name]) for name in
        ("BULK_RESULT.json","BULK_PROTOCOL.json","BULK_SAVED_REVIEW.json","BULK_BUILD_RECEIPT.json"))
    require(qualification["status"] == "PASSED_FROZEN_PUBLIC_MATRIX" and qualification["native_calls"] == 67
            and qualification["compared_output_words"] == 628203 and qualification["core_rejections"] == 32
            and qualification["abi_rejections"] == 6 and qualification["unchanged_rejections"] == 38
            and qualification["source_unchanged_calls"] == qualification["canary_pass_calls"] == 67,
            "completed original bulk qualification")
    require(qualification["protocol_sha256"] == pin(immutable["BULK_PROTOCOL.json"])["sha256"]
            and review["status"] == "PASSED" and review["result_sha256"] == pin(immutable["BULK_RESULT.json"])["sha256"]
            and review["new_native_calls"] == 0, "qualification and independent saved evidence binding")
    require(build["artifact_sha256"] == qualification["artifact_sha256"] == ELF_SHA
            and build["core_sha256"] == qualification["core_sha256"] == CORE_SHA
            and build["foreign_buffer_exports"] == [["weight_f64_scale_buffer",524288]]
            and build["artifact_bytes"] == 22264, "same qualified borrowed ELF")
    bindings = {"bulk_function.hepta":"bulk_function.hepta", "qualify_bulk.py":"qualify_bulk.py",
        "weight_f64_scale.hepta":"../weight_f64_scale.hepta", "combined_source.hepta":"build_v2/weight_f64_scale_bulk.hepta",
        "weight_f64_scale_bulk.so":"build_v2/weight_f64_scale_bulk.so", "BULK_BUILD_RECEIPT.json":"build_v2/build_receipt.json"}
    for local,original in bindings.items():
        require(pin(immutable[local]) == q_protocol["source_identities"]["local/"+original], "qualified original source/ELF bytes")
    header,exports,body = immutable["weight_f64_scale.hepta"].split(b"\n",2)
    require(header == b"hia-asm.v1 hepta.hia.program.v8 weight_f64_scale"
            and exports == b"exports(weight_f64_scale_admit,weight_f64_scale_rne)", "original scalar header")
    require(b"hia-asm.v1 hepta.hia.program.v9 weight_f64_scale_bulk\n"+body+immutable["bulk_function.hepta"]
            == immutable["combined_source.hepta"], "unchanged scalar body in qualified v9 source")
    stage_a,stage_c,c_protocol,scalar_result,scalar_protocol = (json.loads(originals[name]) for name in
        ("stage_A_inputs","stage_C_result","stage_C_protocol","scalar_result","scalar_protocol"))
    require(stage_c["status"] == "COMPLETED_FOUR_CHECKPOINT_PARAMETER_COMPARISONS"
            and scalar_result["status"] == "COMPLETED_ALL_NATIVE_ARTIFACTS"
            and all(record["execution_completed"] and record["all_before_after_identities_pass"] for record in (stage_c,scalar_result)),
            "both original completed experiments")
    require(stage_c["protocol_sha256"] == pin(originals["stage_C_protocol"])["sha256"]
            and scalar_result["protocol_sha256"] == pin(originals["scalar_protocol"])["sha256"]
            and scalar_result["stage_C_result"] == pin(originals["stage_C_result"]), "C/scalar source-result binding")
    require(scalar_protocol["local_inputs"]["native_bridge.py"] == pin(originals["original_bridge_source"])
            and scalar_protocol["local_inputs"]["STAGE_A_INPUTS.json"] == pin(originals["stage_A_inputs"])
            and {k:c_protocol["stage_A_inputs_copy"][k] for k in ("bytes","sha256")} == pin(originals["stage_A_inputs"]),
            "same original helper and CURRENT declaration")
    require(protocol["stage_C_private_directory"] == str(Path(c_protocol["expected_output_directory"])/"private")
            and protocol["scalar_private_directory"] == str(Path(scalar_protocol["expected_output_directory"])/"private"), "fixed reference locations")
    old = module(originals["original_bridge_source"],"original_scalar_bridge_helpers",external["original_bridge_source"]["path"])
    mapper = module(immutable["native_mapping_identity.py"],"fixed_native_mapping_identity",here/"native_mapping_identity.py")
    loader = module(immutable["sealed_bulk.py"],"reviewed_sealed_bulk_loader",here/"sealed_bulk.py")
    require(old.WORDS == WORDS and old.PAYLOAD_BYTES == PAYLOAD_BYTES and old.ARMS == ARMS and old.METHODS == METHODS,
            "original helper contracts")
    started,cpu_started = time.monotonic(),time.process_time()
    output = old.Output(args.output,started)
    result = {"schema":"hepta.speech-native-bulk-bridge.result.v1","status":"FAILED_OR_PARTIAL",
        "execution_completed":False,"matrix_completed":False,"all_before_after_identities_pass":False,
        "protocol_sha256":args.protocol_sha256,"native_ELF":pin(immutable["weight_f64_scale_bulk.so"]),
        "native_core_sha256":CORE_SHA,"bulk_qualification_result":pin(immutable["BULK_RESULT.json"]),
        "referenced_input_identities":{name:pin(raw) for name,raw in originals.items()},
        "loader_observation":{},"arms":[],"counts":{key:0 for key in ("checkpoint_loads","native_dispatched","native_returned",
            "generated_words","candidate_files","source_unchanged_calls","canary_pass_calls")},
        "model_forward_calls":0,"gradient_calls":0,"native_scalar_calls":0,"original_checkpoint_files_written":0,
        "scientific_quality_evaluations":0,"production_eligible":False,"MCP_contract_modified":False,
        "all_input_machine_proof":False,"cross_host_speedup_claimed":False,
        "log_scope":"two durable events for each of exactly sixty buffer calls"}
    def deadline(_signum,_frame):
        raise TimeoutError("fixed 180-second bulk bridge deadline")
    signal.signal(signal.SIGALRM,deadline);signal.alarm(180)
    try:
        result["cgroup_before"] = old.cgroup_observation()
        runtime = stage_a["interpreter"]
        require(platform.python_version() == runtime["expected_python"]
                and str(Path(sys.executable).resolve()) == runtime["resolved_path"], "original interpreter")
        old.read_exact(runtime["resolved_path"],runtime)
        import torch
        require(torch.__version__ == runtime["expected_torch"] == "2.9.1+cpu", "original CPU Torch")
        torch.set_num_threads(1);torch.set_num_interop_threads(1);torch.set_grad_enabled(False)
        rng = torch.get_rng_state().clone()
        result["runtime"] = {"python":platform.python_version(),"torch":torch.__version__,"threads":torch.get_num_threads(),
                             "interop_threads":torch.get_num_interop_threads(),"CUDA_used":False}
        with loader.loaded_buffer(immutable["weight_f64_scale_bulk.so"],mapper,result["loader_observation"]) as function:
            matrix(torch,function,old,protocol,stage_a,stage_c,scalar_result,output,result)
        function = None
        require(result["loader_observation"]["cleanup_completed"], "native custody cleanup completed")
        require(torch.equal(torch.get_rng_state(),rng), "Torch RNG unchanged")
        result["Torch_RNG_unchanged"] = True
        require(result["counts"] == {"checkpoint_loads":4,"native_dispatched":60,"native_returned":60,
            "generated_words":3194880,"candidate_files":12,"source_unchanged_calls":60,"canary_pass_calls":60}, "complete frozen sixty-call matrix")
        require(output.private_bytes == 25559040 and output.events == 120, "complete output and call events")
        result["matrix_completed"] = True
    except Exception as error:
        result["error"] = {"type":type(error).__name__,"message":str(error)[:1000]}
    finally:
        signal.alarm(0)
        try:
            require(read_source(protocol_path,pin(raw_protocol)) == raw_protocol, "protocol unchanged")
            for name,raw in immutable.items():
                require(read_source(here/name,protocol["local_inputs"][name]) == raw, "frozen local file unchanged")
            for name,raw in originals.items():
                require(read_source(external[name]["path"],external[name]) == raw, "original referenced record unchanged")
            for row,c_arm,s_arm in zip(stage_a["arms"],stage_c["arms"],scalar_result["arms"]):
                old.read_exact(Path(stage_a["original_root"])/row["checkpoint"]["relative_path"],row["checkpoint"])
                for cm,sm in zip(c_arm["methods"][1:],s_arm["methods"]):
                    old.read_exact(Path(protocol["stage_C_private_directory"])/old.filename(cm["private_weights"]["file"]),cm["private_weights"])
                    old.read_exact(Path(protocol["scalar_private_directory"])/old.filename(sm["private_weights"]["file"]),sm["private_weights"])
            result["cgroup_terminal"] = old.cgroup_observation()
            result["all_before_after_identities_pass"] = True
        except Exception as error:
            result["postcheck_error"] = {"type":type(error).__name__,"message":str(error)[:1000]}
    result["execution_completed"] = bool(result["matrix_completed"] and result["all_before_after_identities_pass"])
    if result["execution_completed"]:
        result["status"] = "COMPLETED_TWELVE_BULK_NATIVE_ARTIFACTS"
    result.update(wall_seconds=time.monotonic()-started,CPU_seconds=time.process_time()-cpu_started,
                  private_output_bytes=output.private_bytes,public_call_events=output.events)
    output.log.close()
    result["progress_log"] = pin((output.root/"PROGRESS.public.ndjson").read_bytes())
    receipt = output.save("RESULT.public.json",result)
    print(json.dumps({"status":result["status"],"counts":result["counts"],"result":receipt},sort_keys=True),flush=True)
    return 0 if result["execution_completed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
