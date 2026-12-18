"""Frozen synthetic qualification of the actual HIA borrowed-byte ELF.

The independent oracle uses Python's exact embedding of finite IEEE F32 values
in binary64 to compare the numeric range. No checkpoint, Actor or science input
is read. Invocation must be enclosed by the frozen outer process deadline.
"""
from pathlib import Path
import argparse
import ctypes
import hashlib
import json
import math
import os
import platform
import resource
import struct
import sys
import time

sys.dont_write_bytecode = True
MAX_WINDOW = 1 << 20
LOWER, UPPER = 0xFF7FFFFF, 0x7F7FFFFF


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_write(path, document):
    with path.open("x") as out:
        json.dump(document, out, sort_keys=True, indent=2, allow_nan=False)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def as_float(word):
    return struct.unpack("<f", struct.pack("<I", word))[0]


def oracle(snapshot, records, output_size, model_size, lower=LOWER, upper=UPPER):
    count, remainder = divmod(len(records), 40)
    if (remainder or not 1 <= count <= 1024 or len(snapshot) != 4*count
            or output_size != 4*count or not 1 <= model_size <= 1 << 31):
        return 1, None
    lo, hi = as_float(lower), as_float(upper)
    if not math.isfinite(lo) or not math.isfinite(hi) or lo > hi:
        return 2, None
    previous_end = 0
    replacements = []
    for i in range(count):
        begin, end, index, offset, pair = struct.unpack_from("<5Q", records, 40*i)
        if not begin < end <= model_size or offset < previous_end:
            return 3, None
        if (end-begin) % 4 or index >= (end-begin)//4 or begin+4*index != offset:
            return 3, None
        expected, replacement = pair & 0xFFFFFFFF, pair >> 32
        actual, = struct.unpack_from("<I", snapshot, 4*i)
        if actual != expected:
            return 4, None
        before, after = as_float(expected), as_float(replacement)
        if not math.isfinite(before) or not math.isfinite(after):
            return 5, None
        if not lo <= before <= hi or not lo <= after <= hi:
            return 6, None
        replacements.append(replacement)
        previous_end = offset+4
    return 0, struct.pack("<"+"I"*count, *replacements)


def record(begin, end, index, offset, before, after):
    return struct.pack("<5Q", begin, end, index, offset, before | after << 32)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--protocol", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    began = time.monotonic()
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    protocol_bytes = args.protocol.read_bytes()
    protocol = json.loads(protocol_bytes)
    root = Path(__file__).parent
    for name, expected in protocol["source_sha256"].items():
        if sha((root/name).read_bytes()) != expected:
            raise RuntimeError("frozen source differs before build")
    for name, expected in protocol["compiler_source_sha256"].items():
        if sha((args.compiler/name).read_bytes()) != expected:
            raise RuntimeError("qualified compiler closure differs")
    args.output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(args.compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine

    artifacts = {}
    for name in ("f32_patch_batch", "f32_patch_batch_alternate"):
        source = (root/(name+".hepta")).read_bytes()
        checked = assemble_program(source)
        machine = emit_program_machine(checked, foreign_buffer_exports=(("hia_f32_patch_batch_v1", MAX_WINDOW),))
        target = args.output/(name+".so")
        receipt = compile_program_machine(machine, program=checked, output=target, linker="ld", timeout_seconds=30)
        json_write(args.output/(name+".build.json"), receipt)
        artifacts[name] = {"path": str(target), "bytes": target.stat().st_size, "sha256": sha(target.read_bytes()), "source_sha256": sha(source)}
    if artifacts["f32_patch_batch"]["sha256"] == artifacts["f32_patch_batch_alternate"]["sha256"]:
        raise RuntimeError("identity challenge requires two distinct actual artifacts")
    closure_hash = sha(canonical(protocol["compiler_source_sha256"]))
    for name, artifact in artifacts.items():
        profile = {"schema":"hepta.weight.hia-f32-patch-profile.v1", "abi":"hepta.weight.hia-f32-packed-patch.v1",
            "kernel_sha256":artifact["sha256"], "hia_source_sha256":artifact["source_sha256"],
            "compiler_closure_sha256":closure_hash, "maximum_edits":1024, "maximum_window_bytes":MAX_WINDOW,
            "lower_f32_word":LOWER, "upper_f32_word":UPPER}
        path = args.output/(name+".profile.json")
        json_write(path, profile)
        path.chmod(0o600)
        artifact["profile_sha256"] = sha(path.read_bytes())

    libraries = [ctypes.CDLL(artifacts[name]["path"]) for name in artifacts]
    functions = []
    for lib in libraries:
        function = lib.hia_f32_patch_batch_v1
        function.argtypes = [ctypes.c_void_p,ctypes.c_uint64]*3 + [ctypes.c_uint64,ctypes.c_uint32,ctypes.c_uint32]
        function.restype = ctypes.c_uint64
        functions.append(function)
    calls = []

    def check(label, snapshot, records, model_size=128, lower=LOWER, upper=UPPER, output_size=None, kernel=0):
        if len(calls) >= 2048:
            raise RuntimeError("frozen native call budget exceeded")
        if output_size is None:
            output_size = len(snapshot)
        expected_status, expected_output = oracle(snapshot, records, output_size, model_size, lower, upper)
        source = ctypes.create_string_buffer(b"S"+snapshot+b"s")
        rows = ctypes.create_string_buffer(b"R"+records+b"r")
        output = ctypes.create_string_buffer(b"O"+b"\xa5"*output_size+b"o")
        before_source, before_rows, before_output = source.raw, rows.raw, output.raw
        status = int(functions[kernel](ctypes.addressof(source)+1,len(snapshot),ctypes.addressof(rows)+1,len(records),
            ctypes.addressof(output)+1,output_size,model_size,lower,upper))
        expected_bytes = before_output if expected_status else b"O"+expected_output+b"o\0"
        if status != expected_status or output.raw != expected_bytes or source.raw != before_source or rows.raw != before_rows:
            raise AssertionError("native/reference/canary mismatch: "+label)
        calls.append({"label":label,"kernel":kernel,"status":status,"records":len(records)//40,
            "snapshot_sha256":sha(snapshot),"records_sha256":sha(records),"output_sha256":sha(output.raw),
            "all_input_and_canary_bytes_preserved":True,"no_partial_write_on_rejection":bool(status)})
        return expected_output

    one = struct.pack("<I",0x3F800000)
    good = record(64,80,0,64,0x3F800000,0x40000000)
    out = check("single_success",one,good)
    check("exact_reverse",out,record(64,80,0,64,0x40000000,0x3F800000))
    check("alternate_artifact_same_bytes",one,good,kernel=1)
    check("signed_zero_bit_exact",struct.pack("<I",0),record(64,80,0,64,0,0x80000000),lower=0,upper=0)
    check("signed_zero_expected_mismatch",struct.pack("<I",0x80000000),record(64,80,0,64,0,0))
    two = one+struct.pack("<I",0x40400000)
    two_good = good+record(96,112,1,100,0x40400000,0x40800000)
    check("two_tensor_batch",two,two_good)
    check("last_record_mismatch_preserves_whole_output",two,good+record(96,112,1,100,0,0x40800000))
    for bad in (0x7F800000,0xFF800000,0x7F800001,0x7FC00000,0xFF800001,0xFFC00000):
        check("nonfinite_before_"+hex(bad),struct.pack("<I",bad),record(64,80,0,64,bad,0))
        check("nonfinite_after_"+hex(bad),one,record(64,80,0,64,0x3F800000,bad))
        check("nonfinite_bound_"+hex(bad),one,good,lower=bad)
    for label, rec in [
        ("empty_span",record(64,64,0,64,0x3F800000,0)),
        ("reversed_span",record(80,64,0,64,0x3F800000,0)),
        ("span_beyond_model",record(64,132,0,64,0x3F800000,0)),
        ("nonword_span",record(64,79,0,64,0x3F800000,0)),
        ("index_at_end",record(64,80,4,80,0x3F800000,0)),
        ("huge_index_no_overflow",record(64,80,(1<<64)-1,64,0x3F800000,0)),
        ("wrong_file_offset",record(64,80,0,68,0x3F800000,0)),
        ("huge_begin_no_overflow",record((1<<64)-1,(1<<64)-1,0,0,0x3F800000,0)),
    ]:
        check(label,one,rec)
    check("duplicate_offset",two,good+record(64,80,0,64,0x40400000,0))
    check("overlapping_offset",two,good+record(66,82,0,66,0x40400000,0))
    check("descending_offset",two,good+record(32,48,0,32,0x40400000,0))
    check("adjacent_offset",two,good+record(64,80,1,68,0x40400000,0))
    check("max_model_last_word",one,record(0,1<<31,(1<<29)-1,(1<<31)-4,0x3F800000,0),model_size=1<<31)
    check("model_zero",one,good,model_size=0)
    check("model_too_large",one,good,model_size=(1<<31)+1)
    check("empty_batch",b"",b"")
    check("truncated_record",one,good[:-1])
    check("extra_record_byte",one,good+b"x")
    check("short_snapshot",one[:-1],good)
    check("short_output",one,good,output_size=3)
    check("long_output",one,good,output_size=5)
    check("reversed_bounds",one,good,lower=0x40000000,upper=0x3F800000)
    check("after_outside_range",one,good,lower=0,upper=0x3F800000)
    check("before_outside_range",one,good,lower=0x40000000,upper=0x40400000)
    n=1024
    max_rows=b"".join(record(64,64+4*n,i,64+4*i,0x3F800000,0x40000000) for i in range(n))
    check("maximum_1024_batch",one*n,max_rows,model_size=64+4*n)
    check("over_1024_batch",one*(n+1),max_rows+record(64,64+4*(n+1),n,64+4*n,0x3F800000,0),model_size=64+4*(n+1))
    edge_words=(0,0x80000000,1,0x80000001,0x007FFFFF,0x00800000,0x80800000,0x3F7FFFFF,0x3F800000,0x3F800001,0xBF800000,0x7F7FFFFF,0xFF7FFFFF)
    for i,before in enumerate(edge_words):
        for j,after in enumerate(edge_words):
            check(f"finite_edge_{i}_{j}",struct.pack("<I",before),record(64,80,0,64,before,after))
    # Fixed synthetic bit patterns; no OS entropy or scientific seed is consumed.
    state=0x77EBB158
    for i in range(256):
        state=(1664525*state+1013904223)&0xFFFFFFFF
        before=state
        state=(1664525*state+1013904223)&0xFFFFFFFF
        after=state
        check(f"fixed_words_{i}",struct.pack("<I",before),record(64,80,0,64,before,after))

    # Real foreign-buffer admission errors never enter Core or touch memory.
    source=ctypes.create_string_buffer(one)
    rows=ctypes.create_string_buffer(good)
    output=ctypes.create_string_buffer(b"\xa5"*4)
    guard_cases=[("alias_snapshot",ctypes.addressof(source),4,ctypes.addressof(rows),40,ctypes.addressof(source),4,4<<32),
        ("alias_records",ctypes.addressof(source),4,ctypes.addressof(rows),40,ctypes.addressof(rows)+8,4,4<<32),
        ("null_snapshot",0,4,ctypes.addressof(rows),40,ctypes.addressof(output),4,2<<32),
        ("extent_over_cap",ctypes.addressof(source),MAX_WINDOW+1,ctypes.addressof(rows),40,ctypes.addressof(output),4,1<<32)]
    for label,sp,sn,rp,rn,op,on,expected in guard_cases:
        before=(source.raw,rows.raw,output.raw)
        result=int(functions[0](sp,sn,rp,rn,op,on,128,LOWER,UPPER))
        assert result==expected and before==(source.raw,rows.raw,output.raw)
        calls.append({"label":label,"status":result,"wrapper_rejected_before_core":True,"all_bytes_preserved":True})
    raw=b"".join(canonical(row)+b"\n" for row in calls)
    (args.output/"native_cases.jsonl").write_bytes(raw)
    loaded={}
    for name,module in tuple(sys.modules.items()):
        path=getattr(module,"__file__",None)
        if path and (name=="hepta" or name.startswith("hepta.")):
            rel=str(Path(path).resolve().relative_to(args.compiler.resolve()))
            loaded[rel]=sha(Path(path).read_bytes())
    if loaded!=protocol["compiler_source_sha256"]:
        raise RuntimeError("actual compiler closure differs from the fixed 38-source qualification")
    for name, expected in protocol["source_sha256"].items():
        assert sha((root/name).read_bytes())==expected
    result={"schema":"hepta.weight.hia-f32-byte-kernel-qualification.v1","ok":True,
        "protocol_sha256":sha(protocol_bytes),"source_sha256":protocol["source_sha256"],
        "compiler_loaded_sources":loaded,"artifacts":artifacts,"native_calls":len(calls),
        "case_log_sha256":sha(raw),"case_log_bytes":len(raw),"wall_seconds":time.monotonic()-began,
        "platform":platform.platform(),"python":platform.python_version(),"model_calls":0,"new_scientific_entropy":0,
        "limits":{"cpu_seconds":60,"address_space_bytes":512<<20,"native_calls":2048},
        "scope":"Actual HIA ELF byte kernel and native ABI only. Rust owner execution is a separate required qualification."}
    json_write(args.output/"NATIVE_QUALIFICATION.json",result)
    print(json.dumps({k:result[k] for k in ("ok","native_calls","wall_seconds","case_log_sha256","scope")},sort_keys=True))


if __name__ == "__main__":
    main()
