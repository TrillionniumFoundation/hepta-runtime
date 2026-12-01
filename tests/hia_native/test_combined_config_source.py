#!/usr/bin/env python3
"""Bounded source-reference controls for composed HIA; no native qualification."""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import operator
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
MASK = (1 << 64) - 1
INVALID = 0xffffffff
CAPACITY = 0xfffffffe


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class SourceTrap(Exception):
    pass


class IR:
    """Reference semantics only for the actual scalar/buffer operations exercised."""
    def __init__(self, doc):
        self.functions = {f["name"]: f for f in doc["functions"]}
        self.steps = 0

    @staticmethod
    def bounds(buf, start, size=1):
        if type(start) is not int or type(size) is not int or start < 0 or size < 0 or start > len(buf) or size > len(buf) - start:
            raise SourceTrap("buffer bounds")

    def call(self, name, args):
        fn = self.functions[name]; blocks = {b["id"]: b for b in fn["blocks"]}
        block = blocks[fn["entry"]]
        env = {}
        while True:
            if len(args) != len(block["params"]):
                raise AssertionError("reference block arity")
            env = {p["name"]: value for p, value in zip(block["params"], args, strict=True)}
            for op in block["ops"]:
                self.steps += 1
                if self.steps > 12000000:
                    raise AssertionError("source-reference control exceeded its own step bound")
                values = [env[v] for v in op["args"]]; kind = op["op"]; attrs = op["attrs"]
                value = None
                if kind == "const": value = attrs["value"]
                elif kind == "call": value = self.call(attrs["function"], values)
                elif kind == "buffer.len": value = len(values[0])
                elif kind == "buffer.load":
                    self.bounds(values[0], values[1]); value = values[0][values[1]]
                elif kind == "buffer.store":
                    self.bounds(values[0], values[1]); values[0][values[1]] = values[2]
                elif kind == "buffer.fill_range":
                    buf, at, size, byte = values; self.bounds(buf, at, size); buf[at:at+size] = bytes([byte]) * size
                elif kind == "buffer.copy_range":
                    dest, source, at, start, size = values; self.bounds(dest, at, size); self.bounds(source, start, size)
                    dest[at:at+size] = bytes(source[start:start+size])
                elif kind == "buffer.move_within":
                    dest, at, start, size = values; self.bounds(dest, at, size); self.bounds(dest, start, size)
                    dest[at:at+size] = bytes(dest[start:start+size])
                elif kind == "borrow.read": value = values[0]
                elif kind == "loan.end": pass
                elif kind == "int.cast":
                    typ = op["out"][0]["type"]; bits = 64 if typ == "usize" else int(typ[1:])
                    value = int(values[0]) & ((1 << bits) - 1)
                elif kind in {"int.add.wrap", "int.sub.wrap", "int.mul.wrap"}:
                    fnop = {"int.add.wrap": operator.add, "int.sub.wrap": operator.sub, "int.mul.wrap": operator.mul}[kind]
                    value = fnop(*values) & MASK
                elif kind in {"int.shl.checked", "int.shr.checked"}:
                    if values[1] >= 64: raise SourceTrap("shift bounds")
                    value = ((values[0] << values[1]) if kind == "int.shl.checked" else values[0] >> values[1]) & MASK
                elif kind in {"int.div.checked", "int.rem.checked"}:
                    if values[1] == 0: raise SourceTrap("division by zero")
                    value = values[0] // values[1] if kind == "int.div.checked" else values[0] % values[1]
                elif kind == "bit.and": value = values[0] & values[1]
                elif kind == "bit.or": value = values[0] | values[1]
                elif kind == "bool.and": value = bool(values[0] and values[1])
                elif kind == "bool.or": value = bool(values[0] or values[1])
                elif kind.startswith("compare."):
                    value = {"eq": operator.eq, "ne": operator.ne, "lt": operator.lt, "le": operator.le,
                             "gt": operator.gt, "ge": operator.ge}[kind.split(".")[1]](*values)
                elif kind == "select": value = values[1] if values[0] else values[2]
                else: raise AssertionError("unsupported source-reference operation: " + kind)
                if op["out"]:
                    assert len(op["out"]) == 1
                    env[op["out"][0]["name"]] = value
            term = block["term"]
            if term["op"] == "ret":
                assert len(term["values"]) == 1
                return env[term["values"][0]]
            if term["op"] == "jump": edge = term
            elif term["op"] == "branch": edge = term["then"] if env[term["cond"]] else term["else"]
            else: raise AssertionError("unsupported source-reference terminal: " + term["op"])
            args = [env[v] for v in edge["args"]]; block = blocks[edge["target"]]


def run(doc, name, *args):
    machine = IR(doc)
    try:
        return ("return", machine.call(name, list(args)))
    except SourceTrap as exc:
        return ("trap", str(exc))


def put(buf, at, value):
    struct.pack_into("<Q", buf, at, value)


def get(buf, at):
    return struct.unpack_from("<Q", buf, at)[0]


def request(operation, name=b"example", legacy=False, path=b""):
    if legacy:
        payload = struct.pack("<5Q", 0, 0, 0, len(name), len(path)) + name + path
    else:
        payload = name
    return b"HRCFGQ01" + struct.pack("<2Q", operation, len(payload)) + payload


def fixture(extended, installed=True, name=b"example", files_kind=0, jobs=False):
    w = bytearray(2 * 1048576)
    put(w, 65000, 16384); put(w, 24, int(installed)); put(w, 32, 22000)
    region = 1048576 + 2 * 16384; base = region + 24
    root = 64; fields = 128; node = 1024; physical = 2048; host = physical + (64 if extended else 0)
    put(w, region + 40, root); put(w, base + root + 16, fields)
    put(w, base + fields + 144, node)
    put(w, base + node + 16, physical); put(w, base + node + 48, 7000); put(w, base + node + 56, len(name))
    w[base+7000:base+7000+len(name)] = name
    for i in range(19):
        put(w, base + host + i * 64, 2)
    for index, at, value in [(3, 7200, b"/srv/root"), (5, 7300, b"/home/test")]:
        put(w, base + host + index * 64, 1); put(w, base + host + index * 64 + 32, at)
        put(w, base + host + index * 64 + 40, len(value)); w[base+at:base+at+len(value)] = value
    put(w, base + host + 2 * 64 + 24, 1)
    put(w, base + host + 4 * 64 + 24, 0)
    for index in range(6, 11): put(w, base + host + index * 64 + 24, index % 2)
    for index in range(11, 18):
        list_node = 8000 + (index - 11) * 64; content = b"/srv" if index in (11, 12, 13) else ("item" + str(index)).encode()
        at = 9000 + (index - 11) * 64
        put(w, base + host + index * 64 + 16, list_node); put(w, base + list_node + 32, at)
        put(w, base + list_node + 40, len(content)); w[base+at:base+at+len(content)] = content
    if extended:
        put(w, base + physical, 109 if jobs else 0)
        if jobs:
            put(w, base + physical + 16, 12000)
            for index, role in enumerate(["entry", "submit", "observation", "cancel", "launch"]):
                pin = 12000 + index * 64; parts = 13000 + index * 128; at = 15000 + index * 256
                path = ("/usr/lib/hia-job-" + role).encode(); digest = (str(index + 1) * 64).encode()
                put(w, base + pin, 110); put(w, base + pin + 16, parts)
                for part, offset, data in [(0, at, path), (64, at+128, digest)]:
                    put(w, base + parts + part, 1); put(w, base + parts + part + 32, offset)
                    put(w, base + parts + part + 40, len(data)); w[base+offset:base+offset+len(data)] = data
        pin = physical + 20 * 64; put(w, base + pin, files_kind)
        if files_kind == 110:
            put(w, base + pin + 16, 18000)
            for part, offset, data in [(0, 19000, b"/usr/lib/hia-file-entry"), (64, 19100, b"a" * 64)]:
                put(w, base + 18000 + part, 1); put(w, base + 18000 + part + 32, offset)
                put(w, base + 18000 + part + 40, len(data)); w[base+offset:base+offset+len(data)] = data
    return w


def query(doc, raw, work, capacity=4096):
    output = bytearray([0xa5] * capacity)
    outcome = run(doc, "f8", raw, output, work)
    return outcome, bytes(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--hepta',type=Path,required=True)
    parser.add_argument('--generated',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args(); root=args.source.resolve(strict=True);generated=args.generated
    own=root/'authoring/public_current_filebytes_config'
    author=module('combined_config_author_controls',own/'author.py')
    physical=json.loads((own/'INPUT_PATHS.json').read_bytes())
    def original_path(role,name):
        return root/physical[role+'/'+name]
    support=module('combined_config_controls_support',original_path('current','authoring/public_publication_v1/source_support.py'))
    api=support.tools(args.hepta);assemble,render=api[3:]
    checks = []; evidence = {}
    def check(name, ok, detail=None):
        if not ok: raise AssertionError(name)
        checks.append({"name": name, "passed": True, "detail": detail})
    prepare = json.loads((generated / "preparation-report.json").read_bytes())
    check("actual_preparation_source_only", prepare["passed"] is True and prepare["native_executed"] is False)
    for path, pin in prepare["files"].items():
        assert author.identity((generated / path).read_bytes()) == pin
    owner_raw = (generated / "native/config_current_filebytes_owner_span.hepta").read_bytes()
    owner = assemble(owner_raw).as_dict()
    old_owner = assemble(original_path('current','native/config_rea_profiles_owner_span.hepta').read_bytes()).as_dict()
    file_owner = assemble(original_path('filebytes','native/config_transport_files_owner_span.hepta').read_bytes()).as_dict()
    meta = json.loads((generated / "native/config_current_filebytes_owner_span_composition.json").read_bytes())
    for name, module_stats in prepare["selected_modules"].items():
        doc = assemble((generated / "native" / (name + ".hepta")).read_bytes()).as_dict()
        checked, stats = support.checked_program(api, doc)
        check(name + ":original_limits_and_roundtrip", stats == {k: module_stats[k] for k in ["functions", "blocks", "operations"]})
        views = json.loads((generated / "inverse" / (name + ".json")).read_bytes())
        for role, view in views.items():
            restored = author.restore_view(doc, view)
            check(name + ":" + role + ":whole_original_inverse", author.identity(render(restored).encode()) == view["original_source"])
        damaged = copy.deepcopy(doc); damaged["functions"][0]["effects"].append("write")
        try: author.restore_view(damaged, views["current"])
        except ValueError: refused = True
        else: refused = False
        check(name + ":inverse_rejects_changed_current", refused)
    for kind, current_name, file_name, new_name, init, put_id in author.SCHEMAS:
        doc = assemble((generated / "native" / (new_name + ".hepta")).read_bytes()).as_dict()
        previous = assemble(original_path('filebytes','native/'+file_name+'.hepta').read_bytes()).as_dict()
        current_schema = assemble(original_path('current','native/'+current_name+'.hepta').read_bytes()).as_dict()
        newmem = bytearray(32768); oldmem = bytearray(32768)
        check(kind + ":original_and_composed_schema_init_returns", run(doc, "f" + str(init), newmem) == ("return", 0) and run(previous, "f" + str(init), oldmem) == ("return", 0))
        changes = [i for i, (a, b) in enumerate(zip(oldmem, newmem, strict=True)) if a != b]
        allowed = set(range(8968,8976))
        if kind != "validation": allowed |= set(range(13576,13616)) | set(range(17880,17892))
        check(kind + ":schema_only_original_rea_delta", set(changes) <= allowed and get(newmem, 8968) == 13 and get(oldmem, 8968) == 12)
        check(kind + ":physical_host_fields_21", get(newmem, 8256) == 20000 and get(newmem, 8264) == 21)
        check(kind + ":native_jobs_first_native_files_last", get(newmem, 20016) == 1109 and get(newmem, 20816) == 1110)
        currentmem = bytearray(32768)
        assert run(current_schema, "f" + str(init), currentmem) == ("return",0)
        original_table = get(currentmem,8256)
        check(kind + ":all_19_current_field_rows_keep_exact_order_types_defaults", get(currentmem,8264) == 19 and currentmem[original_table:original_table+760] == newmem[20040:20800])
        if kind != "validation": check(kind + ":instructions_literal_exact", newmem[17880:17892] == b"instructions")
        if kind == "validation":
            ghidra_cases = 0
            for revision in [0,2,3,4,5]:
                for operation in [11,12]:
                    arena = bytearray(32768); profile = 64; fields = 256; engine = fields + 15*64; engine_fields = 2048; opnode = 3000
                    put(arena,24+profile,104); put(arena,24+profile+16,fields)
                    put(arena,24+engine,108); put(arena,24+engine+16,engine_fields)
                    put(arena,24+engine_fields,2); put(arena,24+engine_fields+24,revision)
                    put(arena,24+fields+9*64,113); put(arena,24+fields+9*64+16,opnode)
                    put(arena,24+opnode,2); put(arena,24+opnode+24,operation)
                    left = run(current_schema,"f44",arena,bytearray(currentmem),profile)
                    right = run(doc,"f44",arena,bytearray(newmem),profile)
                    assert left == right, ("ghidra",revision,operation,left,right)
                    if revision in [3,4] and operation == 12: assert right == ("return",52)
                    ghidra_cases += 1
            check("validation:original_current_ghidra_revision_3_4_and_instructions_refusal",True,{"differential_cases":ghidra_cases})
        if kind == "json":
            check("json:complete_original_sequence_20_refusal_body", doc["functions"][40] == previous["functions"][40])
            guard = [op for block in doc["functions"][40]["blocks"] for op in block["ops"] if op["out"] == [{"name":"v1382","type":"u64"}]]
            check("json:host_sequence_limit_20_selected", len(guard) == 1 and guard[0] == {"out":[{"name":"v1382","type":"u64"}],"op":"select","args":["v2203","v2204","v2201"],"attrs":{}})
        evidence[kind + "_schema_changed_offsets"] = changes
    literal_cases = 0
    for row in meta["literal_lowering"]["functions"]:
        size = row["bytes"]
        for capacity in range(size + 4):
            for at in (0, 1, 3):
                left = bytearray([0xa5] * capacity); right = bytearray(left)
                a = run(old_owner, row["function"], left, at); b = run(owner, row["function"], right, at)
                assert (a, left) == (b, right), (row["function"], capacity, at, a, b)
                literal_cases += 1
        for at in [MASK, MASK-7, MASK-size, 1<<63]:
            left = bytearray(128); right = bytearray(left)
            assert (run(old_owner, row["function"], left, at), left) == (run(owner, row["function"], right, at), right)
            literal_cases += 1
    check("literal_byte_order_partial_writes_and_traps", True, {"differential_cases": literal_cases, "native_execution": False})
    current_cases = 0
    for op in range(10, 14):
        for installed in [False, True]:
            for name in [b"example", b"missing", b""]:
                req = request(op, name, legacy=True, path=b"/srv/file" if op == 12 else b"")
                for cap in [0, 31, 32, 40, 48, 64, 256]:
                    a = query(old_owner, req, fixture(False, installed), cap)
                    b = query(owner, req, fixture(True, installed), cap)
                    assert a == b, ("legacy-host", op, installed, name, cap, a[0], b[0])
                    current_cases += 1
    for op in range(14, 17):
        req = request(op, b"")
        for installed in [False, True]:
            for cap in [0, 31, 32, 64, 256, 23000]:
                w = fixture(True, installed)
                assert query(old_owner, req, bytearray(w), cap) == query(owner, req, bytearray(w), cap), ("root-query", op, installed, cap)
                current_cases += 1
    check("current_queries_10_through_16_frames_outputs_and_refusals", True, {"differential_cases": current_cases})
    file_cases = 0
    for oldop, newop in [(10,17),(11,18),(12,19)]:
        for installed in [False, True]:
            for name in [b"example", b"missing", b""]:
                for kind in [0,110,111]:
                    for cap in [0,31,32,64,96,1024]:
                        work = fixture(True, installed, files_kind=kind, jobs=True)
                        left = query(file_owner, request(oldop,name), bytearray(work), cap)
                        right = query(owner, request(newop,name), bytearray(work), cap)
                        assert left == right, ("filebytes", oldop, newop, installed, name, kind, cap, left[0], right[0])
                        file_cases += 1
    check("filebytes_transport_jobs_files_exact_except_operation_number", True, {"differential_cases": file_cases})
    class_cases = 0
    for installed, name, kind, expected in [(False,b"example",110,0),(True,b"missing",110,1),(True,b"example",0,2),(True,b"example",110,3)]:
        for cap in [0,31,32,63,64,128]:
            work = fixture(True,installed,files_kind=kind); before_work = bytes(work)
            result, data = query(owner, request(20,name), work, cap)
            assert bytes(work) == before_work
            if cap < 32: assert result == ("return", CAPACITY)
            elif cap < 64:
                prior_output = bytearray([0xa5] * cap)
                prior_result = run(old_owner, "f51", prior_output, 2, 64)
                assert (result, data) == (prior_result, bytes(prior_output))
                assert result == ("return", 4294967248) and get(data,0) == 3616443635283937096 and get(data,8) == 2 and get(data,16) == 64 and get(data,24) == 0
            else:
                assert result == ("return",64) and data[:8] == b"HRCFGM01" and get(data,8) == 0 and get(data,16) == 0 and get(data,24) == 32
                assert data[32:40] == b"HRCFSL01" and get(data,40) == 1 and get(data,48) == expected and get(data,56) == 0
            class_cases += 1
    good = request(20)
    malformed = [b"", good[:23], b"BADMAGIC"+good[8:], request(21), good[:16]+struct.pack("<Q",99)+good[24:], request(20,b"\xff"), good+b"\0"]
    selection_name = meta["aliases"]["file_selection"]
    for raw in malformed:
        output = bytearray([0xa5]*128)
        assert run(owner, selection_name, raw, output, fixture(True)) == ("return",INVALID)
        assert output == bytearray([0xa5]*128)
        class_cases += 1
    for cap in [0,31,32,64,128]:
        result, output = query(owner, good, fixture(True,files_kind=111),cap)
        assert result == ("return",INVALID) and output == bytes([0xa5]*cap)
        class_cases += 1
    check("pure_file_selection_20_classes_strict_frames_kind_and_capacity", True, {"cases": class_cases, "child_or_transport_calls": 0})
    # A missed central host shift must be detected by the same positive query cases.
    broken = copy.deepcopy(owner)
    for block in broken["functions"][54]["blocks"]:
        for op in block["ops"]:
            if op["out"] == [{"name":"v73","type":"u64"}]: op["attrs"]["function"] = "f41"
    req = request(10, legacy=True)
    check("negative_control_missing_current_named_host_shift", query(old_owner,req,fixture(False)) != query(broken,req,fixture(True)))
    # A global kind acceptance change may not be hidden by the successful classes.
    wrong_kind = copy.deepcopy(owner)
    fn = next(f for f in wrong_kind["functions"] if f["name"] == selection_name)
    for block in fn["blocks"]:
        for op in block["ops"]:
            if op["op"] == "const" and op["attrs"] == {"value":110}: op["attrs"]["value"] = 111
    check("negative_control_selection_rejects_wrong_pin_kind", query(wrong_kind,good,fixture(True,files_kind=110),128)[0] != ("return",64))
    for row in json.loads((own/'ORIGINAL_INPUTS.json').read_bytes()):
        raw = original_path(row['role'],row['path']).read_bytes()
        assert author.identity(raw) == {k: row[k] for k in ["bytes","sha256"]}
    check("all_47_original_sources_unchanged", True)
    report = {"schema":"hepta.runtime.current-filebytes-config-source-controls.v1", "passed":True,
              "checks":checks, "check_groups":len(checks), "evidence":evidence,
              "preparation":author.identity((generated / "preparation-report.json").read_bytes()),
              "source_reference_only":True, "interpreter":author.identity(Path(__file__).read_bytes()),
              "native_compiled":False,"native_executed":False,"original_native_suites_run":False,
              "public_route_qualified":False,"whole_runtime_qualified":False}
    with args.report.open("xb") as f: f.write(author.ENCODE(report))
    print(json.dumps({"passed":True,"check_groups":len(checks),"literal_cases":literal_cases,
                      "current_cases":current_cases,"filebytes_cases":file_cases,"selection_cases":class_cases,
                      "report":str(args.report),"pin":author.identity(args.report.read_bytes()),"native_executed":False},sort_keys=True))


if __name__ == "__main__":
    main()
