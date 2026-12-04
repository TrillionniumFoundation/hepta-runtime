#!/usr/bin/env python3
"""Derive one extensible native-owner entry while retaining every original route.

The original selector is relocated as a whole function. A fixed relay selector
handles its zero result; an independent HIA registry owns exact names and slots.
No public argument becomes a private function or image selector.
"""
from __future__ import annotations
import argparse
import ast
import copy
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
BASE = "native/public_inode_frontend.hepta"
BASE_PIN = {"bytes": 412902, "sha256": "cdf3f9c997c05222a3e3d49af4c8b04c4d8735eeed336c4782fb3c405eb645e7"}
CATALOG = "src/mcp/hia_tool_catalog.json"
CATALOG_SHA256 = "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"
TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
         "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback")
HELPERS = r'''
def relay_extent(w:mutbuf, old_size:u64) -> u64:
    extra=choose(get(w,112)==23,get(w,region(w,2)+56)+8,0)
    if old_size>MAXIMUM-extra:
        return MAXIMUM
    return old_size+extra

def relay_fields(w:mutbuf, old_size:u64) -> u64:
    if get(w,112)==23:
        at=region(w,0)
        original=region(w,2)
        name_size=get(w,original+56)
        put(w,at+8,choose(get(w,88)!=0,5,4))
        put(w,at+40,name_size)
        copy_range(w,w,at+old_size,original+192+get(w,original+48),name_size)
        put(w,at+old_size+name_size,get(w,24))
    return 0
'''


def derive(root, hepta):
    sys.path.insert(0, str(root / "authoring/public_publication_v1"))
    import source_support as support
    api = support.tools(hepta)
    raw = (root / BASE).read_bytes()
    support.require(support.identity(raw) == BASE_PIN, "Complete predecessor frontend differs.")
    catalog_raw = (root / CATALOG).read_bytes()
    support.require(support.SHA(catalog_raw) == CATALOG_SHA256, "Complete HIA catalog differs.")
    catalog = json.loads(catalog_raw)
    support.require(tuple(tool["name"] for tool in catalog["tools"]) == TOOLS,
                    "HIA declaration order or tool domain differs.")
    composition = json.loads((root / "native/public_inode_frontend_composition.json").read_bytes())
    old = (root / "authoring/public_binary_inode/retained/frontend/public_upload_frontend.pseudo").read_text()
    for before, after in composition["edits"]:
        support.require(old.count(before) == 1, "Retained frontend edit anchor differs.")
        old = old.replace(before, after, 1)
    constants = {key: support.WORD(value) for key, value in {
        "INFO_WORD":"file_inf", "READ_WORD":"binary_r", "WRITE_WORD":"binary_w",
        "HEALTH_WORD":"host_hea", "MULTI_WORD0":"read_mul", "MULTI_WORD1":"tiple_fi",
        "MULTI_REQUEST":"HRDMQ002", "READ_REQUEST":"HRDRQ002", "WRITE_REQUEST":"HBWWQ002",
        "HEALTH_REQUEST":"HHGWQ002", "WEIGHT_WORD0":"weight_p", "WEIGHT_WORD1":"profiles",
        "WEIGHT_REQUEST":"HWPGQ002", "REA_WORD0":"rea_stat", "REA_WORD1":"ic_profi",
        "REA_REQUEST":"HRPGQ002", "UPLOAD_WORD0":"binary_u", "UPLOAD_WORD1":"y_upload",
        "UPLOAD_REQUEST":"HBUWQ002", "INODE_WORD0":"binary_p", "INODE_WORD1":"atch_ino",
        "INODE_REQUEST":"HBIWQ002", "RELAY_REQUEST":"HRLYRQ01",
        "CONSTRUCTOR_RESPONSE":"HRTCRS01", "RESULT_WORD":',"result', "ERROR_WORD":',"error"',
    }.items()}
    constants.update(INVALID=0xffffffff, MAXIMUM=(1 << 64) - 1, RESULT_KEY_SIZE=10)
    baseline = api[3](raw).as_dict()
    rebuilt, _, _ = support.compile_delta(api, raw, composition["aliases"], old, constants,
                                         baseline["module"])
    support.require(rebuilt == raw, "Whole predecessor frontend was not reproduced.")
    original_functions = {f["name"]: f for f in baseline["functions"]}
    aliases = dict(composition["aliases"])
    support.require(len(baseline["functions"]) == 103, "Original function domain differs.")
    # A one-block placeholder lets compile_delta type-check the new call. The
    # complete retained selector replaces it before final source admission.
    stub = ('hia-asm.v1 hepta.hia.program.v8 relay_placeholder\n'
            'fn f103(v0:mutbuf,v1:u64,v2:u64) -> (u64) effects(read,write,trap) entry(b0)\n'
            'block b0(v0:mutbuf,v1:u64,v2:u64)\n'
            '  v3:u64 = const() {"value":0}\n  ret(v3)\nend\n').encode()
    seed = copy.deepcopy(baseline)
    seed["functions"].append(api[3](stub).as_dict()["functions"][0])
    aliases["retained_hia_tool_kind"] = "f103"
    start = old.index("def tool_kind(")
    end = old.index("\ndef prepare(", start)
    current = ('def tool_kind(w:mutbuf,at:u64,size:u64) -> u64:\n'
               '    kind=retained_hia_tool_kind(w,at,size)\n'
               '    return choose(kind==0,23,kind)\n' + old[end:])
    edits = []
    def edit(before, after):
        nonlocal current
        support.require(current.count(before) == 1, "Successor edit anchor differs: " + before)
        current = current.replace(before, after, 1)
        edits.append([before, after])
    edit("get(w,112)<=22:", "get(w,112)<=23:")
    edit("or get(w,48)==22):", "or (get(w,48)>=22 and get(w,48)<=23)):")
    edit("    return retained_read_after_tool(s,o,w,code,size)\n",
         "    if get(w,48)==23 and get(w,8)==6:\n"
         "        put(w,184,get(w,region(w,1)+16))\n"
         "        return after_constructor(s,o,w,code,size)\n"
         "    return retained_read_after_tool(s,o,w,code,size)\n")
    edit("    return choose(get(w,112)==22,INODE_REQUEST,",
         "    return choose(get(w,112)==23,RELAY_REQUEST,choose(get(w,112)==22,INODE_REQUEST,")
    edit("WRITE_REQUEST,READ_REQUEST)))))))\n", "WRITE_REQUEST,READ_REQUEST))))))))\n")
    constructor = (root / "scripts/public_constructor_frontend.pseudo").read_text()
    functions = ast.parse(constructor).body
    selected = ["after_constructor", "constructor_envelope"]
    original_constructor = "\n\n".join(ast.get_source_segment(constructor, f) for f in functions if f.name in selected) + "\n"
    # The retained author uses copy_within. source_support's exact equivalent
    # intrinsic accepts both buffers explicitly.
    original_constructor = original_constructor.replace(
        "copy_within(w,out,original+192,get(w,original+48))",
        "copy_range(w,w,out,original+192,get(w,original+48))")
    original_constructor = original_constructor.replace(
        "copy_within(w,out,region(w,1)+64,wire_size)",
        "copy_range(w,w,out,region(w,1)+64,wire_size)")
    rebuilt_constructor, _, _ = support.compile_delta(api, raw, composition["aliases"],
        original_constructor, constants, baseline["module"])
    rebuilt_functions = {f["name"]: f for f in api[3](rebuilt_constructor).as_dict()["functions"]}
    support.require(all(rebuilt_functions[name] == original_functions[name] for name in ("f49", "f50")),
                    "Original complete constructor source was not reproduced.")
    constructor_now = original_constructor.replace(
        "returned!=64 or extent<64:", "returned!=64 or extent<64 or get(w,184)>1:")
    support.require(constructor_now != original_constructor, "Constructor admission anchor differs.")
    constructor_now = constructor_now.replace(
        "get(w,at+8)!=0:", "get(w,at+8)>choose(get(w,48)==23,1,0):")
    support.require(constructor_now != original_constructor, "Constructor envelope-kind anchor differs.")
    constructor_now = constructor_now.replace(
        "fixed=literal_size(1)+id_size+RESULT_KEY_SIZE+1",
        "fixed=literal_size(1)+id_size+RESULT_KEY_SIZE+1-choose(get(w,48)==23,get(w,region(w,1)+8),0)")
    current += "\n" + constructor_now
    current += r'''
def result_key(w:mutbuf,at:u64) -> u64:
    error=choose(get(w,48)==23,get(w,region(w,1)+8),0)
    put(w,at,choose(error==1,ERROR_WORD,RESULT_WORD))
    store(w,at+8,34)
    store(w,at+9-error,58)
    return at+10-error
'''
    current += HELPERS
    interim, names, proof = support.compile_delta(api, api[4](seed).encode(), aliases, current,
        constants, "runtime_public_hia_owner_frontend")
    document = api[3](interim).as_dict()
    by_name = {f["name"]: f for f in document["functions"]}
    retained_selector = copy.deepcopy(original_functions["f29"])
    retained_selector["name"] = "f103"
    by_name["f103"].clear()
    by_name["f103"].update(retained_selector)
    # Keep every original frame operation. Only the new relay extent and its
    # appended name and raw input length are supplied by typed helpers before reserve and child.
    frame = by_name["f100"]
    reserve_count = child_count = 0
    frame_edits = []
    for block in frame["blocks"]:
        changed = []
        for operation in block["ops"]:
            prior = copy.deepcopy(operation)
            if operation["op"] == "call" and operation["attrs"]["function"] == names["reserve"]:
                reserve_count += 1
                support.require(len(operation["args"]) == 3, "Original reserve signature differs.")
                helper = dict(op="call", args=[operation["args"][0], operation["args"][2]],
                              attrs={"function": names["relay_extent"]},
                              out=[dict(name="v90000", type="u64")])
                changed.append(helper)
                operation["args"][2] = "v90000"
                frame_edits.append({"block": block["id"], "original": prior,
                                    "inserted": [copy.deepcopy(helper)], "current": copy.deepcopy(operation)})
            if operation["op"] == "call" and operation["attrs"]["function"] == names["child"]:
                child_count += 1
                support.require(len(operation["args"]) == 4, "Original child signature differs.")
                helpers = [
                    dict(op="call", args=[operation["args"][0], operation["args"][2]],
                         attrs={"function": names["relay_fields"]}, out=[dict(name="v90001", type="u64")]),
                    dict(op="call", args=[operation["args"][0], operation["args"][2]],
                         attrs={"function": names["relay_extent"]}, out=[dict(name="v90002", type="u64")]),
                ]
                changed.extend(helpers)
                operation["args"][2] = "v90002"
                frame_edits.append({"block": block["id"], "original": prior,
                                    "inserted": copy.deepcopy(helpers), "current": copy.deepcopy(operation)})
            changed.append(operation)
        block["ops"] = changed
    support.require((reserve_count, child_count) == (1, 1), "Original complete frame call domain differs.")
    result, stats = support.checked_program(api, document)
    changed_names = {composition["aliases"][name] for name in
        ("tool_kind", "prepare", "binary_request_magic", "after_tool",
         "after_constructor", "constructor_envelope", "result_key", "prepare_binary_read")}
    inverse = copy.deepcopy(document)
    inverse["module"] = baseline["module"]
    inverse["functions"] = [copy.deepcopy(original_functions[f["name"]]) if f["name"] in changed_names
                            else f for f in inverse["functions"] if f["name"] in original_functions]
    support.require(api[4](inverse).encode() == raw, "Complete predecessor frontend inverse differs.")
    retained = {}
    for name, original in original_functions.items():
        if name not in changed_names:
            support.require(by_name[name] == original, "Unrelated original function changed: " + name)
            retained[name] = support.SHA(support.CANON(original))
    proof.update(schema="hepta.runtime.public-hia-owner.frontend-author.v3",
        source=support.identity(result), **stats, baseline=BASE_PIN, aliases=names,
        changed_functions=sorted(changed_names), retained_exact_functions=retained,
        relocated_exact_functions={"f29": "f103"}, frame_edits=frame_edits,
        whole_original_source_reproduced=True, whole_original_source_inverse=True,
        source_catalog={"path": CATALOG, **support.identity(catalog_raw)},
        public_selector=23, global_registry_slot=98,
        request_magic="HRLYRQ01", request_header_bytes=48,
        request_versions=[4, 5], appended_payload="exact decoded original tool name, then original raw request length u64",
        raw_request_length_source="complete predecessor f73 b10 stores length(s) at workspace+24",
        leaf_request_versions=[2, 3], leaf_header_unchanged=True,
        result_header_bytes=64, result_envelope_kinds=["result", "error"],
        original_result_bytes_copied=True, source_edits=edits,
        native_public_route_qualified=False, actual_worker_execution_qualified=False,
        old_path_removed=False)
    return result, current.encode(), support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result, pseudo, proof = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, content in {
        "public_hia_owner_frontend.hepta": result,
        "public_hia_owner_frontend.pseudo": pseudo,
        "public_hia_owner_frontend_composition.json": proof,
    }.items():
        (args.output / name).write_bytes(content)
    data = json.loads(proof)
    print(json.dumps({key: data[key] for key in ("source", "functions", "blocks", "operations")}, sort_keys=True))


if __name__ == "__main__":
    main()
