# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed proposals over real sources. Neither inputs nor rewrites arrive from an RPC."""
from copy import deepcopy
from hashlib import sha256
import subprocess

from hepta.hia_agent_assembly import assemble_program, render_assembly
from hepta.hia_call_expansion import propose_leaf_call_expansion, verify_leaf_call_expansion
from hepta.hia_optimization import fold_constants, verify_optimization
from hepta.hia_program import verify_program
from tools.hia_selfhost_names import profile_source
from tools.qualify_hia_selfhost import inspect_selfhost_object

TOOL = "e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9"
CHILD = "e7558d8f5d2adbae94125666f551df223546ecd078c2eccd8c56448af4c4400d"
CASES = {
    "bytesum": ("Hepta","examples/hia_bootstrap/bytesum.hepta",
        "74bbcc3a6e0ac0962ec32017f4d8c971c91bca0f53c3de7846d65de6194ce4ae",["f1"]),
    "multi": ("hepta-runtime","hia/native/public_multi_read_result.hepta",
        "b6845ed7cf14f324636aabb7a33200e3351aa462bad9c3fb494c8edb1439b46c",["f4"]),
    "wire": ("hepta-runtime","hia/native/process_list_page_wire_v1.hepta",
        "0aaa8c4d048dc2ee527ea890dda68f17e1f04a22bc306d042efbe6d3e9aa9b3a",["f2","f3","f4"]),
}


def digest(raw):
    return sha256(raw).hexdigest()



def require(ok,message):
    if not ok:
        raise ValueError(message)


def operations(f):
    return (op for b in f["blocks"] for op in b["ops"])


def project(checked,names):
    """f0 only, no explicit exports or external dependencies. Drop exactly the expanded leaves."""
    doc = checked.as_dict()
    require(set(doc)=={"schema","module","functions"} and doc["schema"]=="hepta.hia.program.v8",
            "closed v8 module required")
    first = doc["functions"][0]
    require(first["name"]=="f0" and first["returns"]==["u32"] and
            [p["type"] for p in first["params"]]==["readbuf","mutbuf","mutbuf"],"kernel ABI")
    private = {f["name"] for f in doc["functions"][1:]}
    require(set(names)<=private,"unavailable private leaf")
    for f in doc["functions"]:
        require(all(op["op"]!="call" or op["attrs"]["function"] not in names
                    for op in operations(f)),"outstanding call")
    doc["functions"] = [f for f in doc["functions"] if f["name"] not in names]
    result = verify_program(doc)
    require(result.as_dict()==doc,"unexpected elaboration")
    return result


def verified_inline(base,names):
    proposal = propose_leaf_call_expansion(base,callees=names)
    proof = verify_leaf_call_expansion(base,proposal)
    require(proof["status"]=="verified" and proof["effect_order_preserved"],"leaf trace")
    require(set(names)=={s["callee"] for s in proposal["sites"]},"unused leaf")
    candidate = verify_program(proposal["candidate_core"])
    require(proof["base_sha256"]==base.sha256 and proof["candidate_sha256"]==candidate.sha256,
            "certificate binding")
    return project(candidate,names),proposal,proof


def prune_constants(core):
    """Only literal definitions with no SSA users in this block. Never remove checks or calls."""
    doc = core.as_dict()
    count = 0
    for f in doc["functions"]:
        for b in f["blocks"]:
            term = b["term"]
            used = {name for op in b["ops"] for name in op["args"]}
            if term["op"]=="branch":
                used.update([term["cond"],*term["then"]["args"],*term["else"]["args"]])
            elif term["op"]=="ret":
                used.update(term["values"])
            elif term["op"]=="jump":
                used.update(term["args"])
            else:
                require(term["op"]=="trap","unsupported terminator")
            keep = [op for op in b["ops"] if op["op"]!="const" or op["out"][0]["name"] in used]
            count += len(b["ops"])-len(keep)
            b["ops"] = keep
    return verify_program(doc),count


def bind(base,candidate):
    proof = verify_optimization(base,candidate)
    require(proof["status"]=="verified" and proof["base_sha256"]==base.sha256
            and proof["candidate_sha256"]==candidate.sha256,proof["reason"])
    return dict(status=proof["status"],profile=proof["profile"],base=base.sha256,candidate=candidate.sha256,
                obligations=len(proof["obligations"]),model_obligations=len(proof["model_obligations"]),
                checker=proof["checker_sha256"],reason=proof["reason"])


def controls(base,proposal,projected,candidate):
    """Deliberately wrong source edits. No generation or execution of these variants."""
    results = {}
    stale = deepcopy(proposal)
    stale["base_sha256"] = "0"*64
    results["stale"] = verify_leaf_call_expansion(base,stale)["status"]
    altered = deepcopy(proposal)
    f0 = altered["candidate_core"]["functions"][0]
    op = next(op for op in operations(f0) if op["op"]=="const" and
              op["out"][0]["type"] in ("u32","u64"))
    op["attrs"]["value"] ^= 1
    results["changed_literal"] = verify_leaf_call_expansion(base,altered)["status"]
    wrong = candidate.as_dict()
    op = next(op for op in operations(wrong["functions"][0]) if op["op"]=="const" and
              op["out"][0]["type"] in ("u32","u64"))
    op["attrs"]["value"] ^= 1
    results["wrong_scalar"] = verify_optimization(projected,verify_program(wrong))["status"]
    for operation in ("omit_store","swap_stores"):
        doc = candidate.as_dict()
        body = next(b["ops"] for b in doc["functions"][0]["blocks"]
                    if sum(o["op"]=="buffer.store" for o in b["ops"])>=2)
        indices = [i for i,o in enumerate(body) if o["op"]=="buffer.store"]
        if operation=="omit_store":
            del body[indices[0]]
        else:
            # Move the first store later. All operands are still defined.
            body.insert(indices[1],body.pop(indices[0]))
        altered_core = verify_program(doc)
        results[operation] = verify_optimization(projected,altered_core)["status"]
    require(all(s in ("rejected","unknown") for s in results.values()),repr(results))
    require(all(choose({"base":{"text_bytes":2},"bad":{"text_bytes":1}},{"bad":status})=="base"
                for status in (*results.values(),"timeout")), "rejected proposal would displace original")
    return results


def emit(tool,folder,label,core,raw=None):
    source = raw if raw is not None else render_assembly(core)
    if isinstance(source,str):
        source = source.encode()
    require(assemble_program(source).sha256==core.sha256,"Core round-trip")
    obj_source = profile_source(source,"selfhost_elf")
    doc = assemble_program(obj_source).as_dict()
    doc["module"] = core.as_dict()["module"]
    require(doc==core.as_dict(),"only the module profile may differ")
    def assemble(text):
        proc = subprocess.run([str(tool)],input=text,capture_output=True,timeout=15,cwd=folder)
        require(proc.returncode==0 and proc.stdout and not proc.stderr,label+" assembly")
        return proc.stdout
    flat = assemble(source)
    obj = assemble(obj_source)
    image = inspect_selfhost_object(obj)
    start = image["text_offset"]
    require(image["text_bytes"]==len(flat) and obj[start:start+len(flat)]==flat
            and image["exports"]==["f0"] and image["text_sha256"]==digest(flat),"ELF/flat mismatch")
    (folder/(label+".o")).write_bytes(obj)
    (folder/(label+".flat")).write_bytes(flat)
    (folder/(label+".asm")).write_bytes(source)
    return dict(core=core.sha256,source=digest(source),text_bytes=len(flat),flat=digest(flat),
                elf=digest(obj),elf_bytes=len(obj))


def choose(records,status):
    """Only a verified stage smaller than base may win. First wins a tie."""
    best = "base"
    for label,row in records.items():
        if status.get(label)=="verified" and row["text_bytes"]<records[best]["text_bytes"]:
            best = label
    return best


def prepare(key,roots,folder,tool):
    project_id,path,expected,names = CASES[key]
    raw = (roots[project_id]/path).read_bytes()
    require(digest(raw)==expected and digest(tool.read_bytes())==TOOL,"fixed input or tool digest")
    base = assemble_program(raw)
    inline,proposal,proof = verified_inline(base,names)
    folded,summary = fold_constants(inline)
    compact,removed = prune_constants(folded)
    checked = bind(inline,compact)
    rejected = controls(base,proposal,inline,compact)
    stages = {"base":base,"inline":inline,"compact":compact}
    records = {label:emit(tool,folder,label,core,raw if label=="base" else None)
               for label,core in stages.items()}
    if key=="multi":
        large,_,large_proof = verified_inline(base,["f1"])
        larger = emit(tool,folder,"all_read_sites",large)
        require(choose({"base":records["base"],"large":larger},{"large":large_proof["status"]})=="base" and
                larger["text_bytes"]>records["base"]["text_bytes"],"size rollback")
        rejected["read_expansion_bytes"] = larger["text_bytes"]
    selected = choose(records,{"inline":proof["status"],"compact":checked["status"]})
    require(selected!="base" and choose({"base":records["base"],"same":records["base"]},
                                        {"same":"verified"})=="base",
            "strict size acceptance")
    result = dict(repository=project_id,path=path,sha256=expected,leaves=names,sites=proposal["sites"],
                  expanded=proof["candidate_sha256"],expanded_blocks=len(proof["obligations"]),
                  expansion_checker=proof["checker_sha256"],removed_constants=removed,
                  folded=summary["replacements"],scalar=checked,rejected=rejected,artifacts=records,
                  selected=selected,saved_bytes=records["base"]["text_bytes"]-records[selected]["text_bytes"])
    return result,stages["base"],stages[selected]
