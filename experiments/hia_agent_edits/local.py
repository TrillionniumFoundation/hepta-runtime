# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Project Hepta's snapshot-bound edits onto the exact original UTF-8 bytes."""
from hashlib import sha256

from hepta.hia_agent_assembly import assemble_program_with_map, render_assembly
from hepta.hia_edit_query import prepare_edit, apply_edit, render_edit_context
from hepta.hia_edit_batch import prepare_batch, apply_batch, render_batch_context
from hepta.hia_opcodes import opcode_spec, check_instruction
from hepta.hia_program_tools import bounded_json_wire


def digest(raw):
    return sha256(raw).hexdigest()


def wire(value, limit=1048576):
    return bounded_json_wire(value, limit)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def label(site):
    return site["function"], site["block"], site["index"]


def interval(node):
    return {k: node[k] for k in ("byte_start", "byte_end", "line", "column", "end_line", "end_column")}


def cut(raw, node):
    return raw[node["byte_start"]:node["byte_end"]]


def mapped(source):
    raw = source.encode()
    checked, mapping = assemble_program_with_map(raw)
    require(mapping["source_sha256"] == digest(raw) and mapping["core_sha256"] == checked.sha256,
            "source map identity")
    index = {n["path"]: n for n in mapping["nodes"] if n["kind"] == "instruction"}
    return checked, index


def inspect(doc, nested, nodes):
    """Offer type-compatible *names*, not a claim that their ownership is live."""
    selector, context = nested["selector"], nested["context"]
    fi, fn = next((i, f) for i, f in enumerate(doc["functions"]) if f["name"] == selector["function"])
    bi, block = next((i, b) for i, b in enumerate(fn["blocks"]) if b["id"] == selector["block"])
    index = context["operation_index"]
    op = block["ops"][index]
    path = f"/functions/{fi}/blocks/{bi}/ops/{index}"
    node = nodes[path]
    require(node["function"] == fn["name"] and node["block"] == block["id"], "source map location")
    types = {p["name"]: p["type"] for p in block["params"]}
    for row in block["ops"][:index]:
        types.update({p["name"]: p["type"] for p in row["out"]})
    inputs = [types[arg] for arg in op["args"]]
    spec = opcode_spec(op["op"], doc["schema"])
    effects = set(check_instruction(spec, inputs, [v["type"] for v in op["out"]], op["attrs"]))
    if op["op"] == "call":
        effects.update(next(f["effects"] for f in doc["functions"] if f["name"] == op["attrs"]["function"]))
    hints = {typ: [k for k, v in types.items() if v == typ][:12] for typ in sorted(set(inputs))}
    return dict(**selector, index=index, fields=nested["fields"], path=path, span=interval(node),
                operation=op, input_types=inputs, same_type_names=hints,
                required_effects=sorted(effects), declared_effects=fn["effects"])


def source_view(source, selections):
    require(type(source) is str and 1 <= len(source.encode()) <= 65536, "expected 1..65536 UTF-8 source bytes")
    require(type(selections) is list and 1 <= len(selections) <= 16, "expected 1..16 selections")
    for entry in selections:
        require(type(entry) is dict and set(entry) == {"function", "block", "output", "fields"},
                "select exactly function, block, output and fields")
    checked, nodes = mapped(source)
    doc = checked.as_dict()
    require(doc.get("exports") and len(checked.canonical_bytes) <= 262144, "explicit exports and bounded Core required")
    if len(selections) == 1:
        query = prepare_edit(checked, **selections[0])
        nested = [query]
        context = render_edit_context(query)
    else:
        query = prepare_batch(checked, selections)
        nested = [item["query"] for item in query["sites"]]
        context = render_batch_context(query)
    require(len(context.encode()) <= 65536, "edit context exceeds 64 KiB")
    sites = [dict(site=i, **inspect(doc, sub, nodes)) for i, sub in enumerate(nested)]
    return dict(raw=source.encode(), checked=checked, nodes=nodes, query=query,
                nested=nested, context=context, sites=sites)


def explain(exc, base):
    """Only give an original operation span when Hepta names one unambiguously."""
    result = dict(code=getattr(exc, "code", "edit_declined"), message=str(exc)[:320])
    loc = getattr(exc, "location", None)
    if isinstance(loc, dict) and base is not None:
        result["reported_kind"] = loc.get("kind")
        if loc.get("kind") == "instruction" and type(loc.get("operation")) is int:
            path = (loc.get("function"), loc.get("block"), loc["operation"])
            for node in base["nodes"].values():
                if (node["function"], node["block"], int(node["path"].split("/")[-1])) == path:
                    result["original_instruction"] = interval(node)
                    break
    return result


def rhs(instruction):
    start, equal, tail = instruction.partition(b"=")
    require(equal and start and tail.strip(), "missing assignment")
    return tail.lstrip(b" \t")


def rewrite(base, edits):
    """Apply atomically on Core, then splice each selected RHS. No whole-source reformat."""
    response = {"edits": edits}
    wire(response, 65536)
    old, subs = base["checked"], base["nested"]
    if len(subs) == 1:
        require(type(edits) is list and len(edits) == 1 and type(edits[0]) is dict
                and set(edits[0]) == {"site", "changes"} and type(edits[0]["site"]) is int
                and edits[0]["site"] == 0, "one edit for site zero required")
        changed, receipt = apply_edit(old, base["query"], edits[0]["changes"])
    else:
        changed, receipt = apply_batch(old, base["query"], response)
    evidence = receipt["edit_query" if len(subs) == 1 else "edit_batch"]
    require(evidence["query_sha256"] == digest(wire(base["query"])) and evidence["entire_module_reverified"],
            "edit receipt does not bind the original context")
    require(changed.sha256 != old.sha256, "no Core change")
    require(not receipt["interface_changes"] and receipt["claims"]["whole_module_rechecked"]
            and receipt["before_sha256"] == old.sha256 and receipt["after_sha256"] == changed.sha256,
            "expected reverified module and unchanged interfaces")
    canonical = render_assembly(changed)
    check, rendered = mapped(canonical)
    require(check.canonical_bytes == changed.canonical_bytes, "canonical round trip")
    doc = changed.as_dict()
    edits_out = []
    for before, sub in zip(base["sites"], subs, strict=True):
        after = inspect(doc, sub, rendered)
        require(before["path"] == after["path"] and label(before) == label(after), "instruction moved")
        require(set(after["required_effects"]) <= set(before["required_effects"]),
                "selected instruction would introduce an effect")
        if wire(before["operation"]) == wire(after["operation"]):
            continue
        old_rhs = rhs(cut(base["raw"], before["span"]))
        new_rhs = rhs(cut(canonical.encode(), after["span"]))
        op = after["operation"]
        # Preserve v2 shorthand when the old site used it. Other RHSs use the official renderer.
        if old_rhs.split(None, 1)[0] == b"const" and op["op"] == "const":
            new_rhs = b"const " + wire(op["attrs"]["value"])
        elif old_rhs.split(None, 1)[0] == b"call" and op["op"] == "call":
            new_rhs = ("call " + op["attrs"]["function"] + "(" + ",".join(op["args"]) + ")").encode()
        end = before["span"]["byte_end"]
        edits_out.append(dict(site=before["site"], byte_start=end-len(old_rhs), byte_end=end,
                              before=old_rhs.decode(), after=new_rhs.decode()))
    edits_out.sort(key=lambda item: item["byte_start"])
    output = bytearray()
    cursor = 0
    for splice in edits_out:
        start, end = splice["byte_start"], splice["byte_end"]
        require(cursor <= start < end <= len(base["raw"]) and
                cut(base["raw"], splice) == splice["before"].encode(), "overlapping edit")
        output.extend(base["raw"][cursor:start])
        output.extend(splice["after"].encode())
        cursor = end
    output.extend(base["raw"][cursor:])
    require(0 < len(output) <= 65536 and len(changed.canonical_bytes) <= 262144, "candidate size")
    text = output.decode()
    actual, _ = mapped(text)
    require(actual.canonical_bytes == changed.canonical_bytes, "local edits changed unselected Core")
    return text, actual, edits_out, receipt


def list_sites(req):
    """List value-producing instructions once, even if they have multiple outputs."""
    require({"source", "action"} <= set(req) <= {"action", "source", "offset", "length", "expected_source_sha256"},
            "expected source and optional page")
    offset, length = req.get("offset", 0), req.get("length", 16)
    require(type(offset) is int and offset >= 0 and type(length) is int and 1 <= length <= 16, "invalid page")
    source = req["source"]
    require(type(source) is str and 1 <= len(source.encode()) <= 65536, "source size")
    pin = digest(source.encode())
    if offset or "expected_source_sha256" in req:
        require(req.get("expected_source_sha256") == pin, "repeat exact source and digest for the next page")
    program, nodes = mapped(source)
    rows, count = [], 0
    for fi, fn in enumerate(program.as_dict()["functions"]):
        for bi, block in enumerate(fn["blocks"]):
            for index, op in enumerate(block["ops"]):
                if not op["out"]:
                    continue
                if offset <= count < offset + length:
                    node = nodes[f"/functions/{fi}/blocks/{bi}/ops/{index}"]
                    # Only the first output is needed to name a multi-result operation.
                    selection = dict(function=fn["name"], block=block["id"], output=op["out"][0]["name"])
                    rows.append(dict(selector=selection, span=interval(node), op=op["op"],
                                     result_type=op["out"][0]["type"], outputs=len(op["out"]),
                                     declared_effects=fn["effects"]))
                count += 1
    require(not offset or offset < count, "page out of range")
    return dict(status="inspected", source_sha256=pin, core_sha256=program.sha256, native_checked=False,
                sites=rows, offset=offset, total=count, next_offset=offset+length if offset+length < count else None)


def spelling_hint(exc, source, result):
    """A hosted parser location can support a suggestion, never silent adoption."""
    from diagnostics import explain as diagnose

    if type(source) is not str or not isinstance(getattr(exc, "source_span", None), dict):
        return
    raw, span = source.encode(), exc.source_span
    if getattr(exc, "source_sha256", None) != digest(raw) or getattr(exc, "source_bytes", None) != len(raw):
        return
    result["diagnostic"].update(source_sha256=digest(raw), span=span)
    if getattr(exc, "phase", None) != "syntax" or span.get("kind") != "source_line":
        return
    independent = diagnose("elf", source)
    if independent["code"] != "expected_decimal":
        return
    place = independent["location"]
    i, j = place["byte_start"], place["byte_end"]
    if not span["byte_start"] <= i < j <= span["byte_end"] or j - i > 4:
        return
    decimal = str(int(raw[i:j], 16))
    text = (raw[:i] + decimal.encode() + raw[j:]).decode()
    try:
        program, _ = mapped(text)
    except ValueError:
        return
    result["spelling_candidate"] = dict(change="v2_u8_hex_to_decimal", location=place, source=text,
                                        source_sha256=digest(text.encode()), core_sha256=program.sha256,
                                        native_checked=False, requires_new_plan=True)
