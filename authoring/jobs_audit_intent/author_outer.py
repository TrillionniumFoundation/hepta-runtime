"""Layer the audit-intent ownership check on the exact slot-82 continuation."""
import argparse
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
IMAGE = "native/jobs_audit_inode_append.hepta"
PUMP = "asm/jobs_audit_pump.S"

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"ambiguous outer audit projection anchor: {old!r}")
    return source.replace(old, new, 1)

def section(source, name):
    node = next(node for node in ast.parse(source).body if getattr(node, "name", None) == name)
    return ast.get_source_segment(source, node)

def composed_profile(runtime, captured):
    def read(path):
        raw = path.read_bytes()
        captured[path] = raw
        return raw
    original_bytes = read(HERE / "PROFILE.json")
    original = json.loads(original_bytes)
    relation = json.loads(read(HERE / "COMPOSED_LAYOUT.json"))
    parent = runtime / "authoring/public_audit_await"
    parent_bytes = read(parent / "PROFILE.json")
    parent_profile = json.loads(parent_bytes)
    guard_bytes = read(parent / "node_layout.py")
    if (original.get("schema") != "hepta.runtime.jobs-audit-intent-candidate.v1"
            or relation.get("schema") != "hepta.runtime.jobs-audit-intent.composed-layout.v1"
            or pin(original_bytes) != relation["original_profile"]
            or pin(parent_bytes) != relation["continuation_profile"]
            or pin(guard_bytes) != relation["node_layout_guard"]
            or relation["node_layout_guard"] != parent_profile["node_layout_guard"]
            or relation["audit_offsets"] != [3888, 3896, 3904, 3912]
            or relation["final_combined_layout_required"] is not True):
        raise ValueError("audit intent/layout source relation differs")
    path = relation["storage_path"]
    if (path != "scripts/runtime_mcp_task_storage.S"
            or original["outer_close"]["mechanical_sources"][path]["after"] != relation["before"]
            or parent_profile["assembly_projection"][path]["after"] != relation["after"]):
        raise ValueError("audit intent/layout storage transition differs")
    profile = copy.deepcopy(original)
    profile["outer_close"]["mechanical_sources"][path]["after"] = relation["after"]
    inverse = copy.deepcopy(profile)
    inverse["outer_close"]["mechanical_sources"][path]["after"] = relation["before"]
    if inverse != original:
        raise ValueError("audit intent/layout profile inverse differs")
    return profile, relation, parent_profile

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    captured = {Path(__file__): Path(__file__).read_bytes()}
    profile, layout_relation, parent_profile = composed_profile(runtime, captured)
    binding = profile["outer_close"]
    marker_path = HERE / "outer_stat_marker.S"
    marker_bytes = marker_path.read_bytes()
    captured[marker_path] = marker_bytes
    if pin(marker_bytes) != binding["fixed_marker_kernel_body"]:
        raise ValueError("fixed marker effect identity differs")
    out = args.output.absolute()
    parent = runtime / "authoring/public_audit_await"
    for path in (parent / "author.py", parent / "append.pseudo", parent / "scheduler.patch"):
        captured[path] = path.read_bytes()
    subprocess.run([sys.executable, "-I", "-S", "-B", str(parent / "author.py"),
                    "--hepta", str(args.hepta), "--output", str(out)], check=True)
    report = json.loads((out / "REPRODUCTION.json").read_bytes())
    old_image = (out / IMAGE).read_bytes()
    old_pump = (out / PUMP).read_bytes()
    assert pin(old_image) == report["installed_candidate"] == binding["owner_program"]
    assert pin(old_pump) == report["projected_mechanical_sources"][PUMP]["after"] == binding["pump_source"]

    composition_path = runtime / "native/jobs_audit_inode_append_composition.json"
    captured[composition_path] = composition_path.read_bytes()
    if pin(captured[composition_path]) != parent_profile["sources"][str(composition_path.relative_to(runtime))]:
        raise ValueError("original audit composition differs")
    base = json.loads(captured[composition_path])
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    captured[support_path] = support_path.read_bytes()
    if pin(captured[support_path]) != parent_profile["sources"][str(support_path.relative_to(runtime))]:
        raise ValueError("audit authoring support differs")
    spec = importlib.util.spec_from_file_location("audit_source_support",
             runtime / "authoring/public_publication_v1/source_support.py")
    support = importlib.util.module_from_spec(spec)
    exec(compile(captured[support_path], str(support_path), "exec"), support.__dict__)
    api = support.tools(args.hepta.resolve(strict=True))
    names = dict(base["names"])
    # Retain the exact HIA name minted for error 9 by the previous projection.
    doc = api[3](old_image).as_dict()
    new_names = {row["name"] for row in doc["functions"]} - set(names.values())
    if len(new_names) != 1:
        raise ValueError("outer projection contains unexpected new functions")
    names["error_literal_9"] = next(iter(new_names))
    constants = {**base["constants"], "STAT": 384, "STAMP": 1024, "TEMP_STAMP": 1440, "TOKEN": 1536}
    pseudo = captured[parent / "append.pseudo"].decode()
    append = section(pseudo, "append_step")
    policy = once(append, """        end=read64(w,STAT+48)
        if end==0:""", """        put(w,632,read64(w,STAT+48))
        return effect(w,83,3,0,0,STAT,256,read64(w,160))
    if phase==83:
        err=io_error(w)
        if err==0:
            return fail(w,10,0)
        if err!=2:
            return fail(w,0,err)
        end=read64(w,632)
        if end==0:""")
    literal = section(pseudo, "audit_error_literal")
    reason = b"audit sink has a pending native intent; retry its owning request"
    literal_plus = once(literal, "    return at\n" if literal.endswith("\n") else "    return at",
                      "    if kind==10:\n        return error_literal_10(o,at)\n    return at")
    message = ["def error_literal_10(o:mutbuf,at:u64) -> u64:",
               *(f"    store(o,at+{i},{byte})" for i, byte in enumerate(reason)),
                f"    return at+{len(reason)}"]
    source, mapped, proof = support.compile_delta(api, old_image, names,
        "\n\n".join((policy, literal_plus, "\n".join(message))), constants, doc["module"])
    assert set(proof["generated_functions"]) == {mapped[name] for name in (
        "append_step", "audit_error_literal", "error_literal_10")}
    assert names["operation_admitted"] in proof["retained_exact_functions"]
    inverse, _, _ = support.compile_delta(api, source, mapped, "\n\n".join((append,literal)),
                                          constants, doc["module"])
    recovered = api[3](inverse).as_dict()
    recovered["functions"] = [f for f in recovered["functions"] if f["name"] != mapped["error_literal_10"]]
    recovered_bytes, _ = support.checked_program(api, recovered)
    assert recovered_bytes == old_image
    asm = once(old_pump.decode(), "ja_stat_path:\n    JA_ZEROS 56,1",
               "ja_stat_path:\n    cmp qword ptr [r14 + 56], 0\n    jne ja_stat_intent_marker")
    asm = once(asm, "\nja_open:\n", "\n" + marker_bytes.decode() + "\nja_open:\n")
    (out / IMAGE).write_bytes(source)
    (out / PUMP).write_bytes(asm.encode())
    report["installed_candidate"] = pin(source)
    report["projected_mechanical_sources"][PUMP]["after"] = pin(asm.encode())
    if (report["installed_candidate"] != binding["installed_candidate"]
            or report["projected_mechanical_sources"] != binding["mechanical_sources"]):
        raise ValueError("native outer projection did not reproduce the reviewed byte identities")
    report["owned_intent_guard"] = {"previous_source": pin(old_image), "previous_pump": pin(old_pump),
        "full_inverse_equal": True, "retained_functions": proof["retained_exact_functions"],
        "policy": "only ENOENT permits append past the fixed marker check under the same inode lock"}
    for path, raw in captured.items():
        if path.read_bytes() != raw:
            raise ValueError("audit intent composition input changed: " + str(path))
    report["owned_intent_guard"]["composed_layout"] = layout_relation
    report["owned_intent_guard"]["composition_inputs_rechecked"] = True
    (out / "REPRODUCTION.json").write_text(json.dumps(report, sort_keys=True, indent=2)+"\n")

if __name__ == "__main__":
    main()
