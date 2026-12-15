"""Original generator function body, one future seed, catalogue-only novelty."""
import ast,json
from pathlib import Path
from types import SimpleNamespace
from common import need,identity
from catalogue import signature
def generate(original,ctx,known,schedule,evidence,cost,check):
    tree=ast.parse(original.decode())
    names=("schedule_signature","generate_schedules")
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    need(tuple(n.name for n in nodes)==names,"exact two original definitions in source order")
    # The catalogue already includes the original two histories. The original
    # reader is explicitly rebound to empty supplemental lists, not described
    # as reading their files again. All3376 known signatures enter public_train.
    marker=Path("/bound-catalogue-already-includes-original-histories")
    requests=[]
    def old_history_marker(path):
        need(path in {marker/"inputs/history/fit_53_iid_WORLDS.json.gz",
                      marker/"inputs/history/fit_53_ood_WORLDS.json.gz"},"only original two history markers")
        requests.append(str(path))
        return []
    scope={"json":json,"read_gzip":old_history_marker}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),"<original-generator-two-definitions>","exec"),scope)
    # Audit the physical signature implementation before any random generator.
    need(ast.dump(nodes[0],include_attributes=False)==ast.dump(
        ast.parse('def schedule_signature(public):\n    return json.dumps({k:v for k,v in public.items() if k not in ("id","packets","packet_sha256")},sort_keys=True,separators=(",",":"))').body[0],
        include_attributes=False),"verbatim original physical signature AST")
    captured=[]
    def inspect(public):
        check();answer=ctx.ns["validate_public"](public)
        index=len(captured);need(index<32,"at most32 random world rows")
        evidence.save("private/generated_before_duplicate_check/"+f"{index:02d}.json",public)
        captured.append(public);cost["generated_public_rows"]=len(captured)
        return answer
    thin=SimpleNamespace(ns={"SCHEMA":ctx.ns["SCHEMA"],"validate_public":inspect})
    d=dict(schedule);need(type(d["seed"]) is int and 0<=d["seed"]<1<<128,"bound128 seed")
    cost["original_schedule_generator_calls_started"]=1
    rows=scope["generate_schedules"]({"schedule":d},thin,known,[],SimpleNamespace(SOURCE=marker))
    cost["original_schedule_generator_calls_returned"]=1
    need(len(rows)==len(captured)==32 and len(requests)==2,"complete original generation")
    signatures=[signature(x["public"]) for x in rows];old={signature(x) for x in known}
    need(len(set(signatures))==32 and not old.intersection(signatures),"full physical novelty, no redraw")
    need([r["split"] for r in rows]==["iid"]*16+["ood"]*16,"fixed original split order")
    return rows,{"generator_source":identity(original),"captured_before_duplicate_check":32,
                 "known_signatures":len(old),"supplemental_history_marker_calls":requests,
                 "original_history_files_reread":0,"catalogue_replaces_known_history_inputs":True,
                 "seed_draws_in_this_phase":0,"new_seed_retry":False}
