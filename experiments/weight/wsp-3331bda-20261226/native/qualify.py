"""Rebuild with Hepta's direct x86-64 toolchain or run the portable oracle."""
import argparse
import ctypes
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ray import BASE, CAP, compute, extract, intersect, reject, linear_edit

FIXTURE = "0f340dfb371916619632636f7ea3c9741d9f8b1c16e6f04a66e0cc7530e491af"
SHARED = "4339a4262ec2eaa36c9d3aa9a0fb5606b27691acce5e3e5966e49689fb5c5612"
SOURCE = "bcb6baba68f93975b2b0a31e12f4fcd1247a47e2431f3a75b14db48d01872ff9"


def check(cond, message):
    if not cond:
        raise RuntimeError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()


def inspect_receipts():
    m = json.loads((HERE/"mcp.json").read_bytes())
    check(m["source_sha256"] == SOURCE and m["native_sha256"] == SHARED, "MCP artifacts")
    check(sha256(canonical(m["work"])).hexdigest() == m["workload_sha256"], "workload")
    check(len(m["work"]["cases"]) == len(m["observations"]) == 7, "case count")
    for case, row in zip(m["work"]["cases"], m["observations"]):
        for run in ("baseline_vm","candidate_vm","baseline_native","candidate_native"):
            check(row[run] == case["expected"]["values"], run)


def build(root, tmp):
    root = root.resolve(strict=True)
    sys.path.insert(0, str(root))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import compile_program_machine, emit_program_machine
    checked = assemble_program((HERE/"ray.hia").read_bytes())
    output = tmp/"ray.so"
    machine = emit_program_machine(checked)
    compile_program_machine(machine, program=checked, output=output, linker="ld", timeout_seconds=30)
    check(digest(output) == SHARED, "ELF differs from the qualified image")
    lib = ctypes.CDLL(str(output))
    for func, arity in ((lib.wsp_intersect,4),(lib.wsp_reject,5)):
        func.argtypes = [ctypes.c_int64]*arity
        func.restype = ctypes.c_int64
    return lib, checked.sha256


def run(native):
    rng = random.Random(20261226)
    counts = {}
    transcript = sha256()

    def call(label, oracle, name, args):
        answer = oracle(*args)
        if native:
            observed = int(getattr(native, name)(*args))
            check(answer == observed, f"{name} {args}: {answer} vs {observed}")
        transcript.update(canonical([name,args,answer])+b"\n")
        counts[label] = counts.get(label,0)+1
        return answer

    def kernel(*args):
        return call("historical_interval", intersect, "wsp_intersect", args)

    def gate(*args):
        return call("historical_gate", reject, "wsp_reject", args)

    def edit_kernel(*args):
        return call("linear_edit", intersect, "wsp_intersect", args)

    for l, h, a, b in product(range(6), range(6), range(-8,9), range(-20,21)):
        valid = [t for t in range(l,h+1) if a*t+b>=0]
        expected = -2 if h<l else valid[0]*BASE+valid[-1] if valid else -1
        got = call("exhaustive",intersect,"wsp_intersect",(l,h,a,b))
        check(got == expected, "enumeration failure")
    edges = [-(1<<63),-CAP-1,-CAP,-1,0,1,CAP,CAP+1,(1<<63)-1]
    for l,h in [(0,BASE-1),(BASE-1,BASE-1),(-1,1),(1,BASE)]:
        for a,b in product(edges,repeat=2):
            call("edge",intersect,"wsp_intersect",(l,h,a,b))
    for _ in range(12000):
        l = rng.randrange(BASE)
        h = rng.randrange(l,BASE)
        a = rng.randint(-CAP,CAP) if rng.randrange(2) else rng.randint(-10**10,10**10)
        b = rng.randint(-CAP,CAP)
        call("random",intersect,"wsp_intersect",(l,h,a,b))
    for args in product([-1,0,1],[-1,0,1],[-1,0,1],[-1,0,1],range(-1,65)):
        call("gate",reject,"wsp_reject",args)
    # Two editable coordinates, one protected. The strict repair requires
    # t>=3. Retention requires t<=4, and an added conflicting row forbids t>2.
    weights, direction = (-5,4,11), (2,-1,0)
    rows = [((1,0,0),True), ((0,1,0),False)]
    plan, edited = linear_edit(weights,direction,rows,9,edit_kernel)
    check(plan["bounds"] == [3,4] and edited == (1,1,11), "repair")
    blocked, absent = linear_edit(weights,direction,rows+[((-1,0,0),True)],9,edit_kernel)
    check(blocked["bounds"] is None and absent is None, "infeasible repair")
    # Automatic rejection only discards a local immutable candidate.
    mask = call("sandbox_rollback",reject,"wsp_reject",(2,1,0,1,63))
    final = weights if mask else edited
    check(mask == 8 and final == weights, "rollback")
    fixture = json.loads((HERE/"contrasts.json").read_bytes())
    result = compute(fixture,kernel,gate)
    for group in result["soft_utility"].values():
        for d in group.values():
            check(d["inner_grid"] == d["outer_grid"], "uncertain grid")
    result["test"] = dict(calls=counts,total=sum(counts.values()),
                          transcript_sha256=transcript.hexdigest(),synthetic_plan=plan,
                          synthetic_reject_mask=mask,synthetic_rollback_parent=final==weights)
    return result


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--hepta",type=Path)
    args.add_argument("--stats",type=Path)
    args.add_argument("--receipts",action="store_true")
    options = args.parse_args()
    check(digest(HERE/"contrasts.json")==FIXTURE, "fixture hash")
    check(digest(HERE/"ray.hia")==SOURCE, "source hash")
    if options.stats:
        check(extract(options.stats) == json.loads((HERE/"contrasts.json").read_bytes()), "source rows")
    if options.receipts:
        inspect_receipts()
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hepta-wsp-ray-") as tmp:
        native, core = build(options.hepta,Path(tmp)) if options.hepta else (None,None)
        out = run(native)
        out["execution"] = dict(native=bool(native),core_sha256=core,
                               elf_sha256=SHARED if native else None,assembly_sha256=SOURCE,
                               fixture_sha256=FIXTURE,driver_sha256=digest(Path(__file__)),
                               reference_sha256=digest(HERE/"ray.py"),
                               elapsed_seconds=time.perf_counter()-started)
    print(canonical(out).decode())


if __name__=="__main__":
    main()
