"""Isolated read-only REA + HIA validation on the pinned public E6 fixture."""
import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import random
import struct
import sys
import tempfile
import zlib

from oracle import (Golden, PRIOR, Refusal, bits, dispatch, reference, decode, real,
                    relation, route, REJECT)

HERE = Path(__file__).resolve().parent
PIN = "dbeb2834378310181358d7ba889e62e7a3339cffbad3bb63dff5b031a1f55895"
RUNTIME = "1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52"
PROGRAM = "f829e2cc50e103d35932b29404cadc4b149c64b04278871597ed9b42703962bf"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, label):
    if not ok:
        raise AssertionError(label)


class Native:
    def __init__(self, work):
        sys.path.insert(0, os.environ["COMPILER"])
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import compile_program_machine, emit_program_machine
        source = (HERE/"dispatch.hia").read_bytes()
        program = assemble_program(source)
        check(program.sha256 == PROGRAM, "program")
        path = work/"dispatch.so"
        compile_program_machine(emit_program_machine(program), program=program, output=path,
                                linker="ld", timeout_seconds=30)
        self.lib = ctypes.CDLL(str(path))
        self.ids = dict(source=digest(source), program=program.sha256, binary=digest(path.read_bytes()))
        for name, n in [("role", 3), ("step", 3), ("kind", 1), ("decide", 4), ("address", 4)]:
            fn = getattr(self.lib, "cd_"+name)
            fn.argtypes = [ctypes.c_int64]*n
            fn.restype = ctypes.c_int64
            setattr(self, name, fn)


def qualify(ops):
    n = Counter()

    def test(name, *args):
        value = getattr(ops, name)(*args)
        check(value == getattr(Golden, name)(*args), (name, args, value))
        n[name] += 1

    special = [-2**63, -1, 0, 1, 4, 48, 84, 85, 2**63-1]
    for args in itertools.product(special, repeat=3):
        test("role", *args)
    for args in itertools.product(special+[2, 3, -3], special, special, special):
        test("address", *args)
    for args in itertools.product([1, 4, 48, 84, 85], [0, 1, 3, 4, 47, 48, 83, 84],
                                  [-2**63, -92, -91, -2, -1, 0, 1, 2, 3, 91, 92, 999], range(7)):
        test("decide", *args)
    values = [bits(x) for x in (-0., 0., 1., -1., 2.**-1074, -2.**-1074, math.inf, -math.inf, math.nan)]
    for state in special+[i*16384+p*128+q for i in (1, 2, 4, 86, 89, 90)
                          for p, q in itertools.product((0, 2, 90, 91), repeat=2)]:
        test("kind", state)
        for a, b in itertools.product(values, repeat=2):
            test("step", state, a, b)
    for i in (4, 86, 90):
        for a, b in itertools.product(range(128), repeat=2):
            test("kind", i*16384+a*128+b)
    for sign in (-1, 1):
        src = tuple(bits(x+0.25) for x in range(90))
        for j in range(90):
            dst = [bits(real(v)*sign) for v in src]
            dst[j] = bits(1234.)
            check(relation(ops, src, dst) == (j+2)*sign, "witness")
            n["single_sign"] += 1
    return dict(n)


def fixture(path):
    raw = zlib.decompress(path.read_bytes())
    check(digest(raw) == PIN, "fixture")
    # The rest contains synthetic observations and is deliberately unused.
    return split(struct.unpack_from("<4324d", raw), 48)


def split(flat, h):
    return [list(flat[:85*h]), list(flat[85*h:86*h]), list(flat[86*h:90*h]), list(flat[90*h:])]


def materialize(model, seed, transpose, malformed=False):
    """Permute tensor storage and header iteration independently of opaque labels."""
    rng = random.Random(seed)
    h = len(model[1])
    dims = [(h, 85), (h,), (4, h), (4,)]
    keys = [f"t{rng.getrandbits(48):012x}" for _ in range(4)]
    order = rng.sample(range(4), 4)
    pack, table, roles, pos = bytearray(), {}, [], {}
    for rank, i in enumerate(order):
        shape = dims[i]
        rev = i in transpose and len(shape) == 2
        role = -(i+1) if rev else i+1
        roles.append(role)
        values = list(model[i])
        index = list(range(len(values)))
        if rev:
            r, c = shape
            index = [k*c+j for j in range(c) for k in range(r)]
            shape = (c, r)
        if malformed and i == 0:
            shape = (60, 68)
        start = len(pack)
        for physical, original in enumerate(index):
            pos[(i, original)] = (rank, physical)
            pack.extend(struct.pack("<d", values[original]))
        table[keys[i]] = dict(dtype="F64", shape=shape, data_offsets=(start, len(pack)))
    header = json.dumps({k: table[k] for k in rng.sample(keys, 4)}, separators=(",", ":")).encode()
    header += b' '*(-len(header) % 8)
    return struct.pack("<Q", len(header))+header+pack, tuple(roles), pos


def moved(model, p, signs):
    w, b, v, d = model
    h = len(p)
    return [[signs[j]*w[85*i+k] for j, i in enumerate(p) for k in range(85)],
            [signs[j]*b[i] for j, i in enumerate(p)],
            [signs[j]*v[k*h+i] for k in range(4) for j, i in enumerate(p)], d[:]]


def offset(role, h, u, lane):
    return [85*u+lane, u, lane*h+u, lane][role-1]


def snapshot(call, root, label, raw, counters):
    if call is None:
        return raw
    path = root/(label+".safetensors")
    with path.open("xb") as f:
        f.write(raw)
    session = call("rea_model_session_open", path=str(path), expected_sha256=digest(raw))
    check(session["tensor_count"] == 4 and not session["source_modified"] and
          session["snapshot_sha256"] == digest(raw), "snapshot")
    counters["opens"] += 1
    observed = bytearray()
    for i in range(0, len(raw), 4096):
        length = min(4096, len(raw)-i)
        block = call("rea_model_session_read", session_id=session["session_id"], offset=i, length=length)
        data = bytes.fromhex(block["bytes_hex"])
        check(len(data) == length, "chunk")
        observed.extend(data)
        counters["reads"] += 1
    check(observed == raw == path.read_bytes(), "snapshot_changed")
    counters["bytes"] += len(observed)
    return bytes(observed)


def decision(fn, *args):
    try:
        return fn(*args), "recognized"
    except Refusal as exc:
        return None, str(exc)


def choices(model, special):
    """Test builder. Expected coordinates do not enter the recognizer."""
    names = ["same", "rename", "signed", "negative_zero", "equal_norm", "near_twin",
             "missing_prior", "bad_shape", "duplicate", "negative_duplicate", "same_incoming",
             "dead_input", "dead_output", "double", "mixed", "axis_swap", "two_signs"]
    names += [f"single_{t}_{mode}" for t in range(4) for mode in range(4)]
    if special:
        names = ["same", "signed", "single_2_3"]
    for i, name in enumerate(names):
        seed = 912391+i
        g = random.Random(seed)
        a = [r[:] for r in model]
        h = len(a[1])
        w, b, v, d = a
        if name in ("duplicate", "negative_duplicate", "same_incoming", "near_twin", "equal_norm"):
            s = -1 if name == "negative_duplicate" else 1
            w[85:170] = [s*x for x in w[:85]]
            b[1] = s*b[0]
            if name != "same_incoming":
                for k in range(4):
                    v[k*h+1] = s*v[k*h]
            if name == "near_twin":
                b[1] = math.nextafter(b[1], math.inf)
            if name == "equal_norm":
                w[85], w[86] = w[86], w[85]
        if name == "dead_input":
            w[:85] = [0.]*85
        if name == "dead_output":
            v[0:4*h:h] = [0.]*4
        if name == "two_signs":
            w[:85] = [1.] + [0.]*84
            b[0] = 0.
            v[0:4*h:h] = [1., 0., 0., 0.]
        p, signs = g.sample(range(h), h), [g.choice((-1, 1)) for _ in range(h)]
        if name in ("same", "rename"):
            p, signs = list(range(h)), [1]*h
        u = moved(a, p, signs)
        truth = None
        trans = i % 4
        if name == "negative_zero":
            u[0][3] = -0.
        if name == "two_signs":
            u[2][p.index(0)] *= -1
        if name == "double":
            u[0][0] += .125
            u[0][1] -= .5
        if name == "mixed":
            u[1][3] += .125
            u[3][0] += .125
        if name == "axis_swap":
            u[2][:h], u[2][h:2*h] = u[2][h:2*h], u[2][:h]
            u[3][0], u[3][1] = u[3][1], u[3][0]
        if name.startswith("single_"):
            _, typ, mode = name.split("_")
            t, trans = int(typ), int(mode)
            lane = [(0, 3, 42, 84)[trans], 0, trans, trans][t]
            j = (0, 1, h//2, h-1)[trans] if t < 3 else 0
            src = offset(t+1, h, p[j], lane)
            dst = offset(t+1, h, j, lane)
            u[t][dst] = math.nextafter(u[t][dst], math.inf) if trans == 2 else u[t][dst]+.125
            truth = (t, src, dst, signs[j] if t < 3 else 1)
        ra, ca, pa = materialize(a, seed+400, {2})
        rb, cb, pb = materialize(u, seed+500, {j for j, bit in ((0, 1), (2, 2)) if trans & bit},
                                 name == "bad_shape")
        mapping = tuple(signs[p.index(i)]*(p.index(i)+1) for i in range(h))
        delta = None if truth is None else (pa[truth[:2]], pb[truth[0], truth[2]], truth[3])
        expected = (ca, cb, mapping, delta)
        if name not in names[:6] and not name.startswith("single_"):
            expected = None
        prior = None if name == "missing_prior" else PRIOR
        yield name, ra, rb, prior, expected, pa, pb


def census(ops, result, pa, pb):
    """Check every physical address against the fixture writer's inverse indices."""
    first, second, links, _ = result
    h = len(links)
    seen = set()
    for u in range(h):
        for index in range(90 + (4 if u == 0 else 0)):
            role, lane = route(index)
            unit = 0 if role == 4 else abs(links[u])-1
            for codes, truth, j in ((first, pa, u), (second, pb, unit)):
                tensor = next(i for i, code in enumerate(codes) if abs(code) == role)
                addr = ops.address(codes[tensor], h, j, lane)
                check((tensor, addr) == truth[role-1, offset(role, h, j, lane)], "physical address")
            seen.add((tensor, addr))
    check(len(seen) == 90*h+4, "wire coverage")
    return len(seen)


def inputs(model):
    for width, base in [(48, model), (7, split([1.+i/1000 for i in range(7*90+4)], 7))]:
        for case in choices(base, width != 48):
            yield (width, *case)


@contextmanager
def batch_io(work, runtime):
    if runtime is None:
        yield None, None
        return
    from stdio_local import server
    with tempfile.TemporaryDirectory(dir=work) as folder:
        tmp = Path(folder)
        root = tmp/"inputs"
        root.mkdir(mode=0o700)
        cfg = tmp/"runtime.json"
        cfg.write_text(json.dumps(dict(state_dir=str(tmp/"state"), controller_workspace_roots=[str(root)],
            hosts={"inert":dict(ssh_target="offline.invalid",platform="linux",remote_state_dir="/offline",
                   allow_execute=False,allow_write=False,allow_pty=False)})))
        with server(runtime, root, cfg) as call:
            yield call, root


def exercise(model, ops, work, runtime):
    counts, rejections = Counter(), {}
    evidence = []
    cases = inputs(model)
    while batch := list(itertools.islice(cases, 4)):
        with batch_io(work, runtime) as (call, root):
            if call is not None:
                counts["runtime_instances"] += 1
            for width, name, a, b, prior, truth, pa, pb in batch:
                label = f"h{width}_"+name
                ra = snapshot(call, root, label+"a", a, counts)
                rb = snapshot(call, root, label+"b", b, counts)
                result, reason = decision(dispatch, ops, ra, rb, prior)
                expected, reason2 = decision(reference, ra, rb, prior)
                check(result == truth == expected and reason == reason2, (label, reason, reason2))
                rec = [label, digest(ra), digest(rb), result, reason]
                evidence.append(rec)
                if result is None:
                    rejections[label] = reason
                    counts["refused"] += 1
                else:
                    counts["exact" if result[-1] is None else "one"] += 1
                    counts["target_addresses"] += census(ops, result, pa, pb)
                    counts["negative_links"] += sum(k < 0 for k in result[2])
                    counts["matched_units"] += len(result[2])
    return dict(counters=dict(counts), rejected=rejections, comparisons=len(evidence),
                trace_sha256=digest(json.dumps(evidence, separators=(",", ":")).encode()))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("fixture", type=Path)
    p.add_argument("--golden", action="store_true")
    args = p.parse_args()
    data = fixture(args.fixture)
    with tempfile.TemporaryDirectory() as path:
        work = Path(path)
        reply = dict(fixture=PIN, edits=0, forward_calls=0, public_E6_cases=33, synthetic_width7_cases=3)
        if args.golden:
            reply.update(backend="python", qualification=qualify(Golden), **exercise(data, Golden, work, None))
        else:
            sys.path.insert(0, str(HERE.parent/"bridge"))
            runtime = Path(os.environ["RUNTIME"]).resolve(strict=True)
            check(digest(runtime.read_bytes()) == RUNTIME, "runtime")
            ops = Native(work)
            reply.update(backend="hia-rea", hia=ops.ids, runtime=RUNTIME, qualification=qualify(ops))
            reply.update(exercise(data, ops, work, runtime))
    print(json.dumps(reply, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
