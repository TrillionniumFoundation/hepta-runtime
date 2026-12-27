"""Read-only REA diagnosis followed by an isolated reversible single-word artifact."""
import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
import itertools
import json
import math
import operator
import os
from pathlib import Path
import random
import struct
import sys
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"circuit_dispatch"))
sys.path.insert(0, str(HERE.parent/"bridge"))
import run as cd
from oracle import (Golden, PRIOR, bits, decode, dispatch, real, reference,
                    reference_view)
from run import check, digest, materialize, moved

PROTOCOL = "5fb77424a5a814b44c285a70357380fb30b104728524b3478446248af22b4f39"
AMENDMENT = "9d709cb686c262e8c493751cfbab6745d3a19458f0a5fc899d1ca5470f50ccc5"
HIA = "823e1e21f68f25ccbabd44ef7140dc5f9e7d39b84150fb9c17efa28e4d80e064"
ERR = 0x7ff8000000000000
SCOPE = ("local-artifact-only", "E6", PRIOR, 1)
MAIN = tuple(f"{name}_{i}" for name in ("w1", "b1", "w2", "b2") for i in (0, 1))
EARLY = ("clean", "double", "duplicate", "untrusted", "stale_target", "wrong_reference",
         "wrong_issuer", "alias88")
LATE = ("bad_pair", "score_conflict", "action_conflict", "one_ulp", "interrupted")
APPENDED = ("incomplete",)
CASES = MAIN + EARLY + LATE + APPENDED


class PythonOps:
    locate = Golden

    @staticmethod
    def rebuild(source, current, sign, seal):
        a, b = real(source), real(current)
        if (seal != 15 or sign not in (-1, 1) or not math.isfinite(a) or not math.isfinite(b)
                or sign*a == b):
            return ERR
        return bits(sign*a)

    @staticmethod
    def release(verified, rows, before, wrong, actions):
        return int(verified == 1 and rows == 64 and 0 < before <= rows and not wrong and not actions)


class HiaOps:
    def __init__(self, directory):
        self.locate = cd.Native(directory)
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import compile_program_machine, emit_program_machine
        src = (HERE/"repair.hia").read_bytes()
        check(digest(src) == HIA, "source")
        program = assemble_program(src)
        out = directory/"repair.so"
        compile_program_machine(emit_program_machine(program), program=program, output=out,
                                linker="ld", timeout_seconds=30)
        self.lib = ctypes.CDLL(str(out))
        self.ids = dict(source=HIA, program=program.sha256, binary=digest(out.read_bytes()))
        for name, n in (("rebuild", 4), ("release", 5)):
            fn = getattr(self.lib, "cr_"+name)
            fn.argtypes = [ctypes.c_int64]*n
            fn.restype = ctypes.c_int64
            setattr(self, name, fn)


def qualify(ops):
    counts = Counter()

    def test(method, *args):
        got = getattr(ops, method)(*args)
        check(got == getattr(PythonOps, method)(*args), ("abi", method, args, got))
        counts[method] += 1

    rng = random.Random(721993)
    for _ in range(8192):
        test("rebuild", rng.randrange(-2**63, 2**63), rng.randrange(-2**63, 2**63),
             rng.choice((-1, 1)), 15)
    words = [bits(x) for x in (0., -0., 1., -1., 2.**-1074, -2.**-1074, math.inf,
                                -math.inf, math.nan, sys.float_info.max, -sys.float_info.max)]
    for args in itertools.product(words, words, (-1, 0, 1, 2), (-1, 0, 7, 14, 15, 16)):
        test("rebuild", *args)
    limits = (-2**63, -1, 0, 1, 63, 64, 65, 2**63-1)
    for args in itertools.product((0, 1, 2), (0, 63, 64, 65), limits, limits, limits):
        test("release", *args)
    return dict(counts)


@dataclass(frozen=True)
class Ticket:
    scope: tuple
    anchor: str
    before: str
    expected: str


@dataclass(frozen=True)
class Proposal:
    tensor_name: str
    index: int
    old: bytes
    new: bytes
    projected: bytes
    role: int
    sign: int


def locate(ops, left, right):
    candidate = cd.decision(dispatch, ops.locate, left, right, PRIOR)
    check(candidate == cd.decision(reference, left, right, PRIOR), "structure disagreement")
    return candidate


def plan(ops, left, right, ticket):
    """Read one coordinate from each snapshot. No fixture targets or expected outputs."""
    result, reason = locate(ops, left, right)
    if result is None:
        return None, reason
    if result[-1] is None:
        return None, "already_equal"
    (a, i), (b, j), sign = result[-1]
    source = decode(left)[a][1][i]
    current = decode(right)[b][1][j]
    seal = 0
    if isinstance(ticket, Ticket):
        seal = (int(ticket.anchor == digest(left)) + 2*int(ticket.before == digest(right))
                + 4*int(ticket.scope == SCOPE)
                + 8*int(isinstance(ticket.expected, str) and len(ticket.expected) == 64))
    proposed = ops.rebuild(source, current, sign, seal)
    check(proposed == PythonOps.rebuild(source, current, sign, seal), "word disagreement")
    if proposed == ERR:
        return None, ("trust" if seal != 15 else "invalid_word")
    check(seal == 15, "unauthorized word")
    # Names enter only here, as handles for the Runtime after physical selection.
    n = int.from_bytes(right[:8], "little")
    record = json.loads(right[8:8+n])
    tensor, desc = sorted(record.items(), key=lambda pair: pair[1]["data_offsets"][0])[b]
    at = 8+n+desc["data_offsets"][0]+8*j
    old, new = struct.pack("<q", current), struct.pack("<q", proposed)
    check(right[at:at+8] == old and old != new, "preimage")
    projected = right[:at]+new+right[at+8:]
    if digest(projected) != ticket.expected:
        return None, "wrong_postimage"
    return Proposal(tensor, j, old, new, projected, abs(result[1][b]), sign), "candidate"


def load_public(path):
    raw = zlib.decompress(path.read_bytes())
    check(digest(raw) == cd.PIN, "fixture")
    m = cd.split(struct.unpack_from("<4324d", raw), 48)
    x = list(struct.iter_unpack("<85d", raw[4324*8:-768]))[64:]
    legal = list(struct.iter_unpack("6B", raw[-768:]))[64:]
    check(len(x) == len(legal) == 64 and all(any(row) for row in legal), "protected")
    return m, list(zip(x, legal))


def act(score, legal):
    b = math.tanh(score[3]*.5)
    q = (0., *score[:3], -b, b)
    return max((i for i in range(6) if legal[i]), key=q.__getitem__)


def protect(m, rows):
    """Create benchmark labels in the harness from pristine, unpermuted arrays."""
    w, b, v, d = m
    labels = []
    for x, legal in rows:
        h = [math.tanh(math.fsum(map(operator.mul, w[i*85:(i+1)*85], x))+b[i]) for i in range(48)]
        z = tuple(math.fsum(map(operator.mul, v[i*48:(i+1)*48], h))+d[i] for i in range(4))
        labels.append((struct.pack("<4f", *z), act(z, legal)))
    return labels


def observe(raw, rows):
    """Reload independently using the exhaustive orientation oracle."""
    _, units, head = reference_view(raw)
    check(len(units) == 48, "width")
    neurons = [[value for value, _ in row] for row in units]
    result = []
    for x, legal in rows:
        h = [math.tanh(math.fsum(a*y for a, y in zip(u[:85], x))+u[85]) for u in neurons]
        score = tuple(math.fsum(u[86+k]*a for u, a in zip(neurons, h))+head[k][0] for k in range(4))
        check(all(map(math.isfinite, score)), "nonfinite")
        result.append((struct.pack("<4f", *score), act(score, legal)))
    return result


def compare(observed, labels):
    rows = list(zip(observed, labels, strict=True))
    return [sum(x != y for x, y in rows), sum(x[0] != y[0] for x, y in rows),
            sum(x[1] != y[1] for x, y in rows)]


def challenge(name, m, protected, rows):
    """Harness-only injections. The plan never receives the case or the injection index."""
    i = CASES.index(name)
    rng = random.Random(670382+i)
    p, t = rng.sample(range(48), 48), rng.sample(range(48), 48)
    a, b = [[rng.choice((-1, 1)) for _ in range(48)] for _ in range(2)]
    j = (7+13*i) % 48
    b[j] = a[p.index(t[j])] * (1 if i % 2 == 0 else -1)
    anchor, target = moved(m, p, a), moved(m, t, b)
    left = lambda z: materialize(z, 8000+i, {0} if i % 2 else {2})[0]
    right = lambda z: materialize(z, 11000+i, {k for k, flag in ((0, 1), (2, 2)) if i & flag})[0]
    clean_anchor, clean_target = left(anchor), right(target)
    labels = list(protected)
    anchor_digest, expected = digest(clean_anchor), digest(clean_target)
    if name in MAIN:
        field, mode = divmod(i, 2)
        k = [85*j+(0, 3)[mode], j, mode*48+j, (0, 3)[mode]][field]
        target[field][k] += 1.
    elif name == "double":
        target[1][4] -= 1.
        target[3][1] += 1.
    elif name == "duplicate":
        target[0][85:170] = target[0][:85]
        target[1][1] = target[1][0]
    elif name == "alias88":
        slots = [(0, k) for k in range(85)] + [(1, 0)] + [(2, k*48) for k in range(4)]
        slots = [(r, k) for r, k in slots if target[r][k]]
        check(len(slots) == 89, "orbit")
        for r, k in slots[:-1]:
            target[r][k] *= -1
    elif name in ("wrong_reference", "wrong_issuer", "bad_pair"):
        anchor[3][0] += 1.
        if name != "wrong_reference":
            anchor_digest = digest(left(anchor))
        if name == "bad_pair":
            wrong = [part[:] for part in target]
            wrong[3][0] += 1.
            expected = digest(right(wrong))
    elif name == "one_ulp":
        target[3][0] = math.nextafter(target[3][0], math.inf)
    elif name != "clean":
        target[3][0] += 1.
    if name == "score_conflict":
        z, action = labels[-1]
        values = list(struct.unpack("<4f", z))
        values[0] += .25
        labels[-1] = (struct.pack("<4f", *values), action)
    if name == "action_conflict":
        ix = next(k for k, (_, mask) in enumerate(rows) if sum(mask) >= 2)
        z, action = labels[ix]
        alt = next(k for k, ok in enumerate(rows[ix][1]) if ok and k != action)
        labels[ix] = z, alt
    current = right(target)
    before = digest(clean_target if name == "stale_target" else current)
    ticket = None if name == "untrusted" else Ticket(SCOPE, anchor_digest, before, expected)
    return left(anchor), current, ticket, labels, digest(clean_target)


class ForcedReloadException(Exception):
    pass


def read_back(root, record):
    path = Path(record["artifact_path"]).resolve(strict=True)
    path.relative_to((root.parent/"state").resolve(strict=True))
    raw = path.read_bytes()
    check(digest(raw) == record["sha256"], "artifact digest")
    return raw


class Sandbox:
    """Small interface shared between the in-memory oracle and one fresh Runtime."""
    def __init__(self, call, root, counts):
        self.call, self.root, self.counts = call, root, counts

    def read(self, name, data):
        if not self.call:
            return data, {}, lambda: data
        path = self.root/(name+".safetensors")
        with path.open("xb") as f:
            f.write(data)
        source = dict(path=str(path), expected_sha256=digest(data))
        rec = self.call("rea_model_session_open", **source)
        check(rec["snapshot_sha256"] == source["expected_sha256"] and rec["tensor_count"] == 4
              and not rec["source_modified"], "REA binding")
        self.counts["opens"] += 1

        def again():
            buf = bytearray()
            for offset in range(0, len(data), 4096):
                size = min(4096, len(data)-offset)
                part = self.call("rea_model_session_read", session_id=rec["session_id"],
                                 offset=offset, length=size)
                block = bytes.fromhex(part["bytes_hex"])
                check(len(block) == size, "read size")
                self.counts["reads"] += 1
                buf += block
            check(bytes(buf) == path.read_bytes() == data, "source changed")
            return bytes(buf)

        return again(), source, again

    def patch(self, proposal, src, before):
        if not self.call:
            return dict(content=proposal.projected, source_sha256=digest(before), artifact_id="sim")
        self.counts["patches"] += 1
        item = dict(index=proposal.index, expected_hex=proposal.old.hex(),
                    replacement_hex=proposal.new.hex())
        return self.call("weight_artifact_patch", **src, tensor_name=proposal.tensor_name, edits=[item])

    def reload(self, record):
        if not self.call:
            return record["content"]
        self.counts["reloaded"] += 1
        return read_back(self.root, record)

    def restore(self, token, before):
        if not self.call:
            return before
        self.counts["restores"] += 1
        return read_back(self.root, self.call("weight_artifact_restore", artifact_id=token))


def transaction(io, ops, anchor, target, ticket, rows, labels, interrupt=False):
    """Verifier is independent of selection. Return a cold-restore handle only after rollback."""
    out = dict(created=False, admitted=False, restored=False)
    if len(rows) != 64 or len(labels) != 64:
        return dict(out, status="incomplete_protection"), None, None
    left, _, read_left = io.read("reference", anchor)
    before, src, read_right = io.read("current", target)
    proposal, why = plan(ops, left, before, ticket)
    if proposal is None:
        check(read_left() == left and read_right() == before, "refusal touched source")
        out["status"] = why
        return out, None, None
    out.update(role=proposal.role, sign=proposal.sign)
    item = io.patch(proposal, src, before)
    out["created"] = True
    actual_hash = None
    try:
        blob = io.reload(item)
        actual_hash = digest(blob)
        identity = (item["source_sha256"] == ticket.before and blob == proposal.projected and
                    actual_hash == ticket.expected)
        if interrupt:
            raise ForcedReloadException
        if not identity:
            out["status"] = "artifact_identity"
        else:
            match, _ = locate(ops, left, blob)
            verified = int(match is not None and match[-1] is None)
            baseline = compare(observe(before, rows), labels)
            candidate = compare(observe(blob, rows), labels)
            out.update(before=baseline, after=candidate)
            args = verified, len(rows), baseline[0], candidate[1], candidate[2]
            accept = ops.release(*args)
            check(accept == PythonOps.release(*args), "verdict disagreement")
            out["admitted"] = bool(accept)
            if not verified:
                out["status"] = "structure"
            elif candidate[0]:
                out["status"] = "behavior_veto"
            elif not baseline[0]:
                out["status"] = "silent"
            else:
                out["status"] = "verified"
            check(out["admitted"] == (out["status"] == "verified"), "admission")
    except ForcedReloadException:
        out["status"] = "interrupted"
    finally:
        restored = io.restore(item["artifact_id"], before)
        check(restored == before == read_right() and read_left() == left, "rollback")
        out["restored"] = True
    return out, item["artifact_id"], actual_hash


@contextmanager
def process(exe, root, cfg, counts):
    if not exe:
        yield Sandbox(None, root, counts)
        return
    from stdio_local import server
    counts["instances"] += 1
    with server(exe, root, cfg) as call:
        yield Sandbox(call, root, counts)


def case(name, model, rows, labels, ops, exe, directory, counts):
    a, b, ticket, expected, clean_hash = challenge(name, model, labels, rows)
    if name in APPENDED:
        rows, expected = rows[:-1], expected[:-1]
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        work = Path(tmp)
        root = work/"inputs"
        root.mkdir(mode=0o700)
        cfg = work/"runtime.json"
        if exe:
            cfg.write_text(json.dumps(dict(state_dir=str(work/"state"), controller_workspace_roots=[str(root)],
                hosts={"inert":dict(ssh_target="offline.invalid",platform="linux",remote_state_dir="/offline",
                       allow_execute=False,allow_write=False,allow_pty=False)})))
        with process(exe, root, cfg, counts) as io:
            result, token, post = transaction(io, ops, a, b, ticket, rows, expected, name == "interrupted")
        if name == "interrupted" and exe:
            with process(exe, root, cfg, counts) as again:
                check(again.restore(token, b) == b, "cold restore")
                counts["cold"] += 1
        result["clean_bytes"] = (post == clean_hash) if post is not None else None
        result["binding"] = digest((digest(a)+digest(b)+(post or "-")).encode())
        if name in APPENDED:
            check(result["status"] == "incomplete_protection" and not result["created"], name)
        elif name in EARLY:
            check(not result["created"], name)
        elif name in LATE:
            check(result["created"] and not result["admitted"] and result["restored"], name)
        else:
            check(result["created"] and result["clean_bytes"] and result["restored"]
                  and result["after"] == [0, 0, 0], name)
        check(not result["admitted"] or result["clean_bytes"], "wrong acceptance")
        return result


def summarize(records):
    main = [records[name] for name in MAIN]
    counts = Counter()
    for record in records.values():
        counts[record["status"]] += 1
    return dict(main_pass=sum(int(row["admitted"]) for row in main),
                main_exact=sum(int(row["clean_bytes"]) for row in main),
                main_before=[sum(row["before"][j] for row in main) for j in range(3)],
                main_after=[sum(row["after"][j] for row in main) for j in range(3)],
                created=sum(int(row["created"]) for row in records.values()),
                restored=sum(int(row["restored"]) for row in records.values()),
                wrong_admissions=sum(int(row["admitted"] and not row["clean_bytes"]) for row in records.values()),
                statuses=dict(counts))


def main():
    if not __debug__:
        raise RuntimeError("enable assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--golden", action="store_true")
    args = parser.parse_args()
    check(digest((HERE/"PROTOCOL.md").read_bytes()) == PROTOCOL, "protocol")
    check(digest((HERE/"AMENDMENT.md").read_bytes()) == AMENDMENT, "amendment")
    data, rows = load_public(args.fixture)
    labels = protect(data, rows)
    result = dict(activated=False, fixture=cd.PIN, protocol=PROTOCOL, amendment=AMENDMENT)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        exe = None
        counts = Counter()
        if args.golden:
            ops = PythonOps
            result.update(backend="python")
        else:
            exe = Path(os.environ["RUNTIME"]).resolve(strict=True)
            check(digest(exe.read_bytes()) == cd.RUNTIME, "runtime")
            ops = HiaOps(work)
            result.update(backend="hia-rea", runtime=cd.RUNTIME, hia=ops.ids, dispatch=ops.locate.ids)
        result["qualification"] = qualify(ops)
        records = {k: case(k, data, rows, labels, ops, exe, work, counts) for k in CASES}
        result.update(records=records, summary=summarize(records), calls=dict(counts))
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
