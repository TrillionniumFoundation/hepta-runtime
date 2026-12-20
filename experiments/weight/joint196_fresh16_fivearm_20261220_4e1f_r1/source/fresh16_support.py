"""Identity and create-only evidence. Rebuilt preparation; no scientific imports."""
from pathlib import Path
from fractions import Fraction
import hashlib, json, os, resource, stat, time

ROOT = Path(__file__).resolve().parents[1]
THREAD_KEYS = ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
              "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "BLIS_NUM_THREADS")
def need(ok, message):
    if not ok:
        raise ValueError(message)
def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def sha(b):
    return hashlib.sha256(b).hexdigest()
def parse(b):
    def pairs(items):
        out = {}
        for k, v in items:
            need(k not in out, "duplicate JSON key")
            out[k] = v
        return out
    def bad(value):
        raise ValueError("nonfinite JSON: " + value)
    return json.loads(b, object_pairs_hook=pairs, parse_constant=bad)
def read_pin(pin, cap=16*1024*1024):
    p = Path(pin["path"])
    need(p.is_absolute(), "absolute input")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size == pin["bytes"] <= cap, "bounded regular extent")
        with os.fdopen(os.dup(fd), "rb") as f:
            b = f.read(cap+1)
        key = lambda s: (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(key(before) == key(os.fstat(fd)) == key(p.lstat()), "stable original file")
        need(len(b) == pin["bytes"] and sha(b) == pin["sha256"], "exact whole-file identity")
        return b
    finally:
        os.close(fd)
def syncdir(p):
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
def exclusive(p, b):
    p = Path(p)
    with p.open("xb") as f:
        f.write(b); f.flush(); os.fsync(f.fileno())
    syncdir(p.parent)
class Evidence:
    def __init__(self, path, cap):
        self.path = Path(path); self.path.mkdir(exist_ok=False)
        self.cap, self.total, self.files = cap, 0, {}
        syncdir(self.path.parent)
    def raw(self, name, b, final=False):
        rel = Path(name)
        need(not rel.is_absolute() and ".." not in rel.parts, "owned output name")
        reserve = 0 if final else 1024*1024
        need(self.total + len(b) + reserve <= self.cap, "total output cap")
        p = self.path/rel; p.parent.mkdir(parents=True, exist_ok=True)
        exclusive(p, b)
        ident = {"bytes":len(b), "sha256":sha(b)}
        self.files[name] = ident; self.total += len(b)
        return ident
    def save(self, name, value, final=False):
        return self.raw(name, canonical(value)+b"\n", final)
class Budget:
    def __init__(self, limits, started):
        self.limits, self.started = limits, started
    def check(self):
        need(time.monotonic()-self.started <= self.limits["science_wall_seconds"], "science wall cap")
        need(time.process_time() <= self.limits["science_cpu_seconds"], "worker CPU cap")
        need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024 <= self.limits["rss_bytes"], "RSS cap")
def exact(v):
    need(type(v) is Fraction, "exact fraction")
    return {"numerator_hex":hex(v.numerator), "denominator_hex":hex(v.denominator), "display_float":float(v)}
def release_gate(p, root):
    from fivearm_contract import ARMS,CONTRASTS,MAIN_CONTRASTS
    need(p.get("schema")=="hepta-joint196-fresh16-fivearm-frozen-v1","five-arm final protocol schema")
    need(p.get("status")=="FROZEN_APPROVED","draft cannot execute")
    need(p.get("candidate_set_finalized") is True and p.get("arms")==list(ARMS),"exactly five fixed models")
    need(p.get("root")==str(root) and p.get("output")==str(Path(root)/"run"),"fixed event root/output")
    need(p.get("worlds_per_domain")==8 and p.get("known_count")==4096,"new fresh16/full4096 contract")
    need(p.get("seed_contract")=={"bytes":16,"byteorder":"big","signed":False,"bit_generator":"PCG64"},"seed contract")
    need(p.get("total_new_entropy_calls")==1 and p.get("autograd_backward_calls")==0,"fixed science scope")
    need(p.get("contrasts")==[list(x) for x in CONTRASTS] and p.get("main_contrasts")==[list(x) for x in MAIN_CONTRASTS],"all fixed contrasts before entropy")
    need(p.get("root_review_pin") and p.get("candidate_decision_pin"),"new root review and complete roster required")
    need(p.get("execution_environment_selected_by_root") is True,"new event environment release")
    return list(ARMS)
