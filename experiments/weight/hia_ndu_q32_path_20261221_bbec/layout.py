"""Research-only numeric path ABI; source/outcome authentication stays with owner."""
PROFILE = 'hepta.hia.program.fp64_words_research.v1'
TARGET = 'hia_ndu_q32_path_v1'
MAGIC = 0x31504e5144485057
OUT_MAGIC = 0x314f4e5144485057
HEADER = 64
OUT_HEADER = 32
MAX_EVENTS = 512
SCALE = 1 << 32
HALF = 1 << 31
SIGN = 1 << 63
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
MIN_I64 = -(1 << 63)
MAX_I64 = (1 << 63) - 1

def arguments(c, spec): return [c[k] for k, _ in spec]
def sub(b, x, y): return b.binary('int.sub.checked', x, y)
def band(b, x, m): return b.binary('bit.and', x, b.const(m, x.typ))
def xor(b, x, m): return b.binary('bit.xor', x, b.const(m, x.typ))
def shift(b, x, n, left=False): return b.binary('int.shl.checked' if left else 'int.shr.checked', x, b.const(n, x.typ))
def choose(b, p, yes, no): return b.op('select', [p, yes, no], yes.typ)
def slt(b, x, y): return b.cmp('lt', xor(b, x, SIGN), xor(b, y, SIGN))
def sle(b, x, y): return b.cmp('le', xor(b, x, SIGN), xor(b, y, SIGN))
def offset(b, i, base, stride): return b.add(b.const(base), b.mul(i, b.const(stride)))
def store(b, buf, at, word): b.op('buffer.store.u64.le', [buf, at, word])
