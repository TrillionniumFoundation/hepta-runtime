"""Fixed research word ABI. No production profile changes."""
DIV_TARGET = 'hia_f64_positive_division_v1'
DIV_HELPER = 'finite_positive_divide_rne'
DIV_MAGIC = 0x3144564944485057
DIV_OUT_MAGIC = 0x314f564944485057
DIV_HEADER = 32
DIV_MAX_PAIRS = 4096
SIGN = 1 << 63
FRACTION = (1 << 52) - 1
HIDDEN = 1 << 52
EXPONENT = 0x7ff0000000000000
MAGNITUDE = SIGN - 1
PROFILE = 'hepta.hia.program.fp64_words_research.v1'
RIDGE_TARGET = 'hia_ridge49_ldlt_v1'
RIDGE_MAGIC = 0x3144474952485057
RIDGE_OUT_MAGIC = 0x314f474952485057
N = 49
RHS = 1
RIDGE_HEADER = 64
M_WORDS = N*N
G_WORDS = N*RHS
INPUT_BYTES = RIDGE_HEADER + 8*(M_WORDS+G_WORDS)
OUTPUT_BYTES = RIDGE_HEADER + 8*G_WORDS
WORK_Y_BASE = 8*M_WORDS
WORK_TEMP = 8*(M_WORDS+G_WORDS)
WORK_BYTES = WORK_TEMP+8


def arguments(context, specification):
    return [context[k] for k, _ in specification]


def sub(builder, a, b):
    return builder.binary('int.sub.checked', a, b)


def band(builder, word, mask):
    return builder.binary('bit.and', word, builder.const(mask, word.typ))


def choose(builder, predicate, yes, no):
    return builder.op('select', [predicate, yes, no], yes.typ)


def finite(builder, word):
    return builder.cmp('ne', band(builder, word, EXPONENT), builder.const(EXPONENT, 'u64'))


def offset(builder, index, base, stride):
    return builder.add(builder.const(base), builder.mul(index, builder.const(stride)))


def store(builder, buffer, at, word):
    builder.op('buffer.store.u64.le', [buffer, at, word])
