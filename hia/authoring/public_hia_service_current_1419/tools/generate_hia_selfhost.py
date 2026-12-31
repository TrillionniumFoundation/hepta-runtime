"""Author the fixed HIA Core bootstrap compiler; never used after B0.

The Python AST lowering here is a development-time source authoring aid.  The
checked-in HIA assembly contains the scanner, semantic verifier and x86 emitter.
B1 and subsequent generations consume that assembly as bytes themselves.
"""
from __future__ import annotations
import ast
import json
import re
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from hepta.hia_agent_assembly import render_assembly
from tools.hia_selfhost_limits import MAX_INSTRUCTIONS, MAX_CORE_NODES, MAX_RELOCATIONS
from tools.hia_selfhost_owned_elf import SOURCE as OWNED_ELF_SOURCE
from tools.hia_selfhost_chain_elf import SOURCE as CHAIN_ELF_SOURCE
from tools.hia_selfhost_effects import source as effect_source
from tools.hia_selfhost_multi_results import SOURCE as MULTI_RESULT_SOURCE
from tools.hia_selfhost_keywords import keyword_source
from tools.hia_selfhost_signed import SOURCE as SIGNED_SOURCE
from tools.hia_selfhost_traps import SOURCE as TRAP_SOURCE
from tools.hia_selfhost_returned_loans import SOURCE as RETURNED_LOAN_SOURCE
from tools.hia_selfhost_cli import SOURCE as CLI_SOURCE
from tools.hia_selfhost_names import SOURCE as NAMES_SOURCE
from tools.hia_selfhost_exports import SOURCE as EXPORTS_SOURCE
from tools.hia_selfhost_word_memory import SOURCE as WORD_MEMORY_SOURCE, SCHEMA_STATE

# The compiler consumes both original v8 and word-memory v9 inputs. Its own
# implementation uses the same admitted v9 operations for private word I/O.
AUTHORING_SCHEMA = "hepta.hia.program.v9"

TYPES = {"u64": 1, "usize": 2, "u32": 3, "u8": 4, "bool": 5, "readbuf": 6, "mutbuf": 7, "buffer": 8, "chain": 9, "u16": 10, "i64": 11, "isize": 12, "i32": 13, "i8": 14, "i16": 15, "unit": 16}
WORDS = ["hia-asm.v1", "hepta.hia.program.v8", "selfhost", "fn", "effects", "read", "write", "trap", "entry", "block", "end", "ret", "jump", "branch", "value", "mode", "wrap", "function", "true", "false", *TYPES,
 "const", "int.add.wrap", "int.sub.wrap", "int.mul.wrap", "bit.and", "bit.or", "bit.xor", "int.shl.checked", "int.shr.checked", "compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge", "bool.and", "bool.or", "bool.not", "int.cast", "buffer.len", "buffer.load", "buffer.store", "call", "selfhost_elf", "buffer.swap", "bit.not", "int.add.checked", "int.sub.checked", "select", "int.mul.checked", "int.div.checked", "int.rem.checked", "int.neg.checked", "buffer.fill", "buffer.fill_range", "buffer.copy", "buffer.copy_range", "buffer.move_within", "borrow.read", "borrow.mut", "loan.end"]
WORDS += ["alloc", "buffer.new", "buffer.try_new", "owner.move", "owner.drop"]
WORDS += ["chain.empty", "chain.try_push", "chain.pop", "chain.is_empty", "chain.head_read", "chain.head_mut"]
WORDS += ["checked", "null"]
WORDS += ["allocation", "bounds", "division_by_zero", "overflow", "user"]
WORDS += ["return_loans", "selfhost_exec", "exports"]
WORDS += ["buffer.load.u64.le", "buffer.load.u64.be",
          "buffer.store.u64.le", "buffer.store.u64.be", "hepta.hia.program.v9"]
W = {s: i + 300 for i,s in enumerate(WORDS)}
# Fold the fixed token-to-type offset before authoring ordinary Core operations.
TYPE_CODE_BIAS = W['u64'] - 1
# Scratch ABI: state 0..2047; function records; block records; local SSA types;
# argument vector; relative relocation records; bounded call graph and marks.
# All are ordinary borrowed bytes. The graph occupies previously unused scratch
# after the complete relocation table, so this profile keeps the 1 MiB limit.
FBASE, FSTRIDE, BBASE, BSTRIDE, VBASE, ARGS, FIXBASE = 4096, 320, 45056, 320, 536576, 569344, 570368
CBASE, CSTATE = 858368, 874752
# The existing block record has sixteen trailing bytes. Each parameter's
# resource graph fits root-index | parent-index << 4; self/self is external.
# Current-block capability records use previously unused workspace. No public
# source, output, workspace, block or SSA ceiling changes.
CAPBASE, KBASE, CAPTMP, QBASE = 875776, 924928, 926464, 926480
# One-byte original formal identities; 0 means no external borrowed origin.
# Separate from block identity and resource parent/root, including at CFG joins.
ORIGINBASE, BLOCKORIGIN = 928528, 930576
# Scalar literal metadata follows the separate keyword table, which ends at
# 1022128. A validated SSA definition may hold one exact u64 bit pattern and
# one presence byte. These private regions end at 1040560, before the schema
# word at 1048568; the public 1 MiB workspace and all admission caps are fixed.
LITERAL_VALUES, LITERAL_FLAGS = 1022128, 1038512
# A stored SSA word remains in RAX only until another machine byte is emitted.
# Reset at every source block so no fact crosses a runtime control-flow join.
RAX_VALUE, RAX_POSITION = 1040560, 1040568
# BLOCKORIGIN ends at 955152; a per-function 2048-slot exact-name table
# occupies [955152, 1004304); the 256-entry block-name map occupies
# [1004304, 1010448), still within the unchanged 1 MiB workspace.
SOURCE = r'''
def compile(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    phase = 0
    n = length(w)
    if n < 1048576:
        return 4294967294
    if length(s) > 1048576:
        return 4294967295
    if length(o) > 1048576:
        return 4294967294
    fill_range(w, CBASE, 17408, 0)
    fill_range(w, KBASE, 1536, 0)
    put(w, 432, 1)
    while phase < 3:
        fill_range(w, 0, 256, 0)
        put(w, 248, 4)
        put(w, 264, 0)
        put(w, 272, 0)
        put(w, 344, 0)
        put(w, 360, 0)
        put(w, 368, 0)
        put(w, 48, phase)
        next_token(s, w)
        expect(s, w, @hia-asm.v1@)
        if get(w, 8) == @hepta.hia.program.v9@:
            put(w, SCHEMA_STATE, 9)
            expect(s, w, @hepta.hia.program.v9@)
        else:
            put(w, SCHEMA_STATE, 8)
            expect(s, w, @hepta.hia.program.v8@)
        if get(w, 32) != 0:
            fail(w, 67)
        identifier(s, w)
        if get(w, 8) == @selfhost_elf@:
            put(w, 232, 1)
            expect(s, w, @selfhost_elf@)
        else:
            if get(w, 8) == @selfhost_exec@:
                put(w, 232, 2)
                expect(s, w, @selfhost_exec@)
            else:
                # A module identifier is a Core label, not a source dispatch
                # key. Only the two explicit historical output profiles above
                # select a different ABI; all other admitted names emit flat.
                next_token(s, w)
        expect(s, w, 10)
        read_exports(s, w)
        if get(w, 232) == 1:
            elf_begin(o, w)
        if get(w, 232) == 2:
            cli_begin(o, w)
        if get(w, 640) == 0:
            wrapper(o, w)
        put(w, 240, get(w, 56))
        while get(w, 8) == @fn@ and get(w, 40) == 0:
            parse_function(s, o, w)
        expect(s, w, 0)
        if get(w, 64) == 0:
            fail(w, 1)
        if get(w, 40) != 0:
            return 4294967295
        if phase == 0:
            put(w, 1024, get(w, 64))
            if get(w, 432) == 0:
                check_calls(w)
                if get(w, 40) != 0:
                    return 4294967295
        validate_exports(s, w)
        if get(w, 40) != 0:
            return 4294967295
        if get(w, 232) == 1:
            chain_drop_helper(o, w)
            if get(w, 640) == 1:
                exports_finish(s, o, w)
            else:
                elf_finish(o, w)
        if get(w, 232) == 2:
            cli_finish(o, w)
        if phase == 1:
            if get(w, 56) > length(o):
                return 4294967294
        if phase == 0 and get(w, 432) == 1:
            put(w, 432, 0)
        else:
            phase = phase + 1
    fix_all(o, w)
    if get(w, 40) != 0:
        return 4294967295
    return get(w, 56)

def parse_function(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    expect(s, w, @fn@)
    separated(w)
    if get(w, 32) != 0:
        fail(w, 49)
    f = read_function_name(s, w, 1)
    adjacent(w)
    if f != get(w, 64) or f >= 128:
        return fail(w, 2)
    put(w, 72, f)
    put(w, 64, f + 1)
    put(w, 384, 0)
    put(w, 392, 0)
    fb = FBASE + f * FSTRIDE
    if get(w, 48) == 0:
        put(w, fb + 8, get(w, 80))
        put(w, fb + 40, 0)
    put(w, 480, 0)
    # Both tables are private to the current function. A name record is
    # vacant when its size is zero; define() writes both SSA type and block
    # origin before they can become live. Clearing their complete extents is
    # equivalent to the former 2048 strided vacancy/type resets and lets the
    # ordinary checked bulk operation emit two REP STOSB sequences.
    fill_range(w, 955152, 49152, 0)
    fill_range(w, VBASE, 32768, 0)
    fill_range(w, LITERAL_FLAGS, 2048, 0)
    count = parse_params(s, w, 1)
    if get(w, 40) != 0:
        return 0
    account_nodes(w, 7 + count * 3)
    expect(s, w, 45)
    adjacent(w)
    expect(s, w, 62)
    expect(s, w, 40)
    rt = read_result_types(s, w)
    if get(w, 48) == 0:
        put(w, fb + 24, count)
        put(w, fb + 32, rt)
    separated(w)
    expect(s, w, @effects@)
    adjacent(w)
    expect(s, w, 40)
    effects = parse_effects(s, w)
    if get(w, 48) == 0:
        put(w, fb + 176, effects)
    separated(w)
    expect(s, w, @entry@)
    adjacent(w)
    expect(s, w, 40)
    adjacent(w)
    discover_blocks(s, w)
    entry_block = expect(s, w, 258)
    if get(w, 48) == 0:
        put(w, fb + 264, entry_block)
    else:
        if entry_block != get(w, fb + 264):
            fail(w, 4)
    adjacent(w)
    expect(s, w, 41)
    read_return_loans(s, w)
    expect(s, w, 10)
    if f == 0 and get(w, 640) == 0:
        if count != 3 or rt != 3 or get(w, fb + 184) != 1:
            fail(w, 5)
        if get(w, fb + 48) != 6 or get(w, fb + 56) != 7 or get(w, fb + 64) != 7:
            fail(w, 5)
    put(w, 96, 0)
    function_start(o, w)
    while get(w, 8) == @block@ and get(w, 40) == 0:
        parse_block(s, o, w)
    expect(s, w, @end@)
    expect(s, w, 10)
    if get(w, 96) == 0:
        fail(w, 6)
    if get(w, 48) == 0:
        put(w, fb + 16, get(w, 96))
        if get(w, 40) == 0 and get(w, 432) == 0:
            check_graph(s, o, w)
    return 0

def parse_params(s:readbuf, w:mutbuf, signature:u64) -> u64:
    expect(s, w, 40)
    count = 0
    v = 0
    t = 0
    base = FBASE + get(w, 72) * FSTRIDE
    while get(w, 8) != 41 and get(w, 40) == 0:
        v = expect(s, w, 256)
        expect(s, w, 58)
        t = read_type(s, w)
        if count >= 16:
            return fail(w, 7)
        if signature == 1:
            if v != count:
                fail(w, 8)
            if get(w, 48) == 0:
                put(w, base + 48 + count * 8, t)
        else:
            define(w, v, t)
            if get(w, 40) != 0:
                return 0
            if get(w, 48) == 0:
                put(w, BBASE + get(w, 88) * BSTRIDE + 32 + count * 16, v)
                put(w, BBASE + get(w, 88) * BSTRIDE + 40 + count * 16, t)
            if get(w, 96) == get(w, base + 264):
                if v != count or t != get(w, base + 48 + count * 8):
                    fail(w, 9)
        count = count + 1
        if get(w, 8) != 41:
            expect(s, w, 44)
            if get(w, 8) == 41:
                fail(w, 10)
    expect(s, w, 41)
    return count

def parse_block(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    put(w, RAX_VALUE, 0)
    # This block-local pending result is separate from the v5 node counter at
    # 248. A self call is admitted only when the next token is its exact ret.
    put(w, 256, 0)
    source_at = get(w, 24)
    expect(s, w, @block@)
    separated(w)
    b = expect(s, w, 258)
    adjacent(w)
    if b != get(w, 96) or b >= 256 or get(w, 80) >= 1536:
        return fail(w, 11)
    put(w, 88, get(w, 80))
    put(w, 80, get(w, 80) + 1)
    bb = BBASE + get(w, 88) * BSTRIDE
    if get(w, 48) == 0:
        put(w, bb, source_at)
        put(w, bb + 16, get(w, 72))
        put(w, bb + 24, 0)
        put(w, bb + 288, 18446744073709551615)
        put(w, bb + 296, 18446744073709551615)
    if get(w, 48) > 0:
        put(w, bb, get(w, 56))
    count = parse_params(s, w, 0)
    account_nodes(w, 4 + count * 3)
    if get(w, 48) == 0:
        put(w, bb + 8, count)
    if b == get(w, FBASE + get(w, 72) * FSTRIDE + 264):
        if count != get(w, FBASE + get(w, 72) * FSTRIDE + 24):
            fail(w, 12)
    if get(w, 40) != 0:
        return 0
    loan_incoming(w, bb, count, b)
    put(w, 96, b + 1)
    expect(s, w, 10)
    while get(w, 40) == 0 and instruction_ahead(s, w) != 0:
        instruction(s, o, w)
    if get(w, 8) == @ret@:
        next_token(s, w)
        adjacent(w)
        return_results(s, o, w)
    else:
        if get(w, 8) == @trap@:
            explicit_trap(s, o, w)
            expect(s, w, 10)
            return 0
        if get(w, 8) == @jump@:
            next_token(s, w)
            edge(s, o, w, 0)
        else:
            expect(s, w, @branch@)
            account_nodes(w, 1)
            separated(w)
            v = expect(s, w, 256)
            if variable(w, v) != 5:
                fail(w, 14)
            load_var(o, w, 0, v, 0)
            emit_bytes(o, w, 567199958344, 5)
            at = get(w, 56)
            emit4(o, w, 0)
            edge(s, o, w, 0)
            if get(w, 48) == 2:
                write4(o, at, get(w, 56) - at - 4)
            edge(s, o, w, 1)
    expect(s, w, 10)
    return 0

def args(s:readbuf, w:mutbuf, is_edge:u64) -> u64:
    expect(s, w, 40)
    n = 0
    v = 0
    t = 0
    j = 0
    while get(w, 8) != 41 and get(w, 40) == 0:
        v = expect(s, w, 256)
        t = variable(w, v)
        if n >= 16:
            return fail(w, 15)
        j = 0
        while j < n:
            if v == get(w, ARGS + j * 8) and ((t >= 7 and t <= 9) or (is_edge == 1 and t == 6)):
                fail(w, 16)
            j = j + 1
        put(w, ARGS + n * 8, v)
        n = n + 1
        if get(w, 8) != 41:
            expect(s, w, 44)
            if get(w, 8) == 41:
                fail(w, 17)
    expect(s, w, 41)
    put(w, 136, n)
    return n

def edge(s:readbuf, o:mutbuf, w:mutbuf, arm:u64) -> u64:
    separated(w)
    b = expect(s, w, 258)
    adjacent(w)
    fbase = FBASE + get(w, 72) * FSTRIDE
    bid = get(w, fbase + 8) + b
    if b == get(w, fbase + 264) or b >= 256 or bid >= 1536:
        return fail(w, 18)
    bb = BBASE + bid * BSTRIDE
    n = args(s, w, 1)
    loan_transfer(w, bid, n)
    account_nodes(w, 4 + n)
    if get(w, 48) == 0:
        put(w, BBASE + get(w, 88) * BSTRIDE + 288 + arm * 8, bid)
    else:
        if b >= get(w, fbase + 16) or n != get(w, bb + 8):
            return fail(w, 19)
        i = 0
        v = 0
        t = 0
        while i < n:
            v = get(w, ARGS + i * 8)
            t = variable(w, v)
            if t != get(w, bb + 40 + i * 16):
                fail(w, 20)
            copy_argument(o, w, v, i, t)
            i = i + 1
        i = 0
        while i < n:
            v = get(w, bb + 32 + i * 16)
            t = get(w, bb + 40 + i * 16)
            mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16)
            store_var(o, w, v, 0)
            if t >= 6 and t <= 9:
                mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16 + 8)
                store_var(o, w, v, 1)
            i = i + 1
        emit(o, w, 233)
        relocation(o, w, 2, bid)
    return 0

def instruction(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    if get(w, 112) >= MAX_INSTRUCTIONS:
        return fail(w, 54)
    put(w, 112, get(w, 112) + 1)
    owned_read_outputs(s, w)
    v = get(w, 296)
    t = get(w, 304)
    expect(s, w, 61)
    op = get(w, 8)
    require_effects(w, instruction_effects(op))
    x = get(w, 288)
    if x > 1 and op != @call@ and op != @buffer.try_new@ and op != @chain.try_push@ and op != @chain.pop@:
        return fail(w, 66)
    if (t >= 6 and t <= 9) and op != @borrow.read@ and op != @borrow.mut@ and op != @call@ and (op < @buffer.new@ or op > @chain.head_mut@):
        fail(w, 21)
    next_token(s, w)
    adjacent(w)
    n = args(s, w, 0)
    account_nodes(w, 5 + n)
    account_nodes(w, get(w, 288) * 3)
    x = 0
    a = 0
    b = 0
    at = 0
    bt = 0
    if n > 0:
        a = get(w, ARGS)
        at = variable(w, a)
    if n > 1:
        b = get(w, ARGS + 8)
        bt = variable(w, b)
    if op >= @buffer.new@ and op <= @chain.head_mut@:
        owned_instruction(o, w, op, n, a, at)
        owned_define_outputs(w)
        if get(w, 40) != 0:
            return 0
        if op == @chain.head_read@ or op == @chain.head_mut@:
            loan_produce(w, v, a)
        expect(s, w, 10)
        return 0
    if op == @const@:
        account_nodes(w, 1)
        separated(w)
        expect(s, w, 123)
        expect(s, w, @value@)
        expect(s, w, 58)
        x = scalar_literal(s, w, t)
        expect(s, w, 125)
        if n != 0:
            fail(w, 22)
    else:
        if op == @call@:
            loan_call(w, n)
            account_nodes(w, 1)
            separated(w)
            expect(s, w, 123)
            expect(s, w, @function@)
            expect(s, w, 58)
            if get(w, 32) != 1:
                fail(w, 49)
            x = read_function_name(s, w, 0)
            expect(s, w, 125)
            if x >= 128:
                fail(w, 23)
            else:
                if get(w, 432) == 0:
                    if x == get(w, 72):
                        put(w, 256, v + 1)
                    else:
                        if get(w, 48) == 0:
                            store(w, CBASE + get(w, 72) * 128 + x, 1)
            if get(w, 48) > 0:
                if x >= get(w, 1024):
                    fail(w, 23)
                fb = FBASE + x * FSTRIDE
                require_effects(w, get(w, fb + 176))
                if n != get(w, fb + 24) or t != get(w, fb + 32):
                    fail(w, 24)
                i = 0
                av = 0
                typ = 0
                while i < n:
                    av = get(w, ARGS + i * 8)
                    typ = variable(w, av)
                    if typ != get(w, fb + 48 + i * 8):
                        fail(w, 25)
                    copy_argument(o, w, av, i, typ)
                    i = i + 1
                if x == get(w, 72):
                    # All arguments were staged before overwriting any entry
                    # parameter. Keep the frame and original result pointer;
                    # The declared entry begins after the prologue, including
                    # stack probes; it need not be the first source block.
                    i = 0
                    while i < n:
                        mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16)
                        store_var(o, w, i, 0)
                        if resource_type(get(w, fb + 48 + i * 8)) == 1:
                            mem(o, w, 139, 0, 5, 0 - frame(w) + i * 16 + 8)
                            store_var(o, w, i, 1)
                        i = i + 1
                    emit(o, w, 233)
                    relocation(o, w, 2, get(w, fb + 8) + get(w, fb + 264))
                else:
                    mem(o, w, 141, 7, 5, 0 - frame(w))
                    mem(o, w, 141, 6, 5, 0 - frame(w) + 512)
                    emit(o, w, 232)
                    relocation(o, w, 1, x)
            owner_call_consume(w, n)
            call_results(o, w, x)
            expect(s, w, 10)
            if get(w, 256) != 0 and get(w, 8) != @ret@:
                fail(w, 59)
            return 0
        else:
            if op == @int.cast@:
                account_nodes(w, 1)
                separated(w)
                expect(s, w, 123)
                expect(s, w, @mode@)
                expect(s, w, 58)
                if get(w, 8) == @checked@:
                    x = 1
                    require_effects(w, 8)
                    next_token(s, w)
                else:
                    expect(s, w, @wrap@)
                expect(s, w, 125)
                if n != 1 or integer_type(at) != 1 or integer_type(t) != 1:
                    fail(w, 26)
                load_var(o, w, 0, a, 0)
                cast_integer(o, w, t, x, at)
            else:
                if op >= @borrow.read@ and op <= @loan.end@:
                    loan_operation(w, op, n, a, at, t)
                else:
                    if op >= @bit.not@ and op <= @int.neg.checked@ and op != @select@:
                        checked_integer(o, w, op, n, a, b, at, bt, t)
                    else:
                        operation_dispatch(o, w, op, n, a, b, at, bt, t)
    if t != 0:
        define(w, v, t)
        if get(w, 40) != 0:
            return 0
        if op == @borrow.read@ or op == @borrow.mut@:
            loan_produce(w, v, a)
            load_var(o, w, 0, a, 1)
            store_var(o, w, v, 1)
            load_var(o, w, 0, a, 0)
        if op == @const@:
            # Admission and global SSA uniqueness precede metadata writes.
            # Literal definitions have no machine side effect; each use loads
            # this exact bit pattern directly without a stack round trip.
            put(w, LITERAL_VALUES + v * 8, x)
            store(w, LITERAL_FLAGS + v, 1)
        else:
            if get(w, 256) == 0:
                store_var(o, w, v, 0)
    else:
        if op != @buffer.store@ and op != @buffer.swap@ and op != @loan.end@ and (op < @buffer.fill@ or op > @buffer.move_within@) and op != @buffer.store.u64.le@ and op != @buffer.store.u64.be@:
            fail(w, 27)
    expect(s, w, 10)
    if get(w, 256) != 0 and get(w, 8) != @ret@:
        fail(w, 59)
    return 0

# Adjacent literal encoding bytes share emit_bytes; phase-1 sizing still
# precedes all phase-2 output, and emitted machine bytes stay identical.
def operation(o:mutbuf, w:mutbuf, op:u64, n:u64, a:u64, b:u64, at:u64, bt:u64, t:u64) -> u64:
    if op == @select@:
        return select_scalar(o, w, n, a, b, at, bt, t)
    if op == @buffer.len@:
        if n != 1 or at < 6 or at > 8 or t != 2:
            fail(w, 28)
        load_var(o, w, 0, a, 1)
        return 0
    if op == @buffer.swap@:
        loan_access(w, a)
        if n != 3 or t != 0 or at != 7 or bt != 2 or variable(w, get(w, ARGS + 16)) != 2:
            fail(w, 57)
        load_var(o, w, 1, b, 0)
        load_var(o, w, 2, a, 1)
        # cmp rcx, rdx; jb +2; ud2; nop. Both checks precede all memory access.
        emit8(o, w, 10379406269396105544)
        load_var(o, w, 6, get(w, ARGS + 16), 0)
        emit8(o, w, 10379406269396433224)
        load_var(o, w, 0, a, 0)
        # add rcx, rax; add rsi, rax; movzx edx, [rcx]; mov al, [rsi];
        # mov [rcx], al; mov [rsi], dl; nop. All value slots stay in memory.
        emit8(o, w, 13118921948371419464)
        emit8(o, w, 10382635531107731985)
        return 0
    load_var(o, w, 0, a, 0)
    if op == @bool.not@:
        if n != 1 or at != 5 or t != 5:
            fail(w, 31)
        emit_bytes(o, w, 32539464, 4)
        return 0
    if n != 2:
        fail(w, 32)
    immediate_shift = 0
    if (op == @int.shl.checked@ or op == @int.shr.checked@) and b < 2048:
        if byte(w, LITERAL_FLAGS + b) == 1:
            count = get(w, LITERAL_VALUES + b * 8)
            if count < integer_width(t):
                immediate_shift = count + 1
    if immediate_shift == 0:
        load_var(o, w, 1, b, 0)
    if op >= @compare.eq@ and op <= @compare.ge@:
        if (integer_type(at) != 1 and (at != 5 or (op != @compare.eq@ and op != @compare.ne@))) or at != bt or t != 5:
            fail(w, 33)
        emit_bytes(o, w, 13121864, 3)
        cond = 148
        if op == @compare.ne@:
            cond = 149
        if op == @compare.lt@:
            cond = 146
        if op == @compare.le@:
            cond = 150
        if op == @compare.gt@:
            cond = 151
        if op == @compare.ge@:
            cond = 147
        if signed_type(at) == 1:
            if op == @compare.lt@:
                cond = 156
            if op == @compare.le@:
                cond = 158
            if op == @compare.gt@:
                cond = 159
            if op == @compare.ge@:
                cond = 157
        emit(o, w, 15)
        emit(o, w, cond)
        emit_bytes(o, w, 3233157056, 4)
        return 0
    if at != bt or t != at or t == 0:
        fail(w, 34)
    if op == @bool.and@ or op == @bool.or@:
        if t != 5:
            fail(w, 35)
    else:
        if integer_type(t) != 1:
            fail(w, 35)
    encoding = 0
    encoded_bytes = 3
    if op == @int.add.wrap@:
        encoding = 13107528
    if op == @int.sub.wrap@:
        encoding = 13117768
    if op == @int.mul.wrap@:
        encoding = 3249475400
        encoded_bytes = 4
    if op == @bit.and@ or op == @bool.and@:
        encoding = 13115720
    if op == @bit.or@ or op == @bool.or@:
        encoding = 13109576
    if op == @bit.xor@:
        encoding = 13119816
    if encoding != 0:
        if t == 3:
            # A 32-bit GPR result zeroes its upper word. For u32 wrap
            # arithmetic and logic it already is the complete result.
            emit_bytes(o, w, encoding >> 8, encoded_bytes - 1)
            return 0
        emit_bytes(o, w, encoding, encoded_bytes)
    else:
        if op == @int.shl.checked@ or op == @int.shr.checked@:
            width = integer_width(t)
            if immediate_shift == 0:
                emit_bytes(o, w, 16352072, 3)
                emit(o, w, width)
                emit_bytes(o, w, 232306376639090, 6)
            else:
                emit_bytes(o, w, 0xc148, 2)
            if op == @int.shl.checked@:
                emit(o, w, 224)
            else:
                if signed_type(t) == 1:
                    emit(o, w, 248)
                else:
                    emit(o, w, 232)
            if immediate_shift != 0:
                emit(o, w, immediate_shift - 1)
        else:
            fail(w, 36)
    normalize(o, w, t)
    return 0

def define(w:mutbuf, v:u64, t:u64) -> u64:
    if v >= 2048 or t == 0 or t > 16:
        return fail(w, 37)
    if get(w, VBASE + v * 16) != 0:
        return fail(w, 38)
    put(w, VBASE + v * 16, t)
    store(w, LITERAL_FLAGS + v, 0)
    store(w, ORIGINBASE + v, 0)
    put(w, VBASE + v * 16 + 8, get(w, 88) + 1)
    if t >= 6 and t <= 9:
        put(w, CAPBASE + v * 24, v)
        put(w, CAPBASE + v * 24 + 8, 0)
        put(w, CAPBASE + v * 24 + 16, 1)
    fb = FBASE + get(w, 72) * FSTRIDE
    if get(w, 48) == 0:
        if v > get(w, fb + 40):
            put(w, fb + 40, v)
    return 0

def variable(w:mutbuf, v:u64) -> u64:
    if v >= 2048:
        return fail(w, 39)
    if get(w, VBASE + v * 16 + 8) != get(w, 88) + 1:
        return fail(w, 40)
    t = get(w, VBASE + v * 16)
    if t == 0:
        return fail(w, 40)
    if get(w, 264) == 1 and (t >= 6 and t <= 9) and get(w, CAPBASE + v * 24 + 16) == 0:
        return fail(w, 62)
    return t

def read_type(s:readbuf, w:mutbuf) -> u64:
    t = get(w, 8)
    next_token(s, w)
    if t < @u64@ or t > @unit@:
        return fail(w, 41)
    if t >= @buffer@ and t <= @chain@:
        mode = get(w, 232)
        if mode == 0 or (t == @chain@ and mode != 1):
            return fail(w, 64)
    return t - TYPE_CODE_BIAS

def check_graph(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    # Incoming graphs are immutable once discovered: later edges must match
    # exactly. Queue each first discovery, then replay only an unchecked block.
    # This keeps reverse source-order CFGs from reparsing the whole module.
    start = get(w, FBASE + get(w, 72) * FSTRIDE + 8)
    count = get(w, 96)
    cursor = get(w, 24)
    blocks = get(w, 80)
    instructions = get(w, 112)
    nodes = get(w, 248)
    relocations = get(w, 224)
    externals = get(w, 344)
    interned_count = get(w, 480)
    bid = 0
    i = 0
    while get(w, 392) < get(w, 384) and get(w, 40) == 0:
        bid = get(w, QBASE + get(w, 392) * 8)
        put(w, 392, get(w, 392) + 1)
        if bid < start or bid >= start + count or bid == start + get(w, FBASE + get(w, 72) * FSTRIDE + 264):
            return fail(w, 42)
        if get(w, BBASE + bid * BSTRIDE + 24) == 0:
            # Initial parsing has already checked global SSA uniqueness.
            # Clear only this block's definitions before replay so neither
            # variable() nor loan_live() can observe a future instruction's
            # stale capability. define() keeps its ordinary strict check.
            i = 0
            while i < interned_count:
                if get(w, VBASE + i * 16 + 8) == bid + 1:
                    put(w, VBASE + i * 16, 0)
                i = i + 1
            put(w, 0, get(w, BBASE + bid * BSTRIDE))
            put(w, 80, bid)
            put(w, 96, bid - start)
            put(w, 112, 0)
            put(w, 248, 4)
            put(w, 224, 0)
            put(w, 344, 0)
            next_token(s, w)
            parse_block(s, o, w)
    put(w, 80, blocks)
    put(w, 96, count)
    put(w, 112, instructions)
    put(w, 248, nodes)
    put(w, 224, relocations)
    put(w, 344, externals)
    put(w, 0, cursor)
    next_token(s, w)
    i = 0
    while i < count:
        if get(w, BBASE + (start + i) * BSTRIDE + 24) != 1:
            return fail(w, 43)
        i = i + 1
    return 0

def check_calls(w:mutbuf) -> u64:
    n = get(w, 64)
    step = 0
    f = 0
    target = 0
    ready = 0
    pending = 0
    while step < n:
        f = 0
        pending = 0
        while f < n:
            # First scan every row, including already marked rows: malformed
            # targets must never be hidden by caller-supplied readiness bytes.
            # Thereafter this immutable graph cannot gain an invalid target,
            # and readiness only changes from zero to one.
            if step == 0 or get(w, CSTATE + f * 8) == 0:
                ready = 1
                target = 0
                while target < 128:
                    if byte(w, CBASE + f * 128 + target) != 0:
                        if target >= n:
                            return fail(w, 55)
                        if get(w, CSTATE + target * 8) == 0:
                            ready = 0
                    target = target + 1
                if ready == 1:
                    put(w, CSTATE + f * 8, 1)
            if get(w, CSTATE + f * 8) == 0:
                pending = pending + 1
            f = f + 1
        if pending == 0:
            return 0
        step = step + 1
    f = 0
    while f < n:
        if get(w, CSTATE + f * 8) == 0:
            return fail(w, 56)
        f = f + 1
    return 0

def wrapper(o:mutbuf, w:mutbuf) -> u64:
    emit(o, w, 85)
    emit(o, w, 72)
    emit(o, w, 137)
    emit(o, w, 229)
    emit(o, w, 72)
    emit(o, w, 131)
    emit(o, w, 236)
    emit(o, w, 64)
    mem(o, w, 137, 7, 5, 18446744073709551552)
    mem(o, w, 137, 6, 5, 18446744073709551560)
    mem(o, w, 137, 2, 5, 18446744073709551568)
    mem(o, w, 137, 1, 5, 18446744073709551576)
    emit(o, w, 76)
    emit(o, w, 137)
    emit(o, w, 133)
    emit4(o, w, 18446744073709551584)
    emit(o, w, 76)
    emit(o, w, 137)
    emit(o, w, 141)
    emit4(o, w, 18446744073709551592)
    mem(o, w, 141, 7, 5, 18446744073709551552)
    mem(o, w, 141, 6, 5, 18446744073709551608)
    emit(o, w, 232)
    relocation(o, w, 1, 0)
    mem(o, w, 139, 0, 5, 18446744073709551608)
    emit(o, w, 201)
    emit(o, w, 195)
    return 0

def function_start(o:mutbuf, w:mutbuf) -> u64:
    if get(w, 48) == 0:
        return 0
    fb = FBASE + get(w, 72) * FSTRIDE
    put(w, fb, get(w, 56))
    emit_bytes(o, w, 0xe5894855, 4)
    remain = frame(w)
    amount = 0
    while remain > 0:
        amount = remain
        if amount > 4096:
            amount = 4096
        emit_bytes(o, w, 0xec8148, 3)
        emit4(o, w, amount)
        emit_bytes(o, w, 0x24048b48, 4)
        remain = remain - amount
    mem(o, w, 137, 6, 5, 18446744073709551608)
    i = 0
    t = 0
    while i < get(w, fb + 24):
        t = get(w, fb + 48 + i * 8)
        mem(o, w, 139, 0, 7, i * 16)
        store_var(o, w, i, 0)
        if t >= 6 and t <= 9:
            mem(o, w, 139, 0, 7, i * 16 + 8)
            store_var(o, w, i, 1)
        i = i + 1
    if get(w, fb + 264) != 0:
        emit(o, w, 233)
        relocation(o, w, 2, get(w, fb + 8) + get(w, fb + 264))
    return 0

def frame(w:mutbuf) -> u64:
    return (get(w, FBASE + get(w, 72) * FSTRIDE + 40) + 2) * 16 + 576

def copy_argument(o:mutbuf, w:mutbuf, v:u64, i:u64, t:u64) -> u64:
    load_var(o, w, 0, v, 0)
    mem(o, w, 137, 0, 5, 0 - frame(w) + i * 16)
    if t >= 6 and t <= 9:
        load_var(o, w, 0, v, 1)
        mem(o, w, 137, 0, 5, 0 - frame(w) + i * 16 + 8)
    return 0

def load_var(o:mutbuf, w:mutbuf, reg:u64, v:u64, word:u64) -> u64:
    if reg == 0 and v < 2048 and word < 2:
        if get(w, RAX_VALUE) == v * 2 + word + 1 and get(w, RAX_POSITION) == get(w, 56):
            # The preceding MOV to this SSA slot left RAX unchanged. Exact
            # emission-position equality excludes intervening clobbers.
            return 0
    if word == 0 and v < 2048:
        if byte(w, LITERAL_FLAGS + v) == 1:
            # MOV r64, imm64 preserves flags, like the replaced MOV from the
            # SSA stack slot. The internal callers use registers 0..7 only.
            emit_bytes(o, w, 0xb848 + reg * 256, 2)
            emit8(o, w, get(w, LITERAL_VALUES + v * 8))
            return 0
    return mem(o, w, 139, reg, 5, 0 - 32 - v * 16 + word * 8)

def store_var(o:mutbuf, w:mutbuf, v:u64, word:u64) -> u64:
    mem(o, w, 137, 0, 5, 0 - 32 - v * 16 + word * 8)
    put(w, RAX_VALUE, v * 2 + word + 1)
    put(w, RAX_POSITION, get(w, 56))
    return 0

def normalize(o:mutbuf, w:mutbuf, t:u64) -> u64:
    if t == 14:
        emit_bytes(o, w, 3233681224, 4)
    if t == 15:
        emit_bytes(o, w, 3233746760, 4)
    if t == 13:
        emit_bytes(o, w, 12608328, 3)
    if t == 16:
        emit_bytes(o, w, 49201, 2)
    if t == 4:
        emit_bytes(o, w, 0x2548, 2)
        emit4(o, w, 255)
    if t == 10:
        emit_bytes(o, w, 0x2548, 2)
        emit4(o, w, 65535)
    if t == 3:
        emit_bytes(o, w, 0xc089, 2)
    if t == 5:
        emit_bytes(o, w, 0x01e08348, 4)
    return 0

def mem(o:mutbuf, w:mutbuf, opcode:u64, reg:u64, base:u64, disp:u64) -> u64:
    emit(o, w, 72)
    emit(o, w, opcode)
    emit(o, w, 128 + reg * 8 + base)
    emit4(o, w, disp)
    return 0

def relocation(o:mutbuf, w:mutbuf, kind:u64, target:u64) -> u64:
    n = get(w, 224)
    if n >= MAX_RELOCATIONS:
        return fail(w, 44)
    if get(w, 48) == 2:
        put(w, FIXBASE + n * 24, get(w, 56))
        put(w, FIXBASE + n * 24 + 8, kind)
        put(w, FIXBASE + n * 24 + 16, target)
    put(w, 224, n + 1)
    emit4(o, w, 0)
    return 0

def fix_all(o:mutbuf, w:mutbuf) -> u64:
    i = 0
    at = 0
    kind = 0
    target = 0
    pos = 0
    while i < get(w, 224):
        at = get(w, FIXBASE + i * 24)
        kind = get(w, FIXBASE + i * 24 + 8)
        target = get(w, FIXBASE + i * 24 + 16)
        if kind != 3:
            if kind == 4:
                pos = get(w, 368)
            else:
                if kind == 1:
                    pos = get(w, FBASE + target * FSTRIDE)
                else:
                    pos = get(w, BBASE + target * BSTRIDE)
            write4(o, at, pos - at - 4)
        i = i + 1
    return 0

def emit8(o:mutbuf, w:mutbuf, x:u64) -> u64:
    return emit_bytes(o, w, x, 8)

def emit4(o:mutbuf, w:mutbuf, x:u64) -> u64:
    return emit_bytes(o, w, x, 4)

def emit(o:mutbuf, w:mutbuf, x:u64) -> u64:
    phase = get(w, 48)
    if phase > 0:
        pos = get(w, 56)
        if phase == 2:
            store(o, pos, x)
        put(w, 56, pos + 1)
    return 0

def write4(o:mutbuf, at:u64, x:u64) -> u64:
    i = 0
    while i < 4:
        store(o, at + i, x & 255)
        x = x >> 8
        i = i + 1
    return 0

def expect(s:readbuf, w:mutbuf, kind:u64) -> u64:
    if kind == 256 or kind == 260:
        return read_value_name(s, w, kind)
    if kind == 258:
        return read_block_name(s, w, 0)
    value = get(w, 16)
    if get(w, 8) != kind:
        fail(w, 45)
    if get(w, 40) == 0:
        next_token(s, w)
    return value

def adjacent(w:mutbuf) -> u64:
    if get(w, 24) != get(w, 120):
        fail(w, 55)
    return 0

def separated(w:mutbuf) -> u64:
    if get(w, 24) <= get(w, 120):
        fail(w, 56)
    return 0

def next_token(s:readbuf, w:mutbuf) -> u64:
    pos = get(w, 0)
    put(w, 120, pos)
    n = length(s)
    c = 0
    begin = 0
    quoted = 0
    kind = 0
    val = 0
    while pos < n and byte(s, pos) == 32:
        pos = pos + 1
    put(w, 16, 0)
    put(w, 32, 0)
    put(w, 24, pos)
    if pos == n:
        put(w, 8, 0)
        put(w, 0, pos)
        return 0
    c = byte(s, pos)
    if c == 10 or c == 40 or c == 41 or c == 44 or c == 58 or c == 61 or c == 123 or c == 125 or c == 45 or c == 62 or c == 91 or c == 93:
        put(w, 8, c)
        put(w, 0, pos + 1)
        return 0
    if c == 95:
        if pos + 1 == n or is_word(byte(s, pos + 1)) == 0:
            put(w, 8, 95)
            put(w, 0, pos + 1)
            return 0
    if c == 34:
        quoted = 1
        put(w, 32, 1)
        pos = pos + 1
    begin = pos
    if quoted == 0 and c >= 48 and c <= 57:
        val = decimal(s, w, pos)
        put(w, 8, 259)
        put(w, 16, val)
        return 0
    while pos < n and is_word(byte(s, pos)) == 1:
        pos = pos + 1
    if begin == pos:
        return fail(w, 46)
    put(w, 0, pos)
    if quoted == 1:
        if pos >= n or byte(s, pos) != 34:
            return fail(w, 47)
        put(w, 0, pos + 1)
    # The whole word and closing quote were checked above. Numeric SSA,
    # function and block spellings cannot be keywords; source_program checks
    # that table invariant before authoring. Identifier admission stays in
    # identifier(), including its length, suffix and reserved-name checks.
    if pos - begin >= 2:
        c = byte(s, begin)
        val = byte(s, begin + 1)
        if (c == 118 or c == 102 or c == 98) and val >= 48 and val <= 57:
            kind = 261
    if kind == 0:
        kind = keyword(s, begin, pos - begin)
    if kind == 0:
        kind = 261
    if quoted == 1:
        if kind != @value@ and kind != @mode@ and kind != @wrap@ and kind != @checked@ and kind != @function@:
            kind = 261
    else:
        if kind == @value@ or kind == @mode@ or kind == @wrap@ or kind == @checked@ or kind == @function@:
            kind = 261
    put(w, 8, kind)
    return 0

def decimal(s:readbuf, w:mutbuf, pos:u64) -> u64:
    n = length(s)
    value = 0
    count = 0
    c = 0
    first = 0
    while pos < n and byte(s, pos) >= 48 and byte(s, pos) <= 57:
        c = byte(s, pos) - 48
        if count == 0:
            first = c
        if value > 1844674407370955161 or (value == 1844674407370955161 and c > 5):
            fail(w, 52)
        value = value * 10 + c
        pos = pos + 1
        count = count + 1
    if count == 0 or (count > 1 and first == 0):
        fail(w, 53)
    put(w, 0, pos)
    return value

def is_word(c:u64) -> u64:
    # Exact ASCII membership, with both shifts bounded before execution.
    # This also preserves the old refusal for every non-ASCII u64 value.
    if c < 64:
        return (288054454291267584 >> c) & 1
    if c < 128:
        return (576460745995190270 >> (c - 64)) & 1
    return 0

KEYWORD_FUNCTION

def match(s:readbuf, begin:u64, size:u64, expected:u64, a:u64, b:u64, c:u64, d:u64) -> u64:
    if size != expected:
        return 0
    i = 0
    word = 0
    shift = 0
    while i < size:
        word = a
        shift = i
        if i >= 8:
            word = b
            shift = i - 8
        if i >= 16:
            word = c
            shift = i - 16
        if i >= 24:
            word = d
            shift = i - 24
        if byte(s, begin + i) != ((word >> (shift * 8)) & 255):
            return 0
        i = i + 1
    return 1

def fail(w:mutbuf, code:u64) -> u64:
    if get(w, 40) == 0:
        put(w, 40, code)
        put(w, 104, get(w, 24))
    return 0

def put(w:mutbuf, at:u64, value:u64) -> u64:
    # A complete private word uses the ordinary v9 operation. Subtraction is
    # wrapping scalar arithmetic; the offset comparison makes its result
    # relevant only inside the buffer. An overflowing offset cannot enter
    # this path. The short path retains every original prefix write
    # before the first byte-store trap; a v9 atomic bounds refusal would not.
    size = length(w)
    if at <= size and 8 <= size - at:
        store_word(w, at, value)
        return 0
    i = 0
    while i < 8:
        store(w, at + i, value & 255)
        value = value >> 8
        i = i + 1
    return 0

def get(w:mutbuf, at:u64) -> u64:
    return load_word(w, at)

def state_put32(w:mutbuf, at:u64, value:u64) -> u64:
    store(w, at, value & 255)
    store(w, at + 1, (value >> 8) & 255)
    store(w, at + 2, (value >> 16) & 255)
    store(w, at + 3, (value >> 24) & 255)
    return 0

def state_get32(w:mutbuf, at:u64) -> u64:
    value = byte(w, at)
    value = value | (byte(w, at + 1) << 8)
    value = value | (byte(w, at + 2) << 16)
    value = value | (byte(w, at + 3) << 24)
    return value

def elf_begin(o:mutbuf, w:mutbuf) -> u64:
    emit8(o, w, 282584257676671)
    emit8(o, w, 0)
    emit8(o, w, 4299030529)
    emit8(o, w, 0)
    emit8(o, w, 0)
    emit8(o, w, 0)
    emit8(o, w, 274877906944)
    emit8(o, w, 1125925680840704)
    return 0

def elf_finish(o:mutbuf, w:mutbuf) -> u64:
    if get(w, 48) == 0:
        return 0
    if get(w, 344) != 0:
        return owned_elf_finish(o, w)
    text = get(w, 56) - 64
    align8(o, w)
    symbols = get(w, 56)
    emit8(o, w, 0)
    emit8(o, w, 0)
    emit8(o, w, 0)
    emit8(o, w, 281487861612544)
    emit8(o, w, 0)
    emit8(o, w, 0)
    emit8(o, w, 281552286121985)
    emit8(o, w, 0)
    emit8(o, w, get(w, 240) - 64)
    strings = get(w, 56)
    emit4(o, w, 3171840)
    names = get(w, 56)
    emit8(o, w, 3314777386191695360)
    emit8(o, w, 3314757496449366387)
    emit8(o, w, 3314757496449692787)
    emit8(o, w, 7089075323386685555)
    emit8(o, w, 5129148576381677056)
    emit8(o, w, 7738135737529095502)
    emit(o, w, 0)
    align8(o, w)
    headers = get(w, 56)
    if get(w, 48) == 2:
        put(o, 40, headers)
    elf_section(o, w, 0, 0, 0, 0, 0, 0, 0)
    elf_section(o, w, 4294967297, 6, 64, text, 0, 16, 0)
    elf_section(o, w, 8589934599, 0, symbols, 72, 8589934595, 8, 24)
    elf_section(o, w, 12884901903, 0, strings, 4, 0, 1, 0)
    elf_section(o, w, 12884901911, 0, names, 49, 0, 1, 0)
    elf_section(o, w, 4294967329, 0, names + 49, 0, 0, 1, 0)
    return 0

def align8(o:mutbuf, w:mutbuf) -> u64:
    while (get(w, 56) & 7) != 0:
        emit(o, w, 0)
    return 0

def elf_section(o:mutbuf, w:mutbuf, kind:u64, flags:u64, offset:u64, size:u64, links:u64, alignment:u64, item_size:u64) -> u64:
    emit8(o, w, kind)
    emit8(o, w, flags)
    emit8(o, w, 0)
    emit8(o, w, offset)
    emit8(o, w, size)
    emit8(o, w, links)
    emit8(o, w, alignment)
    emit8(o, w, item_size)
    return 0

def account_nodes(w:mutbuf, amount:u64) -> u64:
    nodes = get(w, 248) + amount
    put(w, 248, nodes)
    if nodes > MAX_CORE_NODES:
        return fail(w, 58)
    return 0

def emit_bytes(o:mutbuf, w:mutbuf, x:u64, remaining:u64) -> u64:
    if remaining == 0:
        return 0
    phase = get(w, 48)
    if phase == 0:
        return 0
    pos = get(w, 56)
    if phase == 1 or (pos <= length(o) and remaining <= length(o) - pos):
        if phase == 2:
            i = 0
            while i < remaining:
                store(o, pos + i, x & 255)
                x = x >> 8
                i = i + 1
        put(w, 56, pos + remaining)
        return 0
    # Real short-capacity calls retain the exact per-byte prefix writes and
    # counter updates before the original buffer.store trap. No trap is hidden.
    emit(o, w, x & 255)
    return emit_bytes(o, w, x >> 8, remaining - 1)
# Kept in a separate HIA function so the per-function SSA ceiling stays 2047.
# Appending this helper preserves all existing compiler function identities.
def checked_integer(o:mutbuf, w:mutbuf, op:u64, n:u64, a:u64, b:u64, at:u64, bt:u64, t:u64) -> u64:
    if signed_type(at) == 1:
        return signed_integer(o, w, op, n, a, b, at, bt, t)
    load_var(o, w, 0, a, 0)
    if op == @bit.not@:
        if n != 1 or at < 1 or (at > 4 and at != 10) or t != at:
            fail(w, 31)
        # NOT is a full machine word operation; restore the declared width.
        emit_bytes(o, w, 0xd0f748, 3)
        normalize(o, w, t)
        return 0
    if op == @int.neg.checked@:
        if n != 1 or at < 1 or (at > 4 and at != 10) or t != at:
            fail(w, 31)
        # The only representable unsigned negation is zero. Test before any
        # later operation, preserving all earlier observable stores.
        emit_bytes(o, w, 3112727966942536, 7)
        return 0
    if n != 2 or at != bt or t != at or t == 0 or (t > 4 and t != 10):
        fail(w, 34)
    load_var(o, w, 1, b, 0)
    if op == @int.div.checked@ or op == @int.rem.checked@:
        # test rcx,rcx; jne +2; ud2; xor edx,edx; div rcx. Clearing the
        # dividend's upper half avoids machine overflow for every u64 input.
        emit_bytes(o, w, 3112727984309576, 7)
        emit_bytes(o, w, 1039235863089, 5)
        if op == @int.rem.checked@:
            emit_bytes(o, w, 13666632, 3)
        return 0
    if op == @int.mul.checked@:
        # Unsigned MUL sets CF iff the high half is nonzero. IMUL's signed
        # overflow flag would reject legal high-bit operands such as MAX*1.
        emit_bytes(o, w, 3112727952357192, 7)
    else:
        if op != @int.add.checked@ and op != @int.sub.checked@:
            return fail(w, 36)
        # Operands are zero extended. Preserve CF until the first branch:
        # add/sub rax, rcx; jnc +2; ud2. This checks 64-bit carry/borrow.
        emit(o, w, 72)
        if op == @int.add.checked@:
            emit(o, w, 1)
        else:
            emit(o, w, 41)
        emit_bytes(o, w, 0x0b0f0273c8, 5)
    if (op == @int.add.checked@ or op == @int.mul.checked@) and (t == 3 or t == 4 or t == 10):
        # A narrow result can overflow without a 64-bit carry. Save the full
        # result, normalize rax, then require that no high bits were lost.
        emit_bytes(o, w, 0xc18948, 3)
        normalize(o, w, t)
        emit_bytes(o, w, 0x0b0f0274c83948, 7)
    normalize(o, w, t)
    return 0


def select_scalar(o:mutbuf, w:mutbuf, n:u64, a:u64, b:u64, at:u64, bt:u64, t:u64) -> u64:
    if n != 3 or at != 5 or scalar_type(bt) != 1 or t != bt or variable(w, get(w, ARGS + 16)) != bt:
        fail(w, 60)
    # Core select(cond, true_value, false_value). Full-width moves preserve
    # the already-normalized scalar slots, including u64/usize high bits.
    load_var(o, w, 2, a, 0)
    load_var(o, w, 1, b, 0)
    load_var(o, w, 0, get(w, ARGS + 16), 0)
    # test rdx, rdx; cmovne rax, rcx
    emit_bytes(o, w, 0xc1450f48d28548, 7)
    return 0

# These HIA helpers emit complete machine instructions, never host/library calls.
def bulk_range_guard(o:mutbuf, w:mutbuf, buffer:u64, offset:u64, size:u64) -> u64:
    load_var(o, w, 0, buffer, 1)
    load_var(o, w, 1, offset, 0)
    # cmp rcx,rax; jbe +2; ud2; sub rax,rcx. Offset is checked first.
    emit_bytes(o, w, 3112728000543048, 7)
    emit_bytes(o, w, 13117768, 3)
    load_var(o, w, 1, size, 0)
    # Compare against extent-offset instead of overflowing offset+count.
    emit_bytes(o, w, 3112728000543048, 7)
    return 0

def bulk_buffer(o:mutbuf, w:mutbuf, op:u64, n:u64, a:u64, b:u64, at:u64, bt:u64, t:u64) -> u64:
    loan_access(w, a)
    if at != 7 or t != 0:
        return fail(w, 61)
    c = get(w, ARGS + 16)
    d = get(w, ARGS + 24)
    e = get(w, ARGS + 32)
    if op == @buffer.fill@:
        if n != 2 or bt != 4:
            return fail(w, 61)
        load_var(o, w, 1, a, 1)
        load_var(o, w, 0, b, 0)
        load_var(o, w, 7, a, 0)
        # cld; rep stosb. Zero count performs no access.
        emit_bytes(o, w, 11203580, 3)
        return 0
    if op == @buffer.fill_range@:
        if n != 4 or bt != 2 or variable(w, c) != 2 or variable(w, d) != 4:
            return fail(w, 61)
        bulk_range_guard(o, w, a, b, c)
    else:
        if op == @buffer.move_within@:
            if n != 4 or bt != 2 or variable(w, c) != 2 or variable(w, d) != 2:
                return fail(w, 61)
            bulk_range_guard(o, w, a, b, d)
            bulk_range_guard(o, w, a, c, d)
        else:
            # Local children retain their roots; copy requires disjoint roots
            # as well as active, unsuspended source/destination capabilities.
            if bt != 6:
                return fail(w, 61)
            loan_access(w, b)
            if get(w, 264) == 1 and get(w, CAPBASE + a * 24) == get(w, CAPBASE + b * 24):
                return fail(w, 62)
            if op == @buffer.copy@:
                if n != 3 or variable(w, c) != 2:
                    return fail(w, 61)
                load_var(o, w, 1, c, 0)
                load_var(o, w, 0, a, 1)
                emit_bytes(o, w, 3112728000543048, 7)
                load_var(o, w, 0, b, 1)
                emit_bytes(o, w, 3112728000543048, 7)
            else:
                if op != @buffer.copy_range@ or n != 5 or variable(w, c) != 2 or variable(w, d) != 2 or variable(w, e) != 2:
                    return fail(w, 61)
                bulk_range_guard(o, w, a, c, e)
                bulk_range_guard(o, w, b, d, e)
    # Validate even empty ranges, then skip derived pointers when count is zero.
    emit_bytes(o, w, 567200548168, 5)
    done = get(w, 56)
    emit4(o, w, 0)
    load_var(o, w, 7, a, 0)
    if op == @buffer.fill_range@:
        load_var(o, w, 0, b, 0)
        emit_bytes(o, w, 13041992, 3)
        load_var(o, w, 0, d, 0)
        emit_bytes(o, w, 11203580, 3)
    else:
        if op == @buffer.move_within@:
            load_var(o, w, 6, a, 0)
            load_var(o, w, 0, b, 0)
            emit_bytes(o, w, 13041992, 3)
            load_var(o, w, 0, c, 0)
            emit_bytes(o, w, 12976456, 3)
            # Backward copy handles overlap and clears DF on return. The
            # forward path also explicitly clears DF. All registers volatile.
            emit_bytes(o, w, 70715390280, 5)
            emit_bytes(o, w, 1095476481352, 5)
            emit_bytes(o, w, 1095459179848, 5)
            emit_bytes(o, w, 17580931357438440445, 8)
            emit(o, w, 164)
        else:
            load_var(o, w, 6, b, 0)
            if op == @buffer.copy_range@:
                load_var(o, w, 0, c, 0)
                emit_bytes(o, w, 13041992, 3)
                load_var(o, w, 0, d, 0)
                emit_bytes(o, w, 12976456, 3)
            emit_bytes(o, w, 10810364, 3)
    if get(w, 48) == 2:
        write4(o, done, get(w, 56) - done - 4)
    return 0

# Keep dispatch outside the pre-existing operation function's SSA budget.
def operation_dispatch(o:mutbuf, w:mutbuf, op:u64, n:u64, a:u64, b:u64, at:u64, bt:u64, t:u64) -> u64:
    if op == @buffer.load@ or op == @buffer.store@ or (op >= @buffer.load.u64.le@ and op <= @buffer.store.u64.be@):
        return word_memory(o, w, op, n, a, b, at, bt, t)
    if op >= @buffer.fill@ and op <= @buffer.move_within@:
        return bulk_buffer(o, w, op, n, a, b, at, bt, t)
    return operation(o, w, op, n, a, b, at, bt, t)

def loan_live(w:mutbuf, v:u64) -> u64:
    if get(w, VBASE + v * 16 + 8) == get(w, 88) + 1 and resource_type(get(w, VBASE + v * 16)) == 1 and get(w, CAPBASE + v * 24 + 16) == 1:
        return 1
    return 0

def loan_access(w:mutbuf, v:u64) -> u64:
    if get(w, 264) == 0 or get(w, 280) == 0:
        return 0
    interned_count = get(w, 480)
    i = 0
    # Every live SSA identity was interned by read_value_name(). Slots
    # outside this current-function count retain type zero after table reset
    # and cannot satisfy loan_live(), including with dirty initial workspace.
    while i < interned_count:
        if loan_live(w, i) == 1 and get(w, CAPBASE + i * 24 + 8) == v + 1:
            return fail(w, 62)
        i = i + 1
    return 0

def loan_ancestor(w:mutbuf, candidate:u64, source:u64) -> u64:
    cursor = source + 1
    depth = 0
    while cursor != 0 and depth < 2048:
        if cursor == candidate + 1:
            return 1
        cursor = get(w, CAPBASE + (cursor - 1) * 24 + 8)
        depth = depth + 1
    if cursor != 0:
        fail(w, 62)
    return 0

def loan_operation(w:mutbuf, op:u64, n:u64, a:u64, at:u64, t:u64) -> u64:
    if n != 1 or at < 6 or at > 8:
        return fail(w, 62)
    if op == @loan.end@:
        if t != 0 or at > 7:
            return fail(w, 62)
        if get(w, 264) == 1:
            if get(w, CAPBASE + a * 24 + 8) == 0:
                return fail(w, 62)
            loan_access(w, a)
            put(w, CAPBASE + a * 24 + 16, 0)
            put(w, 280, get(w, 280) - 1)
        return 0
    if op == @borrow.read@:
        if t != 6:
            return fail(w, 62)
    else:
        if op != @borrow.mut@ or (at != 7 and at != 8) or t != 7:
            return fail(w, 62)
    return loan_borrow(w, a, t)

def loan_produce(w:mutbuf, v:u64, a:u64) -> u64:
    store(w, ORIGINBASE + v, byte(w, ORIGINBASE + a))
    put(w, CAPBASE + v * 24, get(w, CAPBASE + a * 24))
    put(w, CAPBASE + v * 24 + 8, a + 1)
    put(w, 280, get(w, 280) + 1)
    return 0

def loan_borrow(w:mutbuf, a:u64, t:u64) -> u64:
    if get(w, 264) == 0 or get(w, 280) == 0:
        return 0
    interned_count = get(w, 480)
    i = 0
    root = get(w, CAPBASE + a * 24)
    # Every live SSA identity was interned by read_value_name(). Slots
    # outside this current-function count retain type zero after table reset
    # and cannot satisfy loan_live(), including with dirty initial workspace.
    while i < interned_count:
        if loan_live(w, i) == 1 and get(w, CAPBASE + i * 24) == root:
            if loan_ancestor(w, i, a) == 0:
                if t == 7 or get(w, VBASE + i * 16) == 7:
                    return fail(w, 62)
        i = i + 1
    return 0

def loan_finish(w:mutbuf) -> u64:
    if get(w, 264) == 1 and (get(w, 280) != 0 or get(w, 352) != 0):
        return fail(w, 62)
    return 0

def loan_call(w:mutbuf, n:u64) -> u64:
    if get(w, 264) == 0:
        return 0
    i = 0
    j = 0
    v = 0
    other = 0
    while i < n:
        v = get(w, ARGS + i * 8)
        if resource_type(variable(w, v)) == 1:
            if owner_type(variable(w, v)) == 1:
                owner_free(w, v)
            else:
                loan_access(w, v)
            j = 0
            while j < i:
                other = get(w, ARGS + j * 8)
                if resource_type(variable(w, other)) == 1 and get(w, CAPBASE + v * 24) == get(w, CAPBASE + other * 24):
                    if variable(w, v) >= 7 or variable(w, other) >= 7:
                        return fail(w, 62)
                j = j + 1
        i = i + 1
    return 0

def loan_incoming(w:mutbuf, bb:u64, count:u64, block:u64) -> u64:
    if get(w, 432) == 1:
        put(w, 264, 0)
        return 0
    put(w, 280, 0)
    put(w, 352, 0)
    i = 0
    v = 0
    packed = 0
    root = 0
    parent = 0
    origin = 0
    if block == get(w, FBASE + get(w, 72) * FSTRIDE + 264):
        while i < 16:
            packed = 0
            if i < count and resource_type(get(w, bb + 40 + i * 16)) == 1:
                packed = i | (i << 4)
            store(w, bb + 304 + i, packed)
            origin = 0
            if i < count and (get(w, bb + 40 + i * 16) == 6 or get(w, bb + 40 + i * 16) == 7):
                origin = i + 1
            store(w, BLOCKORIGIN + get(w, 88) * 16 + i, origin)
            i = i + 1
        store(w, KBASE + get(w, 88), 1)
    put(w, 264, byte(w, KBASE + get(w, 88)))
    if get(w, 264) == 0:
        if get(w, 48) != 0:
            return fail(w, 62)
        return 0
    put(w, 272, get(w, 272) + 1)
    put(w, bb + 24, 1)
    i = 0
    while i < count:
        v = get(w, bb + 32 + i * 16)
        store(w, ORIGINBASE + v, byte(w, BLOCKORIGIN + get(w, 88) * 16 + i))
        if resource_type(get(w, bb + 40 + i * 16)) == 1:
            packed = byte(w, bb + 304 + i)
            root = packed & 15
            parent = packed >> 4
            if root >= count or parent >= count:
                return fail(w, 62)
            if resource_type(get(w, bb + 40 + root * 16)) == 0 or resource_type(get(w, bb + 40 + parent * 16)) == 0:
                return fail(w, 62)
            if owner_type(get(w, bb + 40 + i * 16)) == 1:
                if root != i or parent != i:
                    return fail(w, 62)
                put(w, 352, get(w, 352) + 1)
            put(w, CAPBASE + v * 24, get(w, bb + 32 + root * 16))
            if root == i and parent == i:
                put(w, CAPBASE + v * 24 + 8, 0)
            else:
                if parent == i:
                    return fail(w, 62)
                put(w, CAPBASE + v * 24 + 8, get(w, bb + 32 + parent * 16) + 1)
                put(w, 280, get(w, 280) + 1)
        i = i + 1
    return 0

def loan_argument(w:mutbuf, n:u64, v:u64) -> u64:
    i = 0
    while i < n:
        if get(w, ARGS + i * 8) == v:
            return i
        i = i + 1
    fail(w, 62)
    return 16

def loan_transfer(w:mutbuf, bid:u64, n:u64) -> u64:
    if get(w, 264) == 0:
        return 0
    interned_count = get(w, 480)
    i = 0
    v = 0
    root = 0
    parent = 0
    packed = 0
    origin = 0
    while i < interned_count and (get(w, 280) != 0 or get(w, 352) != 0):
        if loan_live(w, i) == 1 and (get(w, CAPBASE + i * 24 + 8) != 0 or owner_type(get(w, VBASE + i * 16)) == 1):
            loan_argument(w, n, i)
        i = i + 1
    i = 0
    while i < 16:
        packed = 0
        if i < n:
            v = get(w, ARGS + i * 8)
            if resource_type(variable(w, v)) == 1:
                root = loan_argument(w, n, get(w, CAPBASE + v * 24))
                parent = get(w, CAPBASE + v * 24 + 8)
                if parent == 0:
                    parent = i
                else:
                    parent = loan_argument(w, n, parent - 1)
                packed = root | (parent << 4)
        store(w, CAPTMP + i, packed)
        i = i + 1
    i = 0
    while i < 16:
        packed = byte(w, CAPTMP + i)
        origin = 0
        if i < n:
            origin = byte(w, ORIGINBASE + get(w, ARGS + i * 8))
        if byte(w, KBASE + bid) == 1:
            if origin != byte(w, BLOCKORIGIN + bid * 16 + i):
                return fail(w, 62)
            if packed != byte(w, BBASE + bid * BSTRIDE + 304 + i):
                return fail(w, 62)
        else:
            store(w, BBASE + bid * BSTRIDE + 304 + i, packed)
            store(w, BLOCKORIGIN + bid * 16 + i, origin)
        i = i + 1
    if byte(w, KBASE + bid) == 0:
        if get(w, 384) >= 256:
            return fail(w, 62)
        put(w, QBASE + get(w, 384) * 8, bid)
        put(w, 384, get(w, 384) + 1)
    store(w, KBASE + bid, 1)
    return 0

def owner_free(w:mutbuf, v:u64) -> u64:
    if owner_type(variable(w, v)) == 0:
        return fail(w, 62)
    if get(w, 264) == 0:
        return 0
    interned_count = get(w, 480)
    i = 0
    while i < interned_count:
        if i != v and loan_live(w, i) == 1 and get(w, CAPBASE + i * 24) == v:
            return fail(w, 62)
        i = i + 1
    return 0

def owner_produce(w:mutbuf, v:u64) -> u64:
    if owner_type(variable(w, v)) == 0:
        return fail(w, 62)
    put(w, CAPBASE + v * 24, v)
    put(w, CAPBASE + v * 24 + 8, 0)
    put(w, CAPBASE + v * 24 + 16, 1)
    put(w, 352, get(w, 352) + 1)
    return 0

def owner_consume(w:mutbuf, v:u64) -> u64:
    if get(w, 264) == 0:
        return 0
    if owner_type(variable(w, v)) == 0 or get(w, 352) == 0:
        return fail(w, 62)
    put(w, CAPBASE + v * 24 + 16, 0)
    put(w, 352, get(w, 352) - 1)
    return 0

def owner_call_consume(w:mutbuf, n:u64) -> u64:
    if get(w, 264) == 0:
        return 0
    i = 0
    v = 0
    while i < n:
        v = get(w, ARGS + i * 8)
        if owner_type(variable(w, v)) == 1:
            owner_consume(w, v)
        i = i + 1
    return 0

# Scalar codes are not an ordered prefix once u16 is admitted. Resource
# predicates stay closed so scalar words never acquire owner/loan state.
def resource_type(t:u64) -> u64:
    if t >= 6 and t <= 9:
        return 1
    return 0

def owner_type(t:u64) -> u64:
    if t == 8 or t == 9:
        return 1
    return 0

'''
SOURCE += OWNED_ELF_SOURCE
SOURCE += CHAIN_ELF_SOURCE
SOURCE += r'''

def cast_integer(o:mutbuf, w:mutbuf, t:u64, checked:u64, at:u64) -> u64:
    if checked == 1:
        if signed_type(at) != signed_type(t):
            # Reject a negative mathematical source or an unsigned source
            # beyond signed64 before a sign-changing cast can preserve bits.
            emit_bytes(o, w, 3112728050828616, 7)
        # Scalar slots are canonically sign/zero extended. Keep the full source in
        # rcx, normalize the result, then require equality before later effects.
        # The preceding sign guard prevents same-bit sign-changing false matches.
        emit_bytes(o, w, 12683592, 3)
        normalize(o, w, t)
        # cmp rax,rcx; je +2; ud2
        emit_bytes(o, w, 3112727967447368, 7)
        return 0
    normalize(o, w, t)
    return 0
'''
SOURCE += effect_source(W)
SOURCE += MULTI_RESULT_SOURCE
SOURCE += SIGNED_SOURCE
SOURCE += TRAP_SOURCE
SOURCE += RETURNED_LOAN_SOURCE
SOURCE += CLI_SOURCE
SOURCE += r'''

def guard_failure(condition:bool, w:mutbuf, code:u64) -> u64:
    if condition:
        fail(w, code)
    return 0
'''
SOURCE += NAMES_SOURCE
SOURCE += EXPORTS_SOURCE
SOURCE += WORD_MEMORY_SOURCE

# Independent v8 module-object authors have not changed their admitted
# grammar. They explicitly select these existing HIA byte helpers so their
# generated sources keep the same bytes. The compiler itself uses SOURCE's
# v9 helpers; this template is never selected by successor execution.
BYTE_WORD_IO_SOURCE = r'''
def put(w:mutbuf, at:u64, value:u64) -> u64:
    store(w, at, value & 255)
    store(w, at + 1, (value >> 8) & 255)
    store(w, at + 2, (value >> 16) & 255)
    store(w, at + 3, (value >> 24) & 255)
    store(w, at + 4, (value >> 32) & 255)
    store(w, at + 5, (value >> 40) & 255)
    store(w, at + 6, (value >> 48) & 255)
    store(w, at + 7, (value >> 56) & 255)
    return 0

def get(w:mutbuf, at:u64) -> u64:
    value = byte(w, at)
    value = value | (byte(w, at + 1) << 8)
    value = value | (byte(w, at + 2) << 16)
    value = value | (byte(w, at + 3) << 24)
    value = value | (byte(w, at + 4) << 32)
    value = value | (byte(w, at + 5) << 40)
    value = value | (byte(w, at + 6) << 48)
    value = value | (byte(w, at + 7) << 56)
    return value
'''


def source_program(*, byte_word_io=False):
    if type(byte_word_io) is not bool:
        raise ValueError('byte-word authoring selection must be explicit bool')
    # The scanner shortcut excludes only these exact first two ASCII bytes.
    # Fail authoring if future keywords would make that exclusion unsound.
    for word in W:
        if len(word) >= 2 and word[0] in 'vfb' and '0' <= word[1] <= '9':
            raise ValueError('numeric identifier prefix conflicts with keyword: ' + word)
    text = SOURCE.replace('KEYWORD_FUNCTION', keyword_source(W))
    if byte_word_io:
        for node in ast.parse(BYTE_WORD_IO_SOURCE).body:
            replacement = ast.get_source_segment(BYTE_WORD_IO_SOURCE, node) + '\n\n'
            text, count = re.subn(rf'(?ms)^def {node.name}\(.*?(?=^def |\Z)',
                                 lambda _: replacement, text, count=1)
            if count != 1:
                raise ValueError('missing private word authoring helper: ' + node.name)
    for k,v in W.items(): text = text.replace('@'+k+'@', str(v))
    for key in ['FBASE','FSTRIDE','BBASE','BSTRIDE','VBASE','ARGS','FIXBASE','CBASE','CSTATE','CAPBASE','KBASE','CAPTMP','QBASE','ORIGINBASE','BLOCKORIGIN',
                'MAX_INSTRUCTIONS', 'MAX_CORE_NODES', 'MAX_RELOCATIONS', 'TYPE_CODE_BIAS', 'SCHEMA_STATE',
                'LITERAL_VALUES', 'LITERAL_FLAGS', 'RAX_VALUE', 'RAX_POSITION']:
        text = text.replace(key, str(globals()[key]))
    # These private header words are cleared in full before each semantic
    # pass. Their only writes are quote0/1, phase0..2, function counts0..128,
    # function ordinal0..127 and output profile0..2. Higher bytes remain zero.
    # Use byte accesses for those internal state fields without narrowing any
    # input, public scalar value, counter, table extent or generic get/put ABI.
    for at in (32, 48, 64, 72, 232):
        text = text.replace(f'get(w, {at})', f'byte(w, {at})')
        text = text.replace(f'put(w, {at},', f'store(w, {at},')
    # Private cursors/kinds/errors, output offsets and bounded Core counters.
    # Source positions are bounded by the <=1MiB input; token kinds/errors are
    # a closed inventory, blocks/SSA/arguments/relocations/nodes have the above
    # fixed admission limits. Output positions count only fixed templates for
    # <=8192 instructions/1536 blocks/128 functions, never user-sized emission.
    # Full header clearing leaves these words' high four bytes zero every pass.
    # Do not narrow numeric token payloads (word16), arbitrary SSA constants,
    # table entries, public values or the generic get/put helper semantics.
    for at in (0, 8, 24, 40, 56, 80, 88, 96, 104, 112, 120, 136, 224, 240, 248):
        text = text.replace(f'get(w, {at})', f'state_get32(w, {at})')
        text = text.replace(f'put(w, {at},', f'state_put32(w, {at},')
    # Additional PRIVATE reads only; retain each original full-word write.
    # 264/360/432 are boolean flags. No additional state_get32 offsets,
    # public arguments or generic word helpers are narrowed.
    for at in (264, 360, 432):
        text = text.replace(f'get(w, {at})', f'byte(w, {at})')
    # VBASE is fully cleared before use, then define writes only types 1..16
    # and full-width block+1 <=1536. Capability live words are initialized by define and
    # thereafter written only 0/1. Reads still occur at the same CFG point;
    # all original name/type/owner/provenance checks and writes remain.
    text = re.sub(rf'get\(w, {VBASE} \+ ([A-Za-z_][A-Za-z_0-9]*) \* 16\)',
                  rf'byte(w, {VBASE} + \1 * 16)', text)
    text = re.sub(rf'get\(w, {CAPBASE} \+ ([A-Za-z_][A-Za-z_0-9]*) \* 24 \+ 16\)',
                  rf'byte(w, {CAPBASE} + \1 * 24 + 16)', text)
    return text


class Builder:
    def __init__(self, node, names, signatures, total_calls=frozenset()):
        self.node,self.names,self.signatures = node,names,signatures
        self.total_calls = frozenset(total_calls)
        self.block_constants = {}
        self.block_scalar_values = {}
        self.serial=0; self.blocks=[]; self.env={}; self.block=None
        self.returns=node.returns.id
        params=[]
        for a in node.args.args:
            v=self.value(a.annotation.id); self.env[a.arg]=v; params.append(v)
        self.params=params
        self.block={'id':'b0','params':[self.param(v) for v in params],'ops':[]}
        self.blocks.append(self.block)

    def value(self,t):
        v=(f'v{self.serial}',t); self.serial+=1; return v
    def param(self,v): return {'name':v[0],'type':v[1]}
    def op(self,op,args,t=None,**attrs):
        # Immutable SSA operands make repeated, total scalar expressions in
        # this same block identical. Do not cache reads, calls, allocation,
        # resource operations, checked arithmetic/shifts or any other trap.
        # No value is shared across blocks or across authoring invocations.
        total = {'int.add.wrap', 'int.sub.wrap', 'int.mul.wrap', 'bit.and',
                 'bit.or', 'bit.xor', 'bit.not', 'bool.and', 'bool.or',
                 'bool.not', 'compare.eq', 'compare.ne', 'compare.lt',
                 'compare.le', 'compare.gt', 'compare.ge', 'select'}
        reusable = (t in TYPES and t not in {'readbuf','mutbuf','buffer','chain'}
                    and (op in total or (op == 'int.cast' and attrs == {'mode':'wrap'})))
        if reusable:
            cache = self.block_scalar_values.setdefault(self.block['id'], {})
            key = (op, t, tuple(args), tuple(sorted(attrs.items())))
            if key in cache:
                return cache[key]
        out=[] if t is None else [self.value(t)]
        self.block['ops'].append({'op':op,'args':[a[0] for a in args],'out':[self.param(x) for x in out],'attrs':attrs})
        if reusable:
            cache[key] = out[0]
        return out[0] if out else None
    def c(self,v,t='u64'):
        # Constants are total and immutable. Share only inside this exact SSA
        # block: no cross-block dominance assumption or operation elimination.
        cache = self.block_constants.setdefault(self.block['id'], {})
        key = (t, type(v), v)
        if key not in cache:
            cache[key] = self.op('const', [], t, value=v)
        return cache[key]
    def cast(self,x,t): return x if x[1]==t else self.op('int.cast',[x],t,mode='wrap')
    def fresh(self,env):
        new={k:self.value(v[1]) for k,v in env.items()}
        b={'id':'b'+str(len(self.blocks)),'params':[self.param(v) for v in new.values()],'ops':[]}
        self.blocks.append(b)
        return b,new
    def edge(self,b,env): return {'target':b['id'],'args':[env[k][0] for k in self.env_template(b)]}
    def env_template(self,b):
        return self.block_env_keys[b['id']]
    def jump(self,b,env,keys): self.block['term']={'op':'jump','target':b['id'],'args':[env[k][0] for k in keys]}
    def total_scalar_expression(self, e):
        # Only expressions with no unproven calls, reads, checked shifts or other
        # possible effects can replace short-circuit branches with bool ops.
        if isinstance(e, (ast.Name, ast.Constant)):
            return True
        if isinstance(e, ast.Compare):
            return (len(e.ops) == 1 and self.total_scalar_expression(e.left)
                    and self.total_scalar_expression(e.comparators[0]))
        if isinstance(e, ast.BinOp):
            return (isinstance(e.op, (ast.Add, ast.Sub, ast.Mult, ast.BitAnd, ast.BitOr, ast.BitXor))
                    and self.total_scalar_expression(e.left)
                    and self.total_scalar_expression(e.right))
        if isinstance(e, ast.BoolOp):
            return all(self.total_scalar_expression(v) for v in e.values)
        if isinstance(e, ast.Call):
            return (isinstance(e.func, ast.Name) and e.func.id in self.total_calls
                    and not e.keywords and all(self.total_scalar_expression(v) for v in e.args))
        return False
    def expr(self,e):
        if isinstance(e,ast.Name): return self.env[e.id]
        if isinstance(e,ast.Constant): return self.c(e.value,'bool' if type(e.value) is bool else 'u64')
        if isinstance(e,ast.BinOp):
            x,y=self.expr(e.left),self.expr(e.right)
            op={ast.Add:'int.add.wrap',ast.Sub:'int.sub.wrap',ast.Mult:'int.mul.wrap',ast.BitAnd:'bit.and',ast.BitOr:'bit.or',ast.BitXor:'bit.xor',ast.LShift:'int.shl.checked',ast.RShift:'int.shr.checked'}[type(e.op)]
            return self.op(op,[x,y],x[1])
        if isinstance(e,ast.Compare):
            assert len(e.ops)==1
            x,y=self.expr(e.left),self.expr(e.comparators[0])
            op={ast.Eq:'eq',ast.NotEq:'ne',ast.Lt:'lt',ast.LtE:'le',ast.Gt:'gt',ast.GtE:'ge'}[type(e.ops[0])]
            return self.op('compare.'+op,[x,y],'bool')
        if isinstance(e,ast.BoolOp):
            if self.total_scalar_expression(e):
                val = self.expr(e.values[0])
                for other in e.values[1:]:
                    val = self.op('bool.and' if isinstance(e.op, ast.And) else 'bool.or',
                                  [val, self.expr(other)], 'bool')
                return val
            # Short circuit is essential for byte-at-end guards.
            val=self.expr(e.values[0])
            for tail in e.values[1:]:
                original=dict(self.env); key='shortcircuit'+str(self.serial)
                original[key]=val
                keys=list(original)
                calc,cen=self.fresh(original); done,denv=self.fresh(original)
                # The short-circuit arm already has the exact result and
                # environment expected by done. Route that edge directly to
                # the join; an empty forwarding block adds no semantics.
                evaluate={'target':calc['id'],'args':[x[0] for x in original.values()]}
                retain={'target':done['id'],'args':[x[0] for x in original.values()]}
                self.block['term']={'op':'branch','cond':val[0],
                    'then':evaluate if isinstance(e.op,ast.And) else retain,
                    'else':retain if isinstance(e.op,ast.And) else evaluate}
                self.block,self.env=calc,cen; self.env[key]=self.expr(tail); self.jump(done,self.env,keys)
                self.block,self.env=done,denv; val=self.env.pop(key)
            return val
        if isinstance(e,ast.Call):
            name=e.func.id; args=[self.expr(x) for x in e.args]
            if name=='length': return self.cast(self.op('buffer.len',args,'usize'),'u64')
            if name=='byte': return self.cast(self.op('buffer.load',[args[0],self.cast(args[1],'usize')],'u8'),'u64')
            if name=='store': return self.op('buffer.store',[args[0],self.cast(args[1],'usize'),self.cast(args[2],'u8')])
            if name=='load_word': return self.op('buffer.load.u64.le',[args[0],self.cast(args[1],'usize')],'u64')
            if name=='store_word': return self.op('buffer.store.u64.le',[args[0],self.cast(args[1],'usize'),self.cast(args[2],'u64')])
            if name=='fill_range': return self.op('buffer.fill_range',[args[0],self.cast(args[1],'usize'),self.cast(args[2],'usize'),self.cast(args[3],'u8')])
            if name=='choose':
                assert len(args)==3 and args[0][1]=='bool' and args[1][1]==args[2][1]
                return self.op('select',args,args[1][1])
            sig=self.signatures[name]
            assert len(args)==len(sig[0]),name
            converted=[self.cast(a,t) if a[1]!=t else a for a,t in zip(args,sig[0])]
            return self.op('call',converted,sig[1],function=self.names[name])
        raise ValueError(ast.dump(e))

    def statements(self, statements):
        for index, s in enumerate(statements):
            if 'term' in self.block: break
            if isinstance(s,ast.Assign):
                assert len(s.targets)==1 and isinstance(s.targets[0],ast.Name)
                self.env[s.targets[0].id]=self.expr(s.value)
            elif isinstance(s,ast.Expr): self.expr(s.value)
            elif isinstance(s,ast.Return):
                val=self.cast(self.expr(s.value),self.returns)
                self.block['term']={'op':'ret','values':[val[0]]}
            elif isinstance(s,ast.If):
                # Only total scalar arm expressions may be evaluated eagerly.
                # Conditions retain ordinary short-circuit lowering. Never
                # speculate an unproven call, memory access or checked shift.
                arm = s.body[0] if len(s.body) == 1 else None
                other = s.orelse[0] if len(s.orelse) == 1 else None
                # Share only this exact conditional *effect*, not its
                # condition or a potentially effectful argument evaluation.
                # The helper branches before calling the original fail;
                # unlike predication, a false guard performs no workspace I/O.
                call = arm.value if isinstance(arm, ast.Expr) else None
                if (not s.orelse and self.node.name != 'guard_failure'
                        and 'guard_failure' in self.names
                        and self.signatures.get('guard_failure') == (['bool', 'mutbuf', 'u64'], 'u64')
                        and isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                        and call.func.id == 'fail' and not call.keywords and len(call.args) == 2
                        and isinstance(call.args[0], ast.Name)
                        and self.env[call.args[0].id][1] == 'mutbuf'
                        and isinstance(call.args[1], ast.Constant) and type(call.args[1].value) is int
                        and 0 <= call.args[1].value < (1 << 64)):
                    condition = self.expr(s.test)
                    assert condition[1] == 'bool'
                    self.op('call', [condition, self.expr(call.args[0]), self.expr(call.args[1])],
                            'u64', function=self.names['guard_failure'])
                    continue
                if (isinstance(arm, ast.Assign) and len(arm.targets) == 1
                        and isinstance(arm.targets[0], ast.Name)
                        and arm.targets[0].id in self.env
                        and self.total_scalar_expression(arm.value)
                        and (not s.orelse or isinstance(other, ast.Assign)
                             and len(other.targets) == 1 and isinstance(other.targets[0], ast.Name)
                             and other.targets[0].id == arm.targets[0].id
                             and self.total_scalar_expression(other.value))):
                    target = arm.targets[0].id
                    condition = self.expr(s.test)
                    before = self.env[target]
                    yes = self.expr(arm.value)
                    no = self.expr(other.value) if other is not None else before
                    assert yes[1] == no[1] == before[1]
                    self.env[target] = self.op('select', [condition, yes, no], before[1])
                    continue
                fallback = other
                if not s.orelse and index + 1 < len(statements):
                    fallback = statements[index + 1]
                if (isinstance(arm, ast.Return) and isinstance(fallback, ast.Return)
                        and self.total_scalar_expression(arm.value)
                        and self.total_scalar_expression(fallback.value)):
                    condition = self.expr(s.test)
                    yes = self.cast(self.expr(arm.value), self.returns)
                    no = self.cast(self.expr(fallback.value), self.returns)
                    self.block['term'] = {'op': 'ret', 'values': [self.op('select', [condition, yes, no], self.returns)[0]]}
                    continue
                cond=self.expr(s.test); base=dict(self.env); keys=list(base)
                yes,ye=self.fresh(base); no,ne=self.fresh(base)
                self.block['term']={'op':'branch','cond':cond[0],'then':{'target':yes['id'],'args':[v[0] for v in base.values()]},'else':{'target':no['id'],'args':[v[0] for v in base.values()]}}
                self.block,self.env=yes,ye; self.statements(s.body); yb,yend=self.block,dict(self.env)
                self.block,self.env=no,ne; self.statements(s.orelse); nb,nend=self.block,dict(self.env)
                live=[(b,e) for b,e in [(yb,yend),(nb,nend)] if 'term' not in b]
                if not live:
                    self.block,self.env=yb,yend; continue
                if len(live) == 1:
                    # Only one branch reaches the following statement. Its
                    # actual environment already is the join; a fresh block
                    # would add only an unconditional parallel identity move.
                    self.block,self.env=live[0]; continue
                # Variables introduced on only one path cannot escape that path.
                common=[k for k in live[0][1] if all(k in e for b,e in live)]
                merged={k:live[0][1][k] for k in common}
                done,de=self.fresh(merged)
                for b,e in live:
                    self.block,self.env=b,e; self.jump(done,e,common)
                self.block,self.env=done,de
            elif isinstance(s,ast.While):
                base=dict(self.env); keys=list(base)
                entry,ee=self.fresh(base); self.jump(entry,self.env,keys)
                self.block,self.env=entry,ee
                cond=self.expr(s.test); head=self.block; he=dict(self.env)
                body,be=self.fresh(he); done,de=self.fresh(he)
                head['term']={'op':'branch','cond':cond[0],'then':{'target':body['id'],'args':[v[0] for v in he.values()]},'else':{'target':done['id'],'args':[v[0] for v in he.values()]}}
                self.block,self.env=body,be; self.statements(s.body)
                if 'term' not in self.block: self.jump(entry,self.env,keys)
                self.block,self.env=done,de
            else: raise ValueError(ast.dump(s))


def total_scalar_functions(nodes):
    """Infer a closed, acyclic set of finite scalar-only authoring functions.

    No memory, loops, checked arithmetic/shifts, imports or recursive calls can
    enter this set. Membership is derived from the actual AST, not a trusted
    function name. It authorizes eager evaluation only, never removes a call.
    """
    total = set()
    scalar = set(TYPES) - {"readbuf", "mutbuf", "buffer", "chain"}
    def statements(builder, body):
        for statement in body:
            if isinstance(statement, ast.Return):
                if not builder.total_scalar_expression(statement.value):
                    return False
            elif isinstance(statement, ast.Assign):
                if (len(statement.targets) != 1 or not isinstance(statement.targets[0], ast.Name)
                        or not builder.total_scalar_expression(statement.value)):
                    return False
            elif isinstance(statement, ast.If):
                if (not builder.total_scalar_expression(statement.test)
                        or not statements(builder, statement.body)
                        or not statements(builder, statement.orelse)):
                    return False
            else:
                return False
        return True
    while True:
        previous = set(total)
        for node in nodes:
            if (not isinstance(node, ast.FunctionDef) or not isinstance(node.returns, ast.Name)
                    or node.returns.id not in scalar or node.decorator_list
                    or node.args.defaults or node.args.kw_defaults or node.args.vararg or node.args.kwarg
                    or node.args.kwonlyargs or node.args.posonlyargs
                    or any(not isinstance(arg.annotation, ast.Name) or arg.annotation.id not in scalar
                           for arg in node.args.args)):
                continue
            builder = Builder(node, {}, {}, previous)
            if statements(builder, node.body):
                total.add(node.name)
        if total == previous:
            return frozenset(total)


def compact_authoring_cfg(document):
    """Return the original detached authoring dictionary."""
    return _compact_authoring_cfg_result(document)[0]


def compact_authoring_cfg_checked(document):
    """Return this invocation's final checked bytes; consumers still reverify."""
    return _compact_authoring_cfg_result(document)[1]


def _compact_authoring_cfg_result(document):
    """Compose parameter-only forwarding edges in the authoring output.

    This is not an optimization of programs supplied to the native compiler.
    Both documents pass the ordinary Core verifier. Entry parameters, resource
    parameters, operations, branch conditions and empty forwarding cycles are
    retained. Unobserved scalar-only edge parameters are pruned by a backwards
    fixed point; parallel arguments are substituted simultaneously, never as
    sequential assignments. VM step counts are not an equivalence claim.
    """
    from copy import deepcopy
    from hepta.hia_program import verify_program
    verify_program(document)
    result = deepcopy(document)
    for function in result['functions']:
        def edges(block):
            term = block['term']
            return ([term] if term['op'] == 'jump' else
                    [term['then'], term['else']] if term['op'] == 'branch' else [])

        blocks = {b['id']: b for b in function['blocks']}
        # Operations are NOT dead-code eliminated: every argument of every
        # operation is a root, including checked/trapping and effectful ops.
        # Keep ALL resource and entry parameters, even if syntactically unused.
        scalar = set(TYPES) - {'readbuf', 'mutbuf', 'buffer', 'chain'}
        live = set()
        for block in function['blocks']:
            used = {arg for op in block['ops'] for arg in op['args']}
            term = block['term']
            used.update(term['values'] if term['op'] == 'ret' else
                        [term['cond']] if term['op'] == 'branch' else [])
            for param in block['params']:
                typ = param['type']
                if (block['id'] == function['entry'] or not isinstance(typ, str)
                        or typ not in scalar or param['name'] in used):
                    live.add((block['id'], param['name']))
        # A target parameter makes only its incoming source parameters live.
        # Build this dependency relation once for this function and propagate
        # the unchanged root set to its least fixed point. No state is shared
        # across functions, documents or calls.
        dependants = {}
        for block in function['blocks']:
            params = {p['name'] for p in block['params']}
            for edge in edges(block):
                for actual, formal in zip(edge['args'], blocks[edge['target']]['params'], strict=True):
                    if actual in params:
                        dependants.setdefault((edge['target'], formal['name']), []).append(
                            (block['id'], actual))
        pending = [(block['id'], param['name'])
                   for block in function['blocks'] for param in block['params']
                   if (block['id'], param['name']) in live]
        cursor = 0
        while cursor < len(pending):
            parameter = pending[cursor]
            cursor += 1
            for source_parameter in dependants.get(parameter, ()):
                if source_parameter not in live:
                    live.add(source_parameter)
                    pending.append(source_parameter)
        keep = {b['id']: [i for i, p in enumerate(b['params']) if (b['id'], p['name']) in live]
                for b in function['blocks']}
        for block in function['blocks']:
            for edge in edges(block):
                edge['args'] = [edge['args'][i] for i in keep[edge['target']]]
            block['params'] = [block['params'][i] for i in keep[block['id']]]
        # Classify only the original candidate-induced graph. Entry blocks
        # and self-loops are non-candidates, so chains reaching them remain
        # removable; candidate cycles and chains entering those cycles remain.
        candidates = {block['id']: block for block in function['blocks']
            if block['id'] != function['entry'] and not block['ops']
            and block['term']['op'] == 'jump'
            and block['term']['target'] != block['id']
            and set(block['term']['args']) <= {p['name'] for p in block['params']}}
        removable = {}
        for name in candidates:
            path, seen = [], set()
            target = name
            while target in candidates and target not in removable and target not in seen:
                seen.add(target)
                path.append(target)
                target = candidates[target]['term']['target']
            safe = target not in candidates or removable.get(target, False)
            for visited in path:
                removable[visited] = safe

        # Preserve the original first-candidate order and simultaneous
        # substitution, visiting only the actual incoming edges.
        incoming = {}
        for block in function['blocks']:
            for edge in edges(block):
                incoming.setdefault(edge['target'], []).append((block['id'], edge))
        removed = set()
        for name, selected in candidates.items():
            if not removable[name]:
                continue
            names = [p['name'] for p in selected['params']]
            target = selected['term']['target']
            removed.add(name)
            for owner, edge in incoming.pop(name, ()):
                if owner in removed:
                    continue
                # Shared edge dictionaries are substituted once; every live
                # owner's index follows the edge to its current target.
                if edge['target'] == name:
                    actual = dict(zip(names, edge['args'], strict=True))
                    edge['args'] = [actual[value] for value in selected['term']['args']]
                    edge['target'] = target
                incoming.setdefault(edge['target'], []).append((owner, edge))
        function['blocks'] = [block for block in function['blocks']
                              if block['id'] not in removed]
    checked = verify_program(result)
    return result, checked


def fold_authoring_constants(document):
    """Fold verified integer literals in the generated compiler's own Core.

    This authoring pass does not optimize user input to the native compiler.
    Only wrap casts and wrap add/subtract/multiply with literal operands are
    evaluated. Calls, reads, checked operations, resource operations, control
    flow and remaining function/SSA names are retained. Literal aliases are block local;
    only unused literal definitions are removed. Verify before transforming so
    an invalid discarded literal can never become an admitted program.
    """
    from copy import deepcopy
    from hepta.hia_program import verify_program
    verify_program(document)
    result = deepcopy(document)
    widths = {'u8': 8, 'u16': 16, 'u32': 32, 'u64': 64, 'usize': 64,
              'i8': 8, 'i16': 16, 'i32': 32, 'i64': 64, 'isize': 64}
    for function in result['functions']:
        for block in function['blocks']:
            known, canonical, aliases = {}, {}, {}
            operations = []
            for operation in block['ops']:
                operation['args'] = [aliases.get(name, name) for name in operation['args']]
                outputs = operation['out']
                if len(outputs) == 1 and outputs[0]['type'] in widths:
                    name, typ = outputs[0]['name'], outputs[0]['type']
                    args = operation['args']
                    op = operation['op']
                    if args and all(arg in known for arg in args):
                        values = [known[arg] for arg in args]
                        value = None
                        if op == 'int.cast' and operation['attrs'] == {'mode': 'wrap'}:
                            value = values[0]
                        elif op == 'int.add.wrap':
                            value = values[0] + values[1]
                        elif op == 'int.sub.wrap':
                            value = values[0] - values[1]
                        elif op == 'int.mul.wrap':
                            value = values[0] * values[1]
                        if value is not None:
                            width = widths[typ]
                            value %= 1 << width
                            if typ.startswith('i') and value >= 1 << (width - 1):
                                value -= 1 << width
                            operation.update(op='const', args=[], attrs={'value': value})
                    if operation['op'] == 'const':
                        value = operation['attrs']['value']
                        known[name] = value
                        key = typ, value
                        if key in canonical:
                            aliases[name] = canonical[key]
                            continue
                        canonical[key] = name
                operations.append(operation)
            term = block['term']
            if term['op'] == 'ret':
                term['values'] = [aliases.get(name, name) for name in term['values']]
            elif term['op'] == 'jump':
                term['args'] = [aliases.get(name, name) for name in term['args']]
            elif term['op'] == 'branch':
                term['cond'] = aliases.get(term['cond'], term['cond'])
                for label in ('then', 'else'):
                    term[label]['args'] = [aliases.get(name, name) for name in term[label]['args']]
            used = {name for operation in operations for name in operation['args']}
            used.update(term.get('values', []))
            used.update(term.get('args', []))
            if term['op'] == 'branch':
                used.add(term['cond'])
                used.update(term['then']['args'])
                used.update(term['else']['args'])
            block['ops'] = [operation for operation in operations
                            if operation['op'] != 'const'
                            or operation['out'][0]['type'] not in widths
                            or operation['out'][0]['name'] in used]
    verify_program(result)
    return result


def _source_function_names(nodes):
    """Number the actual authoring definitions without lowering their bodies."""
    assert nodes[0].name == 'compile'
    return {node.name: 'f' + str(index) for index, node in enumerate(nodes)}


def function_names():
    """Fresh source-order spellings; no generated Core or verified authority.

    The names witness needs only this table. Its original and renamed source
    programs still undergo every independent assembly, round trip and native
    observation. Constructing an unused authoring CFG adds no such observation.
    """
    return _source_function_names(ast.parse(source_program()).body)


def document(*, compact=True):
    nodes=ast.parse(source_program()).body
    # Source order deliberately contains backward direct calls. The HIA
    # compiler's call-graph checker, not author-time topological numbering,
    # admits its non-self DAG and checked direct tail self calls. General
    # recursive cycles remain outside the native fixed profile.
    ordered=nodes
    names = _source_function_names(ordered)
    sigs={n.name:([a.annotation.id for a in n.args.args],n.returns.id) for n in ordered}
    total_calls = total_scalar_functions(ordered)
    functions=[]
    for n in ordered:
        b=Builder(n,names,sigs,total_calls)
        b.statements(n.body)
        functions.append({'name':names[n.name],'params':[b.param(x) for x in b.params],'returns':[b.returns], 'effects':['read','write','trap'],'entry':'b0','blocks':b.blocks})
    doc = {'schema':AUTHORING_SCHEMA,'module':'selfhost','functions':functions}
    return (fold_authoring_constants(compact_authoring_cfg(doc)) if compact else doc), names


def main():
    doc,names=document()
    output=ROOT/'examples/hia_bootstrap/selfhost.hepta'
    output.write_text(render_assembly(doc))
    print(json.dumps({'bytes':output.stat().st_size,'functions':names,'operations':sum(len(b['ops']) for f in doc['functions'] for b in f['blocks']),'blocks':sum(len(f['blocks']) for f in doc['functions'])},sort_keys=True))

if __name__=='__main__': main()
