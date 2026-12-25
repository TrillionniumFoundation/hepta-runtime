# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded generation transition proposal, not IO or model authority.

The counters are the last reserved generation and epoch, not necessarily the
currently published model. The full head and the original counters stay in the
host journal; the embedding verifies their complete identity before/after call.
"""
TARGET = 'hia_weight_generation_v1'
COUNTER_MAX = (1 << 28) - 1
STATE_MAX = (1 << 60) - 1
ERROR = 1 << 63
U64 = (1 << 64) - 1
PHASES = {'active':0, 'prepared':1, 'loaded':2, 'qualified':3, 'fenced':4, 'unresolved':5}
FACTS = {'source_identity':1,'original_request':2,'expected_head':4,
         'complete_snapshot':8,'load_profile':16,'quality_allowed':32,
         'quality_denied':64,'explicit_fence_trigger':128,
         'complete_parent':256,'pending_clear':512,'current_readable':1024}
BASE = 1 | 2 | 4
# opcode: (permitted phases, exact facts mask, next phase, generation step, epoch step)
RULES = {
    1: ((0,), BASE|8|16|256|512|1024, 1, 1, 1),
    2: ((1,), BASE|8|16|1024, 2, 0, 0),
    3: ((2,), BASE|8|16|32|1024, 3, 0, 0),
    4: ((2,), BASE|8|16|64|1024, 0, 0, 0),
    5: ((3,), BASE|8|16|32|1024, 0, 0, 0),
    6: ((0,1,2,3,5), BASE|128, 4, 0, 1),
    7: ((4,), BASE|8|16|256|512|1024, 0, 1, 1),
}
OPCODES = {'prepare':1,'load':2,'validate_allowed':3,'validate_denied':4,
           'publish':5,'fence':6,'recover_parent':7}


def word(value):
    if type(value) is not int or not 0 <= value <= U64:
        raise ValueError('three exact u64 words are required')
    return value


def state(phase, generation, epoch):
    if type(phase) is not int or not 0 <= phase <= 5:
        raise ValueError('closed generation phase required')
    if any(type(x) is not int or not 0 <= x <= COUNTER_MAX for x in (generation,epoch)):
        raise ValueError('bounded monotonic reservation counters required')
    return phase | generation << 4 | epoch << 32


def command(opcode, facts):
    if type(opcode) is not int or not 1 <= opcode <= 7 or type(facts) is not int or not 0 <= facts < 4096:
        raise ValueError('closed opcode and facts encoding required')
    return opcode | facts << 8


def reference(arguments):
    if type(arguments) not in (tuple,list) or len(arguments) != 3:
        raise ValueError('exact three-word ABI required')
    current, expected, control = map(word,arguments)
    if current > STATE_MAX or expected > STATE_MAX or current & 15 > 5 or expected & 15 > 5:
        return ERROR | 1
    if current != expected:
        return ERROR | 2
    opcode, facts = control & 255, (control >> 8) & 4095
    if control >= 1 << 20 or opcode not in RULES:
        return ERROR | 3
    phases, required, next_phase, dg, de = RULES[opcode]
    phase, generation, epoch = current & 15, (current >> 4) & COUNTER_MAX, (current >> 32) & COUNTER_MAX
    if phase not in phases:
        return ERROR | 4
    if facts != required:
        return ERROR | 5
    if generation + dg > COUNTER_MAX or epoch + de > COUNTER_MAX:
        return ERROR | 6
    return state(next_phase,generation+dg,epoch+de)


def decode(value):
    word(value)
    if value & ERROR:
        if not 1 <= value ^ ERROR <= 6:
            raise ValueError('noncanonical error payload')
        return {'code':value ^ ERROR}
    if value > STATE_MAX or value & 15 > 5:
        raise ValueError('noncanonical accepted state proposal')
    return {'code':0,'phase':value & 15,'reserved_generation':(value >> 4) & COUNTER_MAX,
            'reserved_epoch':(value >> 32) & COUNTER_MAX,'state_word':str(value),
            'completion_or_publication_receipt':False}
