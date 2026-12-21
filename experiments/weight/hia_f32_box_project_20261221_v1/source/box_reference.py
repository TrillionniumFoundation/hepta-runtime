"""Exact independent host specification from the frozen Fraction helper.

This reference is never used to replace native planner output. All expected
bytes are frozen before native assembly or execution.
"""
from fractions import Fraction
import hashlib
import struct
from box_layout import *
from f32_box_projection import exact_value, project_coordinate, floor_word, ceil_word


def exact64(word):
    if not isinstance(word,int) or not 0 <= word < 1 << 64:
        raise ValueError('F64 storage word')
    exponent, fraction = (word >> 52) & 2047, word & ((1 << 52)-1)
    if exponent == 2047: raise ValueError('finite F64')
    mantissa = fraction if exponent == 0 else fraction + (1 << 52)
    power = -1074 if exponent == 0 else exponent - 1075
    value = Fraction(mantissa << power) if power >= 0 else Fraction(mantissa,1 << -power)
    return -value if word >> 63 else value


def exact64_word(value):
    """Fixture convenience only, with exact post-conversion equality check."""
    value = Fraction(value)
    word = struct.unpack('<Q',struct.pack('<d',float(value)))[0]
    if exact64(word) != value: raise ValueError('fixture must be exactly F64')
    return word


def rank(word):
    magnitude = word & 0x7fffffff
    if magnitude == 0: return F32_MAX_WORD
    return F32_MAX_WORD - magnitude if word >> 31 else F32_MAX_WORD + magnitude


def pack_wire(rows, bindings):
    if len(bindings) != 5 or any(len(x) != 32 for x in bindings):
        raise ValueError('five explicit identity digests')
    body = b''.join(struct.pack('<4Q',i,*row) for i,row in enumerate(rows))
    header = struct.pack('<8Q',MAGIC,1,len(rows),ROW_BYTES,OUTPUT_BYTES,1,1,0)
    header += b''.join(bindings) + hashlib.sha256(body).digest()
    if len(header) != HEADER_BYTES: raise ValueError('header size')
    return header+body,header


def expected_output(rows, header):
    out = bytearray(OUTPUT_BYTES)
    h = [0]*96
    h[0],h[1],h[2],h[4],h[5],h[6] = SUCCESS_MAGIC,1,len(rows),1,1,3*len(rows)
    h[64:96] = struct.unpack('<32Q',header)
    certificates=[]
    for i,(parent,eta_word,query_word) in enumerate(rows):
        eta,query = exact64(eta_word),exact64(query_word)
        r = project_coordinate(parent,eta,query)
        floor,ceil = floor_word(query),ceil_word(query)
        fields = [i,parent,r['lower_word'],r['upper_word'],r['rn32_word'],r['stored_word'],
            int(r['clipped']),floor,ceil,
            int(query-exact_value(floor) == exact_value(ceil)-query),
            rank(r['lower_word']),rank(r['upper_word'])+1]
        struct.pack_into('<12Q',out,RESULTS_AT+i*RESULT_ROW_BYTES,*fields)
        h[3] += int(r['clipped'])
        certificates.append({'ordinal':i,'fields':fields,
            'absolute_query_error':[r['absolute_query_error'].numerator,r['absolute_query_error'].denominator]})
    struct.pack_into('<96Q',out,0,*h)
    return bytes(out),certificates


def full_reference_geometry(parent, reference, candidate, edited_indices, radius):
    if not len(parent) == len(reference) == len(candidate) == 196:
        raise ValueError('full independent-reference 196-word scope')
    values = [[exact_value(w) for w in words] for words in (parent,reference,candidate)]
    p,r,q = values
    parent_sq = sum((a-b)**2 for a,b in zip(q,p))
    reference_sq = sum((a-b)**2 for a,b in zip(q,r))
    unchanged = all(parent[i] == candidate[i] for i in range(196) if i not in edited_indices)
    budget = Fraction(radius)**2
    def pair(x):return [x.numerator,x.denominator]
    return {'dimensions':196,'edited_dimensions':len(edited_indices),
        'parent_update_squared':pair(parent_sq),'independent_reference_squared':pair(reference_sq),
        'radius_squared':pair(budget),'parent_budget_pass':parent_sq<=budget,
        'reference_budget_pass':reference_sq<=budget,'unedited_words_unchanged':unchanged,
        'native_geometry_claim':False}
