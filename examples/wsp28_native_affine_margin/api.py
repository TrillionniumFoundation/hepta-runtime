"""Fraction outward enclosure and separate-buffer HIA calls.

The host binds model/schema/row provenance. The HIA kernel performs all
interval products, accumulation and the lower-margin comparison. Direct
foreign callers must provide valid non-overlapping buffers; this API creates
them. No crash-atomicity or production model adoption is provided.
"""
from __future__ import annotations
import ctypes
from dataclasses import dataclass
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import struct
import contract as c

def sha(data):
    return hashlib.sha256(data).hexdigest()

def floor(value):
    return value.numerator // value.denominator

def ceil(value):
    return -((-value.numerator) // value.denominator)

def exact(value):
    if not isinstance(value,F):
        raise TypeError("source coefficients must be explicit Fractions")
    return value

@dataclass(frozen=True)
class Term:
    coefficient_lower: F
    coefficient_upper: F
    delta_lower: F
    delta_upper: F

@dataclass(frozen=True)
class Row:
    rhs_lower: F
    rhs_upper: F
    terms: tuple[Term,...]
    margin: F=F(0)

def validate_source(row):
    if not isinstance(row,Row) or not isinstance(row.terms,tuple):
        raise TypeError("row and immutable terms tuple required")
    if not F(-16)<=exact(row.rhs_lower)<=exact(row.rhs_upper)<=F(16):
        raise ValueError("RHS interval outside [-16,16] or reversed")
    if not F(-16)<=exact(row.margin)<=F(16):
        raise ValueError("margin outside [-16,16]")
    if len(row.terms)>c.MAX_TERMS:
        raise ValueError("more than 147 terms")
    for term in row.terms:
        if not isinstance(term,Term):
            raise TypeError("explicit interval term required")
        if not F(-1)<=exact(term.coefficient_lower)<=exact(term.coefficient_upper)<=F(1):
            raise ValueError("coefficient interval outside [-1,1] or reversed")
        if not F(-1,16)<=exact(term.delta_lower)<=exact(term.delta_upper)<=F(1,16):
            raise ValueError("delta interval outside [-1/16,1/16] or reversed")

def encode_row(row):
    validate_source(row)
    header=struct.pack("<QQqqqQ",c.MAGIC,len(row.terms),
        floor(row.rhs_lower*c.MARGIN_SCALE),
        ceil(row.rhs_upper*c.MARGIN_SCALE),
        ceil(row.margin*c.MARGIN_SCALE),0)
    records=b"".join(struct.pack("<4q",
        floor(t.coefficient_lower*c.COEFFICIENT_SCALE),
        ceil(t.coefficient_upper*c.COEFFICIENT_SCALE),
        floor(t.delta_lower*c.COEFFICIENT_SCALE),
        ceil(t.delta_upper*c.COEFFICIENT_SCALE)) for t in row.terms)
    packet=header+records
    if len(packet)!=c.HEADER_BYTES+c.RECORD_BYTES*len(row.terms):
        raise AssertionError("host packet extent differs")
    return packet

def point_row(coefficients,delta,rhs,margin):
    if len(coefficients)!=len(delta):
        raise ValueError("coefficient/delta extent mismatch")
    return Row(exact(rhs),exact(rhs),tuple(
        Term(exact(a),exact(a),exact(d),exact(d))
        for a,d in zip(coefficients,delta,strict=True)),exact(margin))

def decode_valid_packet(packet):
    magic,n,blo,bhi,margin,reserved=struct.unpack_from("<QQqqqQ",packet)
    if magic!=c.MAGIC or reserved!=0 or len(packet)!=c.HEADER_BYTES+n*c.RECORD_BYTES:
        raise ValueError("invalid packet framing for reference")
    terms=tuple(Term(F(a,c.COEFFICIENT_SCALE),F(b,c.COEFFICIENT_SCALE),
        F(d,c.COEFFICIENT_SCALE),F(e,c.COEFFICIENT_SCALE))
        for a,b,d,e in (struct.unpack_from("<4q",packet,c.HEADER_BYTES+i*c.RECORD_BYTES) for i in range(n)))
    row=Row(F(blo,c.MARGIN_SCALE),F(bhi,c.MARGIN_SCALE),terms,F(margin,c.MARGIN_SCALE))
    validate_source(row)
    return row

def decode_output(data):
    lower,upper,accepted=struct.unpack("<qqQ",data)
    if accepted not in (0,1) or not -c.RESULT_BOUND<=lower<=upper<=c.RESULT_BOUND:
        raise ValueError("native output outside declared result domain")
    return dict(lower=F(lower,c.MARGIN_SCALE),upper=F(upper,c.MARGIN_SCALE),accepted=bool(accepted))

def bind_target(target,protocol):
    target=target.resolve(strict=True)
    raw=(target/"build.json").read_bytes()
    receipt=json.loads(raw)
    if sha(raw)!=protocol["build_receipt_sha256"] or receipt["build"]["artifact_sha256"]!=protocol["native_image_sha256"]:
        raise ValueError("target is not the frozen build/image")
    return target

class NativeAffineMargin:
    def __init__(self,target:Path):
        target=target.resolve(strict=True)
        self.receipt=json.loads((target/"build.json").read_bytes())
        image=target/"affine_margin.so"
        if sha(image.read_bytes())!=self.receipt["build"]["artifact_sha256"]:
            raise ValueError("native image bytes differ from receipt")
        claims=self.receipt["build"]["claims"]
        if not claims["direct_machine_code"] or claims["fallback_used"]:
            raise ValueError("direct HIA native image required")
        self.lib=ctypes.CDLL(str(image))
        self.fn=getattr(self.lib,self.receipt["entry"])
        self.fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2
        self.fn.restype=ctypes.c_uint64

    def raw(self,data,output_size=c.OUTPUT_BYTES):
        if not isinstance(data,bytes) or type(output_size) is not int or output_size<0:
            raise ValueError("bytes input and nonnegative integer output extent required")
        source=ctypes.create_string_buffer(data,max(1,len(data)))
        before=source.raw
        output=ctypes.create_string_buffer(b"\xa5"*output_size,max(1,output_size))
        status=int(self.fn(source,len(data),output,output_size))
        if source.raw!=before:
            raise AssertionError("native kernel changed its read-only input")
        return status,output.raw[:output_size]

    def apply(self,data):
        status,output=self.raw(data)
        if status!=c.OUTPUT_BYTES:
            raise ValueError("native affine row refused: "+hex(status))
        return decode_output(output)

