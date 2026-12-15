# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Byte framing only; no JSON u64 numbers, F64 arithmetic or FFI at import."""
import hashlib
import struct
import domain_contract as c

def u64(value):
    if type(value) is not int or not 0 <= value <= c.MAX_U64:
        raise ValueError("full u64 required")
    return struct.pack("<Q",value)

def get(raw,at):
    return struct.unpack_from("<Q",raw,at)[0]

def put(raw,at,value):
    raw[at:at+8] = u64(value)

def digest(label):
    return hashlib.sha256(label.encode("ascii")).digest()

def inspect_state(raw):
    if len(raw) != c.STATE_BYTES:
        raise ValueError("state extent")
    names = ("magic","version","phase","sequence","model_generation","generation_high_water",
             "epoch","revocation","reserved_candidate_generation","original_parent_generation",
             "risk_verdict","scope")
    return {**{k:str(get(raw,8*i)) for i,k in enumerate(names)},
            "active_artifact_sha256":raw[c.ACTIVE_ARTIFACT:c.ACTIVE_ARTIFACT+32].hex(),
            "state_sha256":hashlib.sha256(raw).hexdigest()}

def event(state,op,bindings,controller,risk=None,receipt_label="step",initial=(1,1,0,0)):
    # FIXTURE ONLY: modulo packing below is not a real evidence/interval decoder.
    if len(state)!=c.STATE_BYTES or len(bindings)!=c.BINDING_COUNT*32 or len(controller)!=800:
        raise ValueError("fixed packet extents")
    out=bytearray(c.EVENT_BYTES)
    if op==c.INSPECT:
        active,high,epoch,revocation=initial
        fields=(c.EVENT_MAGIC,c.VERSION,op,0,0,active,epoch,revocation,c.SCOPE,0,0,0,high,active,0,0)
    else:
        fields=(c.EVENT_MAGIC,c.VERSION,op,get(state,16),get(state,24),get(state,32),
                get(state,48),get(state,56),c.SCOPE,0,0,get(state,64),get(state,40),
                get(state,72),0,0)
    out[:128]=struct.pack("<16Q",*fields)
    out[c.BINDING_START:c.CONTROLLER_AT]=bindings
    out[c.CONTROLLER_AT:c.RISK_AT]=controller
    if risk is not None:
        if len(risk)!=12:
            raise ValueError("four primary/four CVaR/four ES0 intervals")
        out[c.RISK_AT:c.RISK_VALUES]=struct.pack("<8Q",c.RISK_MAGIC,c.VERSION,32,4,16,64,64,64)
        for i,(lower,upper) in enumerate(risk):
            if type(lower) is not int or type(upper) is not int:
                raise ValueError("already outward encoded integer bounds required")
            out[c.RISK_VALUES+16*i:c.RISK_VALUES+16*i+16]=struct.pack("<2Q",lower&c.MAX_U64,upper&c.MAX_U64)
    out[c.EVENT_RECEIPT:c.EVENT_RECEIPT+32]=digest(receipt_label)
    if op!=c.INSPECT:
        out[c.EVENT_PREVIOUS:c.EVENT_PREVIOUS+32]=state[c.LAST_RECEIPT:c.LAST_RECEIPT+32]
    return bytes(out)

def expected_state(previous, packet, header):
    # Explicit expected header supplied by a fixture. This is not an executable
    # model of the gate's conditions and is not used on research data.
    if len(header)!=12:
        raise ValueError("fixed expected header")
    out=bytearray(previous)
    out[:96]=struct.pack("<12Q",*header)
    if get(packet,16)==c.INSPECT:
        out[c.BINDING_START:c.CONTROLLER_AT]=packet[c.BINDING_START:c.CONTROLLER_AT]
    out[c.LAST_RECEIPT:c.LAST_RECEIPT+32]=packet[c.EVENT_RECEIPT:c.EVENT_RECEIPT+32]
    if get(packet,16)!=c.REVOKE:
        at=c.CONTROLLER_AT+c.C_LAST_RECEIPT
        out[c.LAST_CONTROLLER:c.LAST_CONTROLLER+32]=packet[at:at+32]
    if get(packet,16)==c.VERIFY:
        at=c.BINDING_START+21*32
        out[c.LAST_CERTIFICATE:c.LAST_CERTIFICATE+32]=packet[at:at+32]
    phase=header[2]
    if phase==c.ACCEPTED:
        out[c.ACTIVE_ARTIFACT:c.ACTIVE_ARTIFACT+32]=packet[c.BINDING_START+9*32:c.BINDING_START+10*32]
    elif phase in (c.INSPECTED,c.RESTORED):
        out[c.ACTIVE_ARTIFACT:c.ACTIVE_ARTIFACT+32]=packet[c.BINDING_START+6*32:c.BINDING_START+7*32]
    return bytes(out)
