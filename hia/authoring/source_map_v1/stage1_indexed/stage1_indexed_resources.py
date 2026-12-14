# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""The three HIA resource scopes of request/indexed-map stage 1."""
from resource_author import ResourceFunction,CONSTANTS

def resource_functions(names,signatures):
    out=[]
    f=ResourceFunction("pipeline",names,signatures)
    f.guard(f.call("initialize",f.args("s","w")))
    f.allocate("request_owner",192);f.allocate("request_work_owner",2048)
    f.borrow("request_owner","request_write",True);f.borrow("request_work_owner","request_work",True)
    code=f.call("component_request",f.args("s","request_write","request_work"))
    status=f.call("request_done",f.args("s","request_write","w")+[code])
    f.release("request_work","request_work_owner");f.guard(status)
    f.end("request_write");f.borrow("request_owner","request_read",False)
    code=f.call("with_indexed",f.args("s","o","w","request_read"));f.finish(code);out.append(f)

    f=ResourceFunction("with_indexed",names,signatures)
    f.allocate("input_owner",f.arithmetic("add",64,f.load("w",CONSTANTS["TEXT_BYTES"])))
    f.borrow("input_owner","input_write",True);f.call("make_indexed",f.args("s","input_write","w"))
    f.end("input_write");f.borrow("input_owner","input_read",False)
    f.allocate("indexed_owner",f.call("indexed_output_bytes",f.args("w")))
    f.allocate("indexed_work_owner",f.call("indexed_work_bytes",f.args("w")))
    f.borrow("indexed_owner","indexed_write",True);f.borrow("indexed_work_owner","indexed_work",True)
    extent=f.call("component_indexed",f.args("input_read","indexed_write","indexed_work"))
    status=f.call("indexed_done",f.args("indexed_write","w")+[extent])
    f.release("indexed_work","indexed_work_owner");f.release("input_read","input_owner");f.guard(status)
    f.end("indexed_write");f.borrow("indexed_owner","indexed_read",False)
    code=f.call("with_packet",f.args("s","o","w","r","indexed_read"));f.finish(code);out.append(f)

    f=ResourceFunction("with_packet",names,signatures)
    f.guard(f.call("measure",f.args("o","w")))
    f.allocate("packet_owner",f.load("w",CONSTANTS["PACKET_BYTES"]));f.borrow("packet_owner","packet_write",True)
    f.call("start_packet",f.args("s","r","x","packet_write","w"))
    f.end("packet_write");f.borrow("packet_owner","packet_read",False)
    f.effect("buffer.copy",[f.v("o"),f.v("packet_read"),f.cast(f.load("w",CONSTANTS["PACKET_BYTES"]),"usize")])
    f.finish(f.const(0,"u32"));out.append(f)
    return out
