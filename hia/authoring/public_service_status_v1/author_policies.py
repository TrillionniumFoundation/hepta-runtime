#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive separate service MCP policies from exact retained HIA owners."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent


def literals():
    values = {1:b"missing field `host`",2:b"missing field `services`",3:b"invalid type: ",
        4:b", expected ",5:b"a string",6:b"a boolean",7:b"string or map",
        8:b"invalid value: map, expected map with a single key",9:b"unit",
        10:b"unknown variant `",11:b"`, expected one of ",14:b"unknown field `",
        15:b"`, expected one of `host`, `services`",16:b"invalid value: ",17:b"u64",
        18:b"a sequence",101:b"missing field `host`",102:b"missing field `services`"}
    text = "\ndef literal(w:mutbuf,o:mutbuf,code:u64) -> u64:\n"
    for code, value in sorted(values.items()):
        text += f"    if code=={code}:\n"
        text += "".join(f"        emit(w,o,{byte})\n" for byte in value)
        text += "        return 0\n"
    text += "    return 0\n\ndef field_key(s:readbuf,start:u64,end:u64) -> u64:\n"
    for field, name in enumerate(("host", "services"), 1):
        value = json.dumps(name).encode()
        text += f"    if end-start=={len(value)}:\n        same=1\n"
        for at, byte in enumerate(value):
            text += f"        if byte(s,start+{at})!={byte}:\n            same=0\n"
        text += f"        if same!=0:\n            return {field}\n"
    return text + "    return 0\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location("service_source_support", root / "authoring/public_publication_v1/source_support.py")
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)

    def emit(name, raw, names, proof, source, pseudo, constants):
        proof.update(schema="hepta.runtime.public-service-status." + name + ".v1",
            aliases=names, baseline=support.identity(source),
            author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo.encode()),
            constants=constants, public_route_qualified=False, native_executed=False)
        (args.output / ("public_service_" + name + ".hepta")).write_bytes(raw)
        (args.output / ("public_service_" + name + "_composition.json")).write_bytes(support.ENCODE(proof))
        print(json.dumps({"name":name,"source":proof["source"]},sort_keys=True),flush=True)

    source = (root / "native/multi_read_params.hepta").read_bytes()
    composition = json.loads((root / "native/multi_read_params_composition.json").read_bytes())
    assert support.identity(source) == composition["source"]
    constants = {"INVALID":0xffffffff,"CAPACITY":0xfffffffe,"MAXIMUM":(1<<64)-1,
                 "META":65536,"KIND":1,"REQUEST":support.WORD("SVCPQ001"),"RESPONSE":support.WORD("SVCPR001")}
    pseudo = (HERE / "params.pseudo").read_text() + literals()
    raw,names,proof = support.compile_delta(api,source,composition["aliases"],pseudo,constants,"runtime_service_typed_params")
    emit("params",raw,names,proof,source,pseudo,constants)

    source = (root / "native/public_inode_wire.hepta").read_bytes()
    composition = json.loads((root / "native/public_inode_wire_composition.json").read_bytes())
    assert support.identity(source) == composition["source"]
    imports = {name:composition["aliases"][name] for name in ("valid_bootstrap","valid_environment",
        "contains_nul","command_frame_size","emit_command","clear","load","get","put","grow")}
    constants = {"INVALID":0xffffffff,"SHORT":0xfffffffe,**{name:support.WORD(value) for name,value in {
        "WIRE_REQUEST":"HRWRQ001","WIRE_RESULT":"HRWRR001","SSH_REQUEST":"HRSSQ001",
        "PARAMS_RESULT":"SVCPR001","SERVICE_PACKET":"SVCRQ001"}.items()}}
    pseudo = (HERE / "wire.pseudo").read_text()
    raw,names,proof = support.compile_new(api,source,imports,pseudo,constants,"runtime_service_ssh_wire")
    emit("wire",raw,names,proof,source,pseudo,constants)

    source = (root / "native/public_read_transport_result.hepta").read_bytes()
    composition = json.loads((root / "native/public_read_transport_result_composition.json").read_bytes())
    assert support.identity(source) == composition["source"]
    imports = {name:composition["aliases"][name] for name in ("load","get","put")}
    constants = {"INVALID":0xffffffff,"SHORT":0xfffffffe,**{name:support.WORD(value) for name,value in {
        "REQUEST":"SVCPJ001","MESSAGE":"HRCFGM01","GROW":"HGRWS002"}.items()}}
    pseudo = (HERE / "pretty.pseudo").read_text()
    raw,names,proof = support.compile_new(api,source,imports,pseudo,constants,"runtime_service_pretty_value")
    emit("pretty",raw,names,proof,source,pseudo,constants)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
