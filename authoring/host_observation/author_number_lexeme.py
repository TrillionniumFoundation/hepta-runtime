#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the complete Python float-string lexical domain as an independent HIA owner."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
TEXT={"bytes":28068,"sha256":"310ed788abd5961f5efef0ede4e0f109a9543ba92454dabf92adecc479228878"}
ORIGINAL={"bytes":21176,"sha256":"be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"}
def outputs(runtime,hepta):
    r=runtime.resolve(strict=True)
    spec=importlib.util.spec_from_file_location("host_observation_number_support",r/"authoring/public_publication_v1/source_support.py")
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    support.require(support.identity((r/"src/mcp/runtime/inspect.rs").read_bytes())==ORIGINAL,"Complete inspection source differs")
    source=(r/"native/host_observation_text.hepta").read_bytes()
    support.require(support.identity(source)==TEXT,"Complete text owner differs")
    text_meta=json.loads((r/"native/host_observation_text_composition.json").read_bytes())
    roots={n:text_meta["aliases"][n] for n in ("load","get","put","decode","whitespace")}
    table_raw=(HERE/"decimal_digits.json").read_bytes()
    table=json.loads(table_raw)
    support.require(table["unicode_version"]=="16.0.0" and table["codepoints"]==760,"Unicode decimal authority differs")
    ranges=table["ranges"]
    support.require(all(b-a==9 for a,b in ranges) and len(ranges)==76,"Unicode decimal ranges differ")
    extra=[]
    groups=[]
    for i in range(0,len(ranges),16):
        name="decimal_"+str(i//16);groups.append(name)
        lines=["def "+name+"(c:u64) -> u64:"]
        for a,b in ranges[i:i+16]:
            lines += ["    if c>="+str(a)+" and c<="+str(b)+":","        return c-"+str(a)]
        lines.append("    return 10")
        extra.append("\n".join(lines))
    lines=["def decimal(c:u64) -> u64:"]
    for name in groups:
        lines += ["    value="+name+"(c)","    if value<10:","        return value"]
    lines.append("    return 10");extra.append("\n".join(lines))
    pseudo=(HERE/"number_lexeme.pseudo").read_text()+"\n"+"\n\n".join(extra)+"\n"
    raw,names,proof=support.compile_new(support.tools(hepta),source,roots,pseudo,
        {"REQUEST":support.WORD("HOBNRQ01"),"RESPONSE":support.WORD("HOBNRS01"),
         "INVALID":0xffffffff,"SHORT":0xfffffffe,"FAULT":0xfffffffc},"runtime_host_observation_number_lexeme")
    proof.update(schema="hepta.runtime.host-observation-number-lexeme.author.v1",aliases=names,
        complete_original_inspection=ORIGINAL,unicode_decimal_authority=support.identity(table_raw),
        unicode_version=table["unicode_version"],unicode_decimal_codepoints=table["codepoints"],
        preserves_nonfinite_lexemes=True,hardware_network_public_qualified=False,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
    return {"host_observation_number_lexeme.hepta":raw,
            "host_observation_number_lexeme_composition.json":support.ENCODE(proof)},proof
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
    for n,raw in files.items():(a.output/n).write_bytes(raw)
    print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")},sort_keys=True))
if __name__=="__main__":main()
