# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A small operator-side MCP client. Server location is fixed by private installation."""
from hashlib import sha256
import argparse
import json
from pathlib import Path
import sys


HOME=Path(__file__).resolve().parent
CLIENT="d9a95ce7a3a75b8804dd3d9946e7822ce877d64b83952ee94aff16d28426a93b"


def connect():
    path=HOME/"client.py"
    if path.is_symlink() or sha256(path.read_bytes()).hexdigest()!=CLIENT:
        raise SystemExit("unexpected installed client")
    sys.path.insert(0,str(HOME))
    from client import Client
    return Client(HOME,HOME)


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    sub.add_parser("guide")
    sub.add_parser("describe")
    sub.add_parser("opcode").add_argument("word")
    explain=sub.add_parser("explain")
    explain.add_argument("--at",type=int)
    explain.add_argument("--function")
    sub.add_parser("diagnose")
    sub.add_parser("format").add_argument("--text",action="store_true")
    asm=sub.add_parser("assemble")
    asm.add_argument("--mode",required=True,choices=["elf","HBW1","HBF1"])
    asm.add_argument("--area",choices=["artifact","text"])
    opts=parser.parse_args()
    args={}
    if opts.action=="opcode":
        args["word"]=opts.word
    elif opts.action not in ("describe","guide"):
        raw=sys.stdin.buffer.read((1<<20)+1)
        if not 0<len(raw)<=1<<20:
            raise SystemExit("expected 1..1048576 source bytes on stdin")
        args["source"]=raw.decode("utf-8")
        if opts.action=="explain":
            for k in ("at","function"):
                if getattr(opts,k) is not None:
                    args[k]=getattr(opts,k)
    with connect() as client:
        if opts.action=="assemble":
            reply,obj,code=client.fetch(dict(args,mode=opts.mode))
            if opts.area:
                sys.stdout.buffer.write(obj if opts.area=="artifact" else code)
                return
            reply["verified_pages"]=client.pages
        else:
            reply=client.call("hia_local_"+opts.action,args)
        if opts.action=="format" and opts.text:
            sys.stdout.buffer.write(reply["source"].encode())
        else:
            print(json.dumps(reply,sort_keys=True,ensure_ascii=True))


if __name__=="__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as ex:
        print(json.dumps({"status":"rejected","message":str(ex)}),file=sys.stderr)
        raise SystemExit(2)
