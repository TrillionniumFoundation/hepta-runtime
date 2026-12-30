# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded client for the HIA local server. Source on stdin, receipt or bytes on stdout."""
import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

TRANSPORT = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"
SERVER = "fb340b9740e70dd454f0431f7b3fc4ec64597104ec595f11719b5c33a24b5ac1"
IMAGE = "e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9"
DESCRIBE, ASSEMBLE, READ = "hia_local_describe", "hia_local_assemble", "hia_local_read"


def digest(raw):
    return sha256(raw).hexdigest()


def check(ok, code):
    if not ok:
        raise ValueError(code)


def pinned(path, pin):
    data = path.read_bytes()
    check(not path.is_symlink() and digest(data) == pin, "incorrect "+path.name)
    return data


class Client:
    def __init__(self, root, home, python=sys.executable):
        root,home = root.resolve(strict=True), home.resolve(strict=True)
        pinned(root/"tools/hia_agent_native_transport.py", TRANSPORT)
        pinned(home/"server.py", SERVER)
        pinned(home/"hia-self-whitespace", IMAGE)
        sys.path.insert(0,str(root))
        from tools.hia_agent_native_transport import MCPStdio
        self.conn = MCPStdio([str(python),"-IBS",str(home/"server.py")], timeout=45,
                             env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        try:
            self.catalog = {x["name"]: x for x in self.conn.list_tools()}
            check(set(self.catalog) == {DESCRIBE, ASSEMBLE, READ}, "tool set")
            self.description = self.call(DESCRIBE,{})
            check(self.description["assembler_sha256"] == IMAGE and self.description["page_bytes"] == 4096
                  and self.description["artifact_execution"] is False, "identity")
            self.pages = 0
        except BaseException:
            self.conn.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.conn.close()

    def call(self, name, args, reject=False):
        result = self.conn.rpc("tools/call", {"name":name, "arguments":args})
        rec = self.conn.protocol_records[-1]
        self.conn.protocol_records.clear()
        check(rec["request"]["id"] == rec["response"]["id"], "correlation")
        value = result["structuredContent"]
        item, = result["content"]
        check(result["isError"] is reject and item["type"] == "text" and json.loads(item["text"]) == value,
              ("bad reply", name, value.get("reason")))
        if reject:
            check(set(value)=={"status","reason"} and value["status"]=="rejected", "partial failure")
        else:
            check(value["status"]=="ok", "unexpected value")
        return value

    def assemble(self, args):
        check(args["mode"] in self.description["modes"], "unsupported mode")
        meta = self.call(ASSEMBLE, args)
        check(meta["assembler_sha256"] == IMAGE and meta["mode"] == args["mode"]
              and meta["source_sha256"] == digest(args["source"].encode())
              and meta["format"] == self.description["modes"][args["mode"]]["format"]
              and meta["sha256"] == meta["areas"]["artifact"]["sha256"]
              and type(meta["generation"]) is int and meta["generation"] > 0 and meta["page_bytes"] == 4096,
              "unbound result")
        return meta

    def read(self, meta, area):
        span = meta["areas"][area]
        size = span["bytes"]
        check(type(size) is int and 0 < size <= 1048576, "size")
        out = bytearray()
        for offset in range(0,size,4096):
            ticket = dict(generation=meta["generation"],sha256=meta["sha256"],area=area,offset=offset)
            page = self.call(READ, ticket)
            self.pages += 1
            raw = b64decode(page["data"], validate=True)
            check(all(page[k] == v for k,v in ticket.items()) and
                  page["area_sha256"] == span["sha256"] and
                  page["bytes"] == len(raw) == min(4096, size-offset) and
                  page["page_sha256"] == digest(raw) and
                  page["next_offset"] == (offset+4096 if offset+4096<size else None), "invalid page")
            out += raw
        check(len(out)==size and digest(out)==span["sha256"], "readback mismatch")
        return bytes(out)

    def fetch(self, args):
        meta = self.assemble(args)
        obj = self.read(meta,"artifact")
        code = None
        if "text" in meta["areas"]:
            code = self.read(meta,"text")
            offset = meta["areas"]["text"]["offset"]
            check(type(offset) is int and offset >= 0 and code == obj[offset:offset+len(code)], "text mismatch")
        return meta, obj, code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("root","home"):
        parser.add_argument("--"+flag, type=Path, required=True)
    parser.add_argument("--mode", required=True)
    parser.add_argument("--area", choices=("receipt","artifact","text"), default="receipt")
    parser.add_argument("--exports", nargs="+")
    parser.add_argument("--max-bytes-per-buffer", type=int)
    args = parser.parse_args()
    raw = sys.stdin.buffer.read(1048577)
    check(0 < len(raw) <= 1048576, "input size")
    params = dict(mode=args.mode, source=raw.decode("utf-8"))
    if args.exports is not None or args.max_bytes_per_buffer is not None:
        params.update(exports=args.exports,max_bytes_per_buffer=args.max_bytes_per_buffer)
    with Client(args.root,args.home) as client:
        receipt, obj, text = client.fetch(params)
        if args.area == "receipt":
            print(json.dumps(receipt, sort_keys=True, indent=2))
        else:
            data = obj if args.area == "artifact" else text
            check(data is not None, "area unavailable")
            sys.stdout.buffer.write(data)


if __name__ == "__main__":
    main()
