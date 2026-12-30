# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local single-client MCP stdio. Only the pinned HIA executable processes source."""
from base64 import b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
BIN = ROOT/"hia-self-whitespace"
IMAGE = "e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9"
LIMITS = "f44e1ad2bca8dc41041061dc075e94f9d4421b20d329438b5b9df031eb6d0c26"
PAGE = 4096
MIB = 1 << 20
LINE = 7*MIB
VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
MODES = {
    "elf": (b"", "elf64-rel"), "flat": (b"", "flat"),
    "exec-wide": (b"", "elf64-exec"), "v6-elf": (b"HBV1", "elf64-rel"),
    "bounded-flat": (b"HBR1", "flat"), "exports": (b"", "elf64-rel"),
    "core-elf": (b"HBJ1", "elf64-rel"), "core-exports": (b"HBJ1", "elf64-rel"),
    "nominal-core": (b"HBC0", "core-json"), "nominal-elf": (b"HBC1", "elf64-rel")}
EXPLICIT = {"exports", "core-exports"}
DESCRIBE, ASSEMBLE, READ = "hia_local_describe", "hia_local_assemble", "hia_local_read"
IDENT = r"^[A-Za-z_][A-Za-z_0-9]{0,127}$"
HEX = r"^[0-9a-f]{64}$"


def digest(raw):
    return sha256(raw).hexdigest()


def verify(path, pin):
    st = path.lstat()
    if (not path.is_file() or path.is_symlink() or st.st_uid != os.getuid() or st.st_mode & 0o022
            or digest(path.read_bytes()) != pin):
        raise RuntimeError("untrusted local installation")


def dumps(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def unique(fields):
    obj = dict(fields)
    if len(fields) != len(obj):
        raise ValueError("duplicate key")
    return obj


def reject_number(_):
    raise ValueError("nonfinite number")


def schema(fields, required=None):
    return {"type":"object", "properties":fields, "required":list(fields) if required is None else required,
            "additionalProperties":False}


TOOLS = [
    {"name":DESCRIBE, "description":"Read HIA mode, source, paging, lifetime and verification limits.",
     "inputSchema":schema({})},
    {"name":ASSEMBLE, "description":"Assemble exact HIA source in memory. Invalidates the previous result. "
         "No paths, command lines, implicit fallback or execution. Use hia_local_read for bytes.",
     "inputSchema":dict(schema({
         "mode":{"type":"string", "enum":list(MODES)},
         "source":{"type":"string", "minLength":1, "maxLength":MIB, "description":"Literal UTF-8 HIA source, not a path."},
         "exports":{"type":"array", "items":{"type":"string", "pattern":IDENT},
                    "minItems":1, "maxItems":256, "uniqueItems":True},
         "max_bytes_per_buffer":{"type":"integer", "minimum":1, "maximum":MIB}},
         ["mode","source"]), **{"if":{"properties":{"mode":{"enum":sorted(EXPLICIT)}}},
         "then":{"required":["exports","max_bytes_per_buffer"]},
         "else":{"not":{"anyOf":[{"required":["exports"]},{"required":["max_bytes_per_buffer"]}]}}})},
    {"name":READ, "description":"Read one exact 4096-byte page or its shorter tail. Start at byte offset zero. "
         "Bind generation and SHA-256 to the entire current artifact even when requesting text.",
     "inputSchema":schema({"generation":{"type":"integer","minimum":1},
                           "sha256":{"type":"string","pattern":HEX},
                           "area":{"type":"string","enum":["artifact","text"]},
                           "offset":{"type":"integer","minimum":0,"multipleOf":PAGE}})}
]
EXAMPLE = ("hia-asm.v1 hepta.hia.program.v8 example\nexports(work)\n"
           "fn work(x:u32) -> (u32) effects() entry(s)\nblock s(x:u32)\n  ret(x)\nend\n")


def describe():
    return dict(status="ok", assembler_sha256=IMAGE, platform="Linux x86-64", artifact_execution=False,
                modes={key:dict(format=fmt, explicit_exports=key in EXPLICIT,
                                input=("composite JSON" if head.startswith(b"HBC") else
                                       "basic Core JSON" if head == b"HBJ1" else
                                       "v6 HIA text" if head == b"HBV1" else "v1/v2 HIA text"))
                       for key,(head,fmt) in MODES.items()},
                example={"mode":"elf","source":EXAMPLE}, page_bytes=PAGE, wire_bytes=MIB,
                json_wire_bytes=MIB//4, result_bytes=MIB, line_bytes=LINE,
                wire_rule="UTF-8 bytes plus fixed native framing and explicit export metadata.",
                lifetime="One result per process. An assembly attempt drops the old result even on refusal.",
                read_rule="Pass generation and whole sha256, area artifact or text, offset 0 then next_offset. "
                          "Check page and area hashes. End when next_offset is null.",
                trust="Native assembly and structural checks only. No proof of source correctness or safe execution.")


class Refusal(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise Refusal(code)


def wire(args):
    need(type(args) is dict, "arguments")
    mode = args.get("mode")
    need(type(mode) is str and mode in MODES, "mode")
    required = {"mode","source"} | ({"exports","max_bytes_per_buffer"} if mode in EXPLICIT else set())
    need(set(args) == required and type(args["source"]) is str and args["source"], "arguments")
    raw = args["source"].encode("utf-8")
    head, fmt = MODES[mode]
    is_json = head in (b"HBJ1", b"HBC0", b"HBC1")
    limit = MIB//4 if is_json else MIB
    need(len(raw) <= limit, "input_size")
    if is_json:
        need(raw.lstrip(b" \n\r\t").startswith(b"{"), "expected_json")
    else:
        # Never expose native binary protocols, especially the self-rebuild frame, through text.
        need(raw.lstrip(b" \n\r\t").startswith((b"hia-asm.v1", b"hia-asm.v2", b"#")), "expected_assembly")
    if mode in EXPLICIT:
        names, bound = args["exports"], args["max_bytes_per_buffer"]
        need(type(bound) is int and 1 <= bound <= MIB and type(names) is list and 1 <= len(names) <= 256
             and all(type(n) is str and re.fullmatch(IDENT,n) for n in names)
             and len(set(names)) == len(names), "exports")
        head += b"HBE1"+struct.pack("<I", bound)+b"exports("+",".join(names).encode("ascii")+b")\n"
    need(len(head)+len(raw) <= limit, "input_size")
    return raw, head+raw, fmt


def layout(data, fmt):
    """Read the emitted ELF section table. Return a span, never execute it."""
    need(0 < len(data) <= MIB, "output_size")
    if fmt == "core-json":
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_number)
        need(type(obj) is dict and str(obj.get("schema","")).startswith("hepta.hia.program."), "format")
        return None
    if fmt == "flat":
        need(not data.startswith(b"\x7fELF"), "format")
        return (0, len(data))
    need(len(data) >= 64, "format")
    hdr = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    need(hdr[0][:7] == b"\x7fELF\x02\x01\x01" and hdr[2:4] == (62,1) and hdr[8] == 64, "format")
    if fmt == "elf64-exec":
        need(hdr[1] == 2, "format")
        return None
    pos, step, count, names = hdr[6], hdr[11], hdr[12], hdr[13]
    need(hdr[1] == 1 and step == 64 and 0 < names < count <= 64 and 64 <= pos
         and pos+count*step == len(data), "format")
    rows = [struct.unpack_from("<IIQQQQIIQQ", data, pos+i*step) for i in range(count)]
    i, n = rows[names][4:6]
    need(rows[names][1] == 3 and 64 <= i < i+n <= pos, "format")
    table = data[i:i+n]
    spans = [(r[4],r[5]) for r in rows if table[r[0]:r[0]+6] == b".text\0" and r[1:3] == (1,6)]
    need(len(spans)==1 and 64 <= spans[0][0] < sum(spans[0]) <= pos, "format")
    return spans[0]


class Session:
    def __init__(self, limited):
        self.limited = limited
        self.state = 0
        self.generation = 0
        self.current = None

    def assemble(self, args):
        self.current = None
        self.generation += 1
        raw, data, fmt = wire(args)
        verify(BIN, IMAGE)
        child = self.limited(BIN, data, build=True, mib=128)
        need(not child.stderr and (not child.returncode or not child.stdout), "native_output")
        need(child.returncode == 0, {2:"native_rejected",3:"native_capacity"}.get(child.returncode,"native_failure"))
        out = child.stdout
        span = layout(out, fmt)
        summary = {"artifact":{"offset":0, "bytes":len(out), "sha256":digest(out)}}
        if span is not None:
            start,n = span
            summary["text"] = {"offset":start, "bytes":n, "sha256":digest(out[start:start+n])}
        self.current = (summary, out)
        return dict(status="ok", generation=self.generation, sha256=summary["artifact"]["sha256"],
                    mode=args["mode"], format=fmt, assembler_sha256=IMAGE, source_sha256=digest(raw),
                    wire_sha256=digest(data), wire_bytes=len(data), page_bytes=PAGE, areas=summary)

    def read(self, args):
        need(type(args) is dict and set(args) == {"generation","sha256","area","offset"}, "arguments")
        need(self.current is not None, "no_artifact")
        summary,out = self.current
        need(type(args["generation"]) is int and args["generation"] == self.generation
             and args["sha256"] == summary["artifact"]["sha256"], "stale")
        area, offset = args["area"], args["offset"]
        need(type(area) is str and area in summary, "area")
        item = summary[area]
        need(type(offset) is int and 0 <= offset < item["bytes"] and offset % PAGE == 0, "offset")
        end = min(offset+PAGE, item["bytes"])
        start = item["offset"]
        chunk = out[start+offset:start+end]
        return dict(status="ok", generation=self.generation, sha256=args["sha256"], area=area, offset=offset,
                    area_sha256=item["sha256"], page_sha256=digest(chunk), bytes=len(chunk),
                    data=b64encode(chunk).decode("ascii"), next_offset=end if end < item["bytes"] else None)

    def call(self, name, args):
        try:
            if name == ASSEMBLE:
                value = self.assemble(args)
            elif name == READ:
                value = self.read(args)
            else:
                need(args == {}, "arguments")
                value = describe()
        except Refusal as ex:
            value = dict(status="rejected", reason=str(ex))
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, struct.error):
            value = dict(status="rejected", reason="invalid_or_unavailable")
        return {"structuredContent":value, "content":[{"type":"text","text":dumps(value)}],
                "isError":value["status"] != "ok"}

    def process(self, msg):
        if type(msg) is not dict or msg.get("jsonrpc") != "2.0" or type(msg.get("method")) is not str:
            return failure(None, -32600, "Invalid request")
        method, params = msg["method"], msg.get("params",{})
        if "id" not in msg:
            if self.state == 1 and method == "notifications/initialized" and type(params) is dict:
                self.state = 2
            return None
        rid = msg["id"]
        if type(rid) not in (int, str) or type(rid) is str and len(rid)>256:
            return failure(None, -32600, "Invalid request")
        if type(params) is not dict:
            return failure(rid, -32602, "Invalid params")
        if method == "initialize":
            requested = params.get("protocolVersion")
            if self.state or type(requested) is not str or type(params.get("clientInfo")) is not dict or type(params.get("capabilities")) is not dict:
                return failure(rid, -32602, "Invalid initialization")
            self.state = 1
            result = {"protocolVersion":requested if requested in VERSIONS else VERSIONS[0],
                      "serverInfo":{"name":"hia-local-bridge","version":"1.0.0"},
                      "capabilities":{"tools":{"listChanged":False}}}
        elif method == "ping":
            result = {}
        elif self.state != 2:
            return failure(rid, -32002, "Not initialized")
        elif method == "tools/list" and not set(params)-{"_meta"}:
            result = {"tools":TOOLS}
        elif method == "tools/call" and params.get("name") in (DESCRIBE, ASSEMBLE, READ) and not set(params)-{"name","arguments","_meta"}:
            result = self.call(params["name"], params.get("arguments", {}))
        elif method in ("tools/list","tools/call"):
            return failure(rid, -32602, "Invalid tool or params")
        else:
            return failure(rid, -32601, "Method not found")
        return {"jsonrpc":"2.0","id":rid,"result":result}


def failure(rid, code, message):
    return {"jsonrpc":"2.0","id":rid,"error":{"code":code,"message":message}}


def main():
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode or not sys.flags.no_site:
        raise SystemExit("use python3 -IBS server.py")
    if ROOT.stat().st_uid != os.getuid() or ROOT.stat().st_mode & 0o077:
        raise SystemExit("require private directory")
    verify(BIN, IMAGE)
    verify(ROOT/"limits.py", LIMITS)
    sys.path.append(str(ROOT))
    from limits import limited
    session = Session(limited)
    while line := sys.stdin.buffer.readline(LINE+1):
        if len(line)>LINE:
            while line and not line.endswith(b"\n"):
                line = sys.stdin.buffer.readline(LINE+1)
            response = failure(None, -32600, "Input limit")
        else:
            try:
                msg = json.loads(line.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_number)
            except (UnicodeError, ValueError, RecursionError):
                response = failure(None, -32700, "Parse error")
            else:
                response = session.process(msg)
        if response is not None:
            print(dumps(response), flush=True)


if __name__ == "__main__":
    main()
