# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explain an explicit register plan without replacing the session's current proposal."""
from struct import iter_unpack,unpack
import subprocess

import native
from native import BIND,COMPARE,DESCRIBE,LEAF,PAGE,PROFILE,READ,ROOT,Refusal,digest,need
from backend import ENV,limits
import five

EXPLAIN = "hia_arm64_explain_plan"
MESSAGES = (
    ("accepted","Both assemblers agree. Check the plan against its source before selection."),
    ("size","Use 17 to 4096 ASCII bytes including LF after ret."),
    ("dialect","Begin with HIAREG02 followed by one space."),
    ("arity","Use an arity from 1 to 6 and one space before the export name."),
    ("symbol","Start with an ASCII letter. Continue with letters, digits or underscores."),
    ("header_end","Use a 1 to 63 byte export name followed by LF."),
    ("return","End with the single line ret followed by LF."),
    ("budget","Use at most 128 instructions before ret."),
    ("mnemonic_format","Use one instruction name, at most seven bytes, then a space."),
    ("unknown_operation","Use an operation from the leaf.operations list."),
    ("operand","Use a single space and a W register such as w0."),
    ("register","Only w0 through w9 are available."),
    ("undefined","Read an argument or a previously written register."),
    ("immediate","Supply an unsigned decimal immediate after a single space."),
    ("decimal","Use at most ten decimal digits with no sign or suffix."),
    ("leading_zero","Remove leading zeros. Write zero as 0."),
    ("u32","Use a value from 0 to 4294967295."),
    ("line_end","End this instruction with LF immediately after its last operand."),
    ("imm12","Use 0 to 4095 or put the full constant in a spare register with lit."),
    ("imm5","Use 0 to 31 for an immediate shift."),
    ("condition","Use cmp before an unsigned comparison. tst.1 supplies eq and ne only."),
    ("missing_return","Finish with ret followed by LF."),
)


def catalog():
    tools = native.catalog()
    fields = next(t for t in tools if t["name"]==LEAF)["inputSchema"]["properties"]
    args = dict(target=fields["target"],plan=dict(type="string",minLength=1,maxLength=4097))
    tools.append(dict(name=EXPLAIN,description="Get the first HIAREG02 diagnostic or the exact encoded "
                      "instruction words. Does not select a candidate or change the current generation.",
                      inputSchema=dict(type="object",properties=args,required=list(args),additionalProperties=False)))
    return tools


class Backend(native.Backend):
    def describe(self):
        info = super().describe()
        info["plan_help"] = dict(name=EXPLAIN,checker=self.pins["hia-explain"],
            position="Zero-based UTF-8 byte offset. Line and byte column start at one. EOF is allowed.",
            example=dict(target=five.TARGETS[0],plan="HIAREG02 2 sum\nadd w0 w0 w3\nret\n"),
            next_tool=LEAF,scope="Syntax and encoding. No equivalence check, optimization or execution.")
        return info

    def explain(self,args):
        src = args["plan"].encode("utf-8")
        path = ROOT/"hia-explain"
        need(not path.is_symlink() and digest(path.read_bytes())==self.pins[path.name],"checker")
        p = subprocess.run(["/usr/bin/qemu-aarch64",path],input=src,capture_output=True,timeout=12,
                           cwd=ROOT,env=ENV,preexec_fn=limits)
        need(not p.returncode and not p.stderr and 56<=len(p.stdout)<=1084,"diagnosis")
        stamp,code,at,steps,mask,flags,aux = unpack("<8s6Q",p.stdout[:56])
        body = p.stdout[56:]
        need(stamp==b"HIADIAG2" and code<len(MESSAGES) and steps<=128 and mask<1024 and flags<=2
             and at<=len(src) and len(body)==(0 if code else aux),"checker_output")
        key,hint = MESSAGES[code]
        result = dict(status="ok",accepted=code==0,source_sha256=digest(src),target=args["target"],
            checker_sha256=self.pins[path.name],code=key,advice=hint,
            defined=[f"w{i}" for i in range(10) if mask&(1<<i)],completed=steps,
            flags=["none","tst.1","cmp"][flags],artifact_execution=False,program_proved=False)
        if code:
            prefix = src[:at]
            result.update(byte_offset=at,line=1+prefix.count(b"\n"),byte_column=at-prefix.rfind(b"\n"))
            if code==12:
                result["register"] = f"w{aux}"
            if code in (18,19):
                result["immediate"] = aux
            return result
        obj,meta = self.emit_leaf(args["plan"],args["target"])
        section = meta["areas"]["text"]
        start = section["offset"]
        need(len(body)==section["bytes"] and obj[start:start+len(body)]==body,"encoding_disagrees")
        result.update(public=meta["public"],object_sha256=meta["sha256"],text_sha256=digest(body),
                      words=[f"0x{n:08x}" for n, in iter_unpack("<I",body)])
        return result
