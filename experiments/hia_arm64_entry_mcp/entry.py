# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local explicit single-entry binding. Does not invoke or link the returned object."""
import json
from pathlib import Path
import re
import subprocess

import binding
import typed

NAME = "hia_arm64_bind_entry"
ROOT = Path(__file__).resolve().parent
MAX = 1 << 20
CEILING = (1 << 53)-1
ALIAS = r"hia_[a-z0-9_]{1,59}"


def fields():
    return {
        "source":{"type":"string","minLength":1,"maxLength":MAX},
        "target":{"type":"string","enum":[typed.TARGET]},
        "original_sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},
        "entry":{"type":"string","enum":["f0"]},
        "alias":{"type":"string","pattern":"^"+ALIAS+"$"},
        "available_stack":{"type":"integer","minimum":binding.STACK,"maximum":CEILING},
    }


def catalog(api):
    return {"name":NAME,"inputSchema":api.schema(fields()),
            "description":"Give a private Linux AArch64 three-buffer f0 one explicit public alias in a "
                          "new object. Requires a registered source and a prior hia_arm64_object digest. "
                          "No execution, replacement or automatic selection."}


def describe():
    return dict(name=NAME,target=typed.TARGET,binder=binding.TOOL,example=dict(
        target=typed.TARGET,source=(ROOT/"probe.txt").read_text(encoding="utf-8"),
        original_sha256=binding.TEST_OBJECT,entry="f0",alias="hia_probe",available_stack=binding.STACK),
        discovery="Call hia_arm64_object first. Review the known interface and use its sha256 for original_sha256.",
        scope="Fixed Hepta and Runtime source/object pairs and the arithmetic example only.",
        output="ELF64 REL. Read via hia_cross_read. The original stays local. An alias adds no new code.",
        abi="Linux little-endian AAPCS64 LP64. uint32_t alias(const uint8_t*,uint64_t,uint8_t*,uint64_t,uint8_t*,uint64_t)",
        assumptions="Three disjoint live byte spans with byte lengths. Caller supplies aligned SP and remaining "
                    "stack after caller frames. The tool cannot measure remaining stack or guarantee valid "
                    "addresses, application data, or termination. Preserve direct calls and x16 depth accounting.",
        execution=False)


def records():
    # Both indexes are checked against the kit manifest before this module is loaded and at use.
    table = {(binding.PROBE,binding.TEST_OBJECT)}
    for name in ("targets.json","evidence.json"):
        table.update((src,vals[0]) for src,vals in json.loads((ROOT/name).read_bytes()).items())
    return table


class Guest:
    @staticmethod
    def guest(tool,packet):
        result = subprocess.run(["/usr/bin/qemu-aarch64",tool],input=packet,cwd=ROOT,
                                capture_output=True,timeout=12,env=typed.ENV,preexec_fn=typed.limits)
        binding.need(result.returncode == 0 and not result.stderr,"binder refused")
        return result.stdout


def produce(api,session,args):
    api.need(type(args) is dict and set(args) == set(fields()) and args["target"] == typed.TARGET
             and args["entry"] == "f0" and type(args["alias"]) is str
             and re.fullmatch(ALIAS,args["alias"]) and type(args["source"]) is str
             and type(args["available_stack"]) is int and binding.STACK <= args["available_stack"] <= CEILING
             and type(args["original_sha256"]) is str and re.fullmatch("[a-f0-9]{64}",args["original_sha256"]),
             "entry_arguments")
    raw = args["source"].encode()
    api.need(0 < len(raw) <= MAX, "source")
    source_id = binding.digest(raw)
    stamp = args["original_sha256"]
    approved = records()
    api.need((source_id,stamp) in approved,"entry_pair")
    kind = binding.profile(raw)
    api.need(kind in ("direct","owned"),"entry_profile")
    original,meta = typed.emit(api,raw)
    api.need(binding.digest(original) == stamp and not meta["exports"],"entry_original")
    tool = ROOT/"hia-bind"
    api.verify(tool,binding.TOOL)
    out,bound = binding.bind(Guest,tool,approved,raw,original,args["alias"].encode("ascii"),
                             args["entry"],args["available_stack"])
    text = meta["areas"]["text"]
    code = out[text["offset"]:text["offset"]+text["bytes"]]
    api.need(binding.digest(code) == text["sha256"],"entry_text")
    stamp_out = binding.digest(out)
    areas = dict(artifact=dict(offset=0,bytes=len(out),sha256=stamp_out),text=text)
    session.current = areas,out
    return dict(status="ok",generation=session.generation,page_bytes=api.PAGE,source_sha256=source_id,
                assembler_sha256=typed.IMAGE,binder_sha256=binding.TOOL,original_sha256=stamp,
                sha256=stamp_out,areas=areas,target=typed.TARGET,format="elf64-rel",entry="f0",
                functions=meta["functions"],exports=1,public=[args["alias"]],public_list_complete=True,
                artifact_execution=False,program_proved=False,stack_measured=False,profile=kind,
                stack_bound=bound,available_stack=args["available_stack"],
                cumulative_arena_bytes=4194288 if kind == "owned" else None,
                decision=dict(action="Bind",body_unchanged=True,proof="none",speed_measured=False))
