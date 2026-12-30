# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind a read-only, fixed HIA tutor to a private one-session MCP process."""
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys


ROOT = Path(__file__).resolve().parent
CLI = ROOT/"experiments/hia_agent_teach/teach.py"
LIMIT = 1 << 20
ACTIONS = {f"hia_local_{action}": action for action in ("guide","opcode","explain","diagnose","format")}
SOURCE = {"type":"string","minLength":1,"maxLength":LIMIT,
          "description":"Literal UTF-8 HIA source. No paths or binary request headers."}
WORD = r"^[A-Za-z][A-Za-z0-9._]{0,127}$"
IDENT = r"^[A-Za-z_][A-Za-z0-9_]{0,127}$"


def tools(schema):
    instructions = {
        "guide":"Start here. Read verified HIA syntax, an editable example, and opcode names.",
        "opcode":"Look up the typed contract, effects and traps for one HIA opcode.",
        "explain":"Read signatures and effects. Optionally inspect a function or original one-based line.",
        "diagnose":"Get source-located diagnostics and suggestions. Inspect accepted before editing. "
                   "The client must validate hashes, review intent and apply changes explicitly.",
        "format":"Render verified HIA as v2. Returns text only after canonical Core and idempotence checks.",
    }
    common = schema({"source":SOURCE})
    args = {"guide":schema({}), "opcode":schema({"word":{"type":"string","pattern":WORD}}),
            "explain":schema({"source":SOURCE,"function":{"type":"string","pattern":IDENT},
                              "at":{"type":"integer","minimum":1,"maximum":LIMIT}},["source"]),
            "diagnose":common, "format":common}
    return [{"name":name,"description":instructions[mode],"inputSchema":args[mode],
             "annotations":{"readOnlyHint":True,"destructiveHint":False,"openWorldHint":False}}
            for name,mode in ACTIONS.items()]


def verify_tutor(verify, manifest_sha):
    lock=ROOT/"teach.sha256"
    verify(lock,manifest_sha)
    for line in lock.read_text(encoding="ascii").splitlines():
        pin,name=line.split("  ")
        file=ROOT/name
        for parent in file.parents:
            if parent==ROOT:
                break
            st=parent.lstat()
            if (parent.is_symlink() or not parent.is_dir() or st.st_uid!=os.getuid()
                    or st.st_mode & 0o077):
                raise RuntimeError("private directories required")
        verify(file,pin)


def restrict_worker():
    # Host parsing needs the Python stdlib, so this is distinct from the existing
    # libseccomp profile for the native assembler. The server is single-threaded.
    for key,value in ((resource.RLIMIT_CORE,0), (resource.RLIMIT_CPU,10),
                      (resource.RLIMIT_AS,384<<20), (resource.RLIMIT_STACK,8<<20),
                      (resource.RLIMIT_NOFILE,32), (resource.RLIMIT_FSIZE,0)):
        resource.setrlimit(key,(value,value))


def call(name, args, *, need, verify, manifest_sha, digest, dumps, line_limit):
    need(type(args) is dict,"arguments")
    action=ACTIONS[name]
    argv=[sys.executable,"-IBS",str(CLI),action]
    raw=b""
    if action=="guide":
        need(not args,"arguments")
    elif action=="opcode":
        need(set(args)=={"word"} and type(args["word"]) is str
             and re.fullmatch(WORD,args["word"]),"arguments")
        argv.append(args["word"])
    else:
        keys={"source","at","function"} if action=="explain" else {"source"}
        need(set(args)<=keys and type(args.get("source")) is str and args["source"],"arguments")
        raw=args["source"].encode("utf-8")
        need(len(raw)<=LIMIT,"input_size")
        if "at" in args:
            need(type(args["at"]) is int and 1<=args["at"]<=LIMIT,"arguments")
            argv.extend(["--at",str(args["at"])])
        if "function" in args:
            need(type(args["function"]) is str and re.fullmatch(IDENT,args["function"]),"arguments")
            argv.extend(["--function",args["function"]])
        argv.append("-")  # Only stdin. Never append a request path or a client-specified command.
    verify_tutor(verify,manifest_sha)
    child=subprocess.run(argv,input=raw,cwd=ROOT,env={"LC_ALL":"C","PATH":""},capture_output=True,
                         timeout=15,preexec_fn=restrict_worker)
    need(not child.stderr and child.returncode in (0,2),"tutor_rejected")
    need(0<len(child.stdout)<=line_limit//2,"tutor_output_limit")
    value=json.loads(child.stdout.decode("utf-8"))
    need(type(value) is dict and value.get("schema")=="hepta.hia.tutor.v1"
         and value.get("ok") is (child.returncode==0)
         and value.get("safety_certificate") is False and value.get("deployment_authority") is False,
         "tutor_output")
    if raw:
        need(value.get("source_sha256")==digest(raw) and value.get("source_bytes")==len(raw)
             and value.get("accepted") is (child.returncode==0),"source_identity")
    if child.returncode:
        need(action=="diagnose","use_diagnose")
        need("diagnostic" in value and value["advice"]["automatic_edit"] is False,"diagnostic")
    if action=="format":
        need(value["canonical_core_bytes_equal"] is True and value["idempotent"] is True
             and value["formatted_sha256"]==digest(value["source"].encode()),"format_identity")
    value.update(status="ok",operation=action,tutor_sha256=manifest_sha)
    encoded=dumps(value)
    need(len(encoded)+len(dumps(encoded))+4096<=line_limit,"tutor_output_limit")
    return value
