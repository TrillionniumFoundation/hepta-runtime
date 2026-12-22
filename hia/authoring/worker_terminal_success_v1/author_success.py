# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit successful terminal policy; the original failure author stays fixed.

This source author changes the domain-outcome function and protocol domain.
The original binding, log, kernel, retention and output functions are retained.
It does not authorize an invocation, observe a kernel object or release a lease.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

AUTHOR_BYTES = 9988
AUTHOR_SHA = "7039c991afee70f171bfe482afa36c4ef2edac95ecc6c25e39bf78ef8eccba76"
FAILURE_SOURCE_BYTES = 47275
FAILURE_SOURCE_SHA = "a39f539add17763fe3be21beab2402c70929ba93e47eeeaf9ccd07fe99960f08"
PROFILE = "same-boot-native-read-system-manager-owned-parent-success-sudo-n-development-v1"
MANAGER_SCOPE = "system-manager-owned-parent-success-sudo-n-v1"
REQUEST_MAGIC = b"HHTSRQ01"
RESULT_MAGIC = b"HHTSRS01"
COMPILER_SHA = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
MODULE = "worker_terminal_success_policy_v1"
SUCCESS_OUTCOME = '''def domain_outcome(s:readbuf) -> u64:
    if word(s, 96) != 0 or word(s, 104) != 0:
        return 0
    if word(s, 112) != 0 or word(s, 120) != 0:
        return 0
    return 4
'''


def require(value, message):
    if not value:
        raise ValueError("explicit successful terminal source: " + message)


def fixed_source(path, size, sha256):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        identity=lambda value:(value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,
            value.st_nlink,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1
            and before.st_uid in (0,os.geteuid()) and not before.st_mode&0o022
            and before.st_size==size and identity(path.lstat())==identity(before),
            "fixed source object differs")
        raw=os.pread(fd,size+1,0)
        require(len(raw)==size and hashlib.sha256(raw).hexdigest()==sha256
            and identity(os.fstat(fd))==identity(before) and identity(path.lstat())==identity(before),
            "complete original source changed")
        return raw
    finally:os.close(fd)


def literal_template(author):
    require(len(author) == AUTHOR_BYTES and hashlib.sha256(author).hexdigest() == AUTHOR_SHA,
            "original failure author differs")
    tree = ast.parse(author)
    assignments = [node for node in tree.body if isinstance(node, ast.Assign)
        and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "SOURCE"]
    require(len(assignments) == 1, "unique original literal source required")
    value = ast.literal_eval(assignments[0].value)
    require(type(value) is str and value.count("@REQUEST_MAGIC@") == 1
            and value.count("@RESULT_MAGIC@") == 2, "original source placeholders differ")
    return value


def instantiate(template, request_magic, result_magic):
    return template.replace("@REQUEST_MAGIC@", str(int.from_bytes(request_magic,"little"))).replace(
        "@RESULT_MAGIC@", str(int.from_bytes(result_magic,"little")))


def source_program(author):
    template = literal_template(author)
    original = instantiate(template, b"HHTFRQ01", b"HHTFRS01")
    tree = ast.parse(original)
    functions = {node.name:node for node in tree.body if isinstance(node,ast.FunctionDef)}
    require(len(functions) == len(tree.body) == 16 and "domain_outcome" in functions,
            "complete original sixteen policy functions required")
    target = functions["domain_outcome"]
    lines = template.splitlines(keepends=True)
    replacement = lines[:target.lineno-1] + [SUCCESS_OUTCOME] + lines[target.end_lineno:]
    derived = "".join(replacement)
    # Compare in the old protocol domain so the only AST change is the outcome.
    normalized = ast.parse(instantiate(derived,b"HHTFRQ01",b"HHTFRS01"))
    actual = {node.name:node for node in normalized.body if isinstance(node,ast.FunctionDef)}
    require(set(actual) == set(functions), "policy functions disappeared or were added")
    for name,node in functions.items():
        if name != "domain_outcome":
            require(ast.dump(actual[name],include_attributes=False) ==
                    ast.dump(node,include_attributes=False), "original policy function changed: " + name)
    require(ast.dump(actual["domain_outcome"],include_attributes=False) ==
            ast.dump(ast.parse(SUCCESS_OUTCOME).body[0],include_attributes=False),
            "success outcome predicate differs")
    return instantiate(derived,REQUEST_MAGIC,RESULT_MAGIC)


def render(program, module):
    from hepta.hia_agent_assembly import render_assembly
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    nodes = ast.parse(program).body
    names = {node.name:"f"+str(i) for i,node in enumerate(nodes)}
    signatures = {node.name:([a.annotation.id for a in node.args.args],node.returns.id)
                  for node in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node,names,signatures,total)
        builder.statements(node.body)
        functions.append({"name":names[node.name],"params":[builder.param(v) for v in builder.params],
            "returns":[builder.returns],"effects":["read","write","trap"],
            "entry":"b0","blocks":builder.blocks})
    document = compact_authoring_cfg({"schema":"hepta.hia.program.v8",
        "module":module,"functions":functions})
    return render_assembly(document).encode()


def generate(author, original_hia):
    require(len(original_hia) == FAILURE_SOURCE_BYTES
            and hashlib.sha256(original_hia).hexdigest() == FAILURE_SOURCE_SHA,
            "original tracked failure HIA source differs")
    template = literal_template(author)
    reproduced = render(instantiate(template,b"HHTFRQ01",b"HHTFRS01"),"worker_terminal_failure_policy_v1")
    require(reproduced == original_hia, "original author no longer reproduces every HIA byte")
    return render(source_program(author),MODULE)


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--core-root",type=Path,required=True)
    parser.add_argument("--original-author",type=Path,required=True)
    parser.add_argument("--original-hia",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    # The caller captures these fixed source inputs and the complete Core domain.
    sys.path.insert(0,str(args.core_root))
    raw=generate(fixed_source(args.original_author,AUTHOR_BYTES,AUTHOR_SHA),
        fixed_source(args.original_hia,FAILURE_SOURCE_BYTES,FAILURE_SOURCE_SHA))
    with args.output.open("xb") as stream:stream.write(raw)
    print(json.dumps({"path":str(args.output),"bytes":len(raw),
        "sha256":hashlib.sha256(raw).hexdigest(),"native_target_entries":0,
        "lease_release_authorized":False,"live_qualified":False},sort_keys=True))


if __name__=="__main__":main()
