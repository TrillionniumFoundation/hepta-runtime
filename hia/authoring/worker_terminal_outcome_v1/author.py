# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author one terminal policy whose outcome comes from the original child.

The original failure domain is preserved. Its previously rejected normal exit
becomes outcome 4 in a separate wire domain; all other policy functions retain
their original syntax trees. Source generation grants no execution authority.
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
AUTHOR_SHA256 = "7039c991afee70f171bfe482afa36c4ef2edac95ecc6c25e39bf78ef8eccba76"
FAILURE_BYTES = 47275
FAILURE_SHA256 = "a39f539add17763fe3be21beab2402c70929ba93e47eeeaf9ccd07fe99960f08"
REQUEST_MAGIC = b"HHTURQ01"
RESULT_MAGIC = b"HHTURS01"
MODULE = "worker_terminal_outcome_policy_v1"
PROFILE = "same-boot-legacy-worker-system-manager-installed-gateway-terminal-development-v1"
MANAGER_SCOPE = "system-manager-installed-gateway-legacy-terminal-v1"
INSTALLATION_PROFILE = "same-boot-system-manager-installed-gateway-development-v1"
COMPILER_SHA256 = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"


def require(condition, message):
    if not condition:
        raise ValueError("terminal outcome author: " + message)


def fixed_source(path, size, digest):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "canonical original input required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    def identity(value):
        return tuple(getattr(value, key) for key in (
            "st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
            "st_size", "st_mtime_ns", "st_ctime_ns"))
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o022
                and before.st_size == size, "original file custody differs")
        raw = os.pread(fd, size + 1, 0)
        require(len(raw) == size and hashlib.sha256(raw).hexdigest() == digest
                and identity(before) == identity(os.fstat(fd)) == identity(path.lstat()),
                "complete original bytes or identity differ")
        return raw
    finally:
        os.close(fd)


def literal_template(author):
    require(len(author) == AUTHOR_BYTES
            and hashlib.sha256(author).hexdigest() == AUTHOR_SHA256,
            "complete original failure author differs")
    tree = ast.parse(author)
    matches = [node for node in tree.body if isinstance(node, ast.Assign)
               and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
               and node.targets[0].id == "SOURCE"]
    require(len(matches) == 1, "unique literal original program required")
    source = ast.literal_eval(matches[0].value)
    require(type(source) is str and source.count("@REQUEST_MAGIC@") == 1
            and source.count("@RESULT_MAGIC@") == 2, "original wire placeholders differ")
    return source


def instantiate(template, request_magic, result_magic):
    return template.replace("@REQUEST_MAGIC@", str(int.from_bytes(request_magic, "little"))).replace(
        "@RESULT_MAGIC@", str(int.from_bytes(result_magic, "little")))


def source_program(author):
    template = literal_template(author)
    original = ast.parse(instantiate(template, b"HHTFRQ01", b"HHTFRS01"))
    functions = {node.name: node for node in original.body if isinstance(node, ast.FunctionDef)}
    require(len(functions) == len(original.body) == 16, "all sixteen original functions required")
    target = functions["domain_outcome"]
    lines = template.splitlines(keepends=True)
    fragment = "".join(lines[target.lineno - 1:target.end_lineno])
    before = "    if code == 0:\n        return 0\n"
    after = "    if code == 0:\n        return 4\n"
    require(fragment.count(before) == 1 and after not in fragment,
            "unique previously rejected normal exit required")
    derived_fragment = fragment.replace(before, after, 1)
    require(derived_fragment.replace(after, before, 1) == fragment,
            "normal-exit change must have an exact inverse")
    derived = "".join(lines[:target.lineno - 1] + [derived_fragment]
                      + lines[target.end_lineno:])
    normalized = ast.parse(instantiate(derived, b"HHTFRQ01", b"HHTFRS01"))
    current = {node.name: node for node in normalized.body if isinstance(node, ast.FunctionDef)}
    require(set(current) == set(functions), "policy function inventory differs")
    for name, node in functions.items():
        expected = ast.parse(derived_fragment).body[0] if name == "domain_outcome" else node
        require(ast.dump(current[name], include_attributes=False)
                == ast.dump(expected, include_attributes=False),
                "unexpected policy function change: " + name)
    return instantiate(derived, REQUEST_MAGIC, RESULT_MAGIC)


def render(program, module):
    from hepta.hia_agent_assembly import render_assembly
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions
    nodes = ast.parse(program).body
    names = {node.name: "f" + str(index) for index, node in enumerate(nodes)}
    signatures = {node.name: ([arg.annotation.id for arg in node.args.args], node.returns.id)
                  for node in nodes}
    total = total_scalar_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({"name": names[node.name],
                          "params": [builder.param(value) for value in builder.params],
                          "returns": [builder.returns], "effects": ["read", "write", "trap"],
                          "entry": "b0", "blocks": builder.blocks})
    document = compact_authoring_cfg({"schema": "hepta.hia.program.v8",
                                      "module": module, "functions": functions})
    return render_assembly(document).encode()


def generate(author, original_hia):
    require(len(original_hia) == FAILURE_BYTES
            and hashlib.sha256(original_hia).hexdigest() == FAILURE_SHA256,
            "complete original failure HIA differs")
    template = literal_template(author)
    reproduced = render(instantiate(template, b"HHTFRQ01", b"HHTFRS01"),
                        "worker_terminal_failure_policy_v1")
    require(reproduced == original_hia, "current author must reproduce every original HIA byte")
    return render(source_program(author), MODULE)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--core-root", type=Path, required=True)
    parser.add_argument("--original-author", type=Path, required=True)
    parser.add_argument("--original-hia", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.core_root.resolve(strict=True)))
    author = fixed_source(args.original_author, AUTHOR_BYTES, AUTHOR_SHA256)
    original_hia = fixed_source(args.original_hia, FAILURE_BYTES, FAILURE_SHA256)
    raw = generate(author, original_hia)
    require(fixed_source(args.original_author, AUTHOR_BYTES, AUTHOR_SHA256) == author
            and fixed_source(args.original_hia, FAILURE_BYTES, FAILURE_SHA256) == original_hia,
            "original source changed during generation")
    with args.output.open("xb") as stream:
        require(stream.write(raw) == len(raw), "short source publication")
        stream.flush()
        os.fsync(stream.fileno())
    print(json.dumps({"path": str(args.output), "bytes": len(raw),
                      "sha256": hashlib.sha256(raw).hexdigest(),
                      "native_target_entries": 0, "lease_release_authorized": False,
                      "live_qualified": False}, sort_keys=True))


if __name__ == "__main__":
    main()
