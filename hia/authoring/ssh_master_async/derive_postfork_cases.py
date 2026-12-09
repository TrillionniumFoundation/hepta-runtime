#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep all fifty-three original cases and add nine real post-fork failures."""
import ast
import hashlib
import json
from pathlib import Path
import types

PRIOR = dict(bytes=4180, sha256="c6ddc26ab6d40b9e32fec1ff22676bc089cb573122aba80735b86b89dfb0b3da")


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def derive(runtime, folder):
    folder = Path(folder)
    raw = (folder / "derive_spawn_error_cases.py").read_bytes()
    assert pin(raw) == PRIOR
    old = types.ModuleType("postfork_all_original_cases")
    old.__file__ = str(folder / "derive_spawn_error_cases.py")
    exec(compile(raw, old.__file__, "exec", dont_inherit=True), old.__dict__)
    original, prior = old.derive(runtime, folder)
    source = original["qualify_spawn_error_cases.py"]
    text, records = source.decode(), []
    extra = (folder / "postfork_case_extra.py").read_text()
    node = next(n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == "worker")
    lines = text.splitlines(keepends=True)
    worker = "".join(lines[node.lineno - 1:node.end_lineno])
    def edit(before, after):
        nonlocal text
        assert before != after and text.count(before) == 1 and after not in text, before
        text = text.replace(before, after, 1)
        records.append(dict(before=before, after=after, count=1))
    edit(worker, extra.rstrip("\n") + "\n")
    edit('"trace=execve,clone,clone3,fork,vfork,setpgid,getpgrp,getpid,prctl,pipe2,fcntl,dup3,read,write,close,prlimit64,getrlimit,setrlimit,"',
         '"trace=execve,clone,clone3,fork,vfork,setpgid,getpgrp,getpid,getppid,prctl,seccomp,pipe2,fcntl,dup3,read,write,close,prlimit64,getrlimit,setrlimit,"')
    edit('    assert report["status"] == "ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED"\n',
         '    assert report["status"] == "POSTFORK_NINE_CASES_EXECUTED"\n')
    edit('assert observed["status"] == "ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED" and not observed["cleanup_errors"]',
         'assert observed["status"] == "POSTFORK_NINE_CASES_EXECUTED" and not observed["cleanup_errors"]')
    edit('report.update(status="ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED", passed=len(observed["cases"]),',
         'report.update(status="POSTFORK_NINE_CASES_EXECUTED", passed=len(observed["cases"]),')
    inverse = text
    for row in reversed(records):
        assert inverse.count(row["after"]) == row["count"]
        inverse = inverse.replace(row["after"], row["before"])
    assert inverse.encode() == source
    def method(body, name):
        return next(n for n in ast.parse(body).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert "timeout=110)" in text and "self.process.wait(timeout=8)" in text
    for name in ("verify_trace", "prequeue_hook", "trace_lines"):
        assert ast.dump(method(source, name), include_attributes=False) == ast.dump(method(text, name), include_attributes=False)
    values = dict(original, **{"qualify_postfork_cases.py": text.encode()})
    return values, dict(schema="hepta.runtime.postfork-case-source.v1", prior=prior, source_author=PRIOR,
        original_twelve_program=pin(values["qualify_prequeue_original.py"]),
        original_thirty_two_program=pin(values["qualify_prequeue_cases.py"]),
        original_nine_program=pin(source), additional_program=pin(text.encode()), extra=pin(extra.encode()),
        changes=records, complete_prior_additional_program_inverse_exact=True,
        original_fifty_three_programs_byte_exact=True, original_private_namespace_and_finally_unchanged=True,
        original_all_time_limits_unchanged=True, additional_cases=9, actual_native_qualified=False,
        post_fork_exec_failure_qualified=False, public_hub_integrated=False)


if __name__ == "__main__":
    import argparse
    import os
    os.umask(0o022)
    parser = argparse.ArgumentParser()
    for name in ("runtime", "source", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    values, proof = derive(args.runtime, args.source)
    for name, raw in values.items():
        (args.output / name).write_bytes(raw)
    (args.output / "CASE_SOURCE_RELATION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status="POSTFORK_CASE_SOURCE_PASS", products=len(values), additional_cases=9, native_execution=False)))
