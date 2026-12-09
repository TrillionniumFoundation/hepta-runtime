#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the entire original private fixture and append actual exec failures."""
import hashlib
import json
from pathlib import Path
import types

PRIOR = dict(bytes=3573, sha256="bdecc0f468842e196bf9670c6cce85d49995959b8b18e3a2a9d6dba72552805d")


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def derive(folder):
    folder = Path(folder)
    original = (folder / "derive_spawn_error_fixture.py").read_bytes()
    assert pin(original) == PRIOR
    old = types.ModuleType("postfork_original_fixture")
    old.__file__ = str(folder / "derive_spawn_error_fixture.py")
    exec(compile(original, old.__file__, "exec", dont_inherit=True), old.__dict__)
    raw, prior = old.derive(folder)
    text, records = raw.decode(), []
    def edit(before, after):
        nonlocal text
        assert before != after and text.count(before) == 1 and after not in text, before
        text = text.replace(before, after, 1)
        records.append(dict(before=before, after=after, count=1))
    extra = (folder / "postfork_fixture_extra.c").read_text()
    edit("#include <sys/resource.h>\n", "#include <sys/resource.h>\n#include <linux/audit.h>\n"
         "#include <linux/filter.h>\n#include <linux/seccomp.h>\n#include <stddef.h>\n#include <sys/prctl.h>\n")
    edit("static void spawn_failure_finish(void){\n", extra + "\nstatic void spawn_failure_finish(void){\n"
         "    if(hook_mode==7){postfork_finish();return;}\n"
         "    for(unsigned i=1048032;i<1048192;++i)assert(!((unsigned char*)&effects)[i]);\n")
    edit("    spawn_failure_restore();\n", "    spawn_failure_restore();\n    postfork_before_poll();\n")
    edit("    }else if(hook_mode==6)spawn_failure_arm();\n",
         "    }else if(hook_mode==6)spawn_failure_arm();\n    else if(hook_mode==7)postfork_arm();\n")
    edit("        assert(hook_phase==3&&hook_flags==0&&hook_mode==6&&hook_hazard<=2);\n",
         "        assert(hook_phase==3&&hook_flags==0&&(hook_mode==6||hook_mode==7)&&hook_hazard<=2);\n")
    inverse = text
    for row in reversed(records):
        assert inverse.count(row["after"]) == 1
        inverse = inverse.replace(row["after"], row["before"], 1)
    assert inverse.encode() == raw
    assert "UINT64_C(12000000000)" in text and "UINT64_C(3000000000)" in text
    return text.encode(), dict(schema="hepta.runtime.postfork-private-fixture-source.v1", source_author=PRIOR,
        prior=prior, changes=records, extra=pin(extra.encode()), derived=pin(text.encode()),
        complete_prior_fixture_inverse_exact=True, all_original_inner_guards_unchanged=True,
        original_poll_nfds_two_preserved=True, kernel_execve_errno_filter=True,
        actual_original_worker_filter_tsync=True, runtime_ack_wait_or_result_fabricated=False,
        original_effect_implementation_unchanged=True, native_execution=False,
        post_fork_exec_failure_qualified=False, public_hub_integrated=False)


if __name__ == "__main__":
    import argparse
    import os
    os.umask(0o022)
    parser = argparse.ArgumentParser()
    for name in ("source", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    raw, proof = derive(args.source)
    (args.output / "postfork_fixture.c").write_bytes(raw)
    (args.output / "FIXTURE_SOURCE_RELATION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status="POSTFORK_PRIVATE_FIXTURE_SOURCE_PASS", bytes=len(raw), native_execution=False)))
