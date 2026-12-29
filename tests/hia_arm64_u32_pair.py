#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run a distinct, private ARM64 u32 fixture set with reversed workload order."""

from hashlib import sha256
from pathlib import Path
import runpy
import sys


GATE = "847c0c75a22ba77a145201aa410cce37a023b22e29379aef271558f1fc3960a4"
ARM = "07607c6763a4aae97f5817a123e498df1d8ce1d6c7e020ab005c9721b87a33ed"
STDOUT = "f5c9d0d5e538622b2750ac30c072e1bdaa75593a5b4f5bb08fc5085bad29af66"
TARGETS = {"android-u32": (3, 4), "macos-u32": (4,)}


def reviewed(name, pin):
    path = Path(__file__).resolve().with_name(name)
    if path.resolve(strict=True) != path or sha256(path.read_bytes()).hexdigest() != pin:
        raise ValueError("observer source changed")
    return path


def driver():
    reviewed("hia_cross_host_lifecycle.py", GATE)
    path = reviewed("hia_arm64_host_pair.py", ARM)
    stdout = runpy.run_path(str(reviewed("hia_cross_host_stdout.py", STDOUT)))
    program = path.read_text()
    changes = [
        ('GROUPS = {"six": (9,), "small": (0, 1, 2, 3, 4), "large": (5, 6, 7, 8, 10)}',
         'GROUPS = ' + repr(TARGETS)),
        ('    profiles = session.manifest["profile_manifests"]',
         '    require(target == TARGETS[group.split("-")[0]], "u32 target changed")\n'
         '    profiles = session.manifest["profile_manifests"]'),
        ('        started = time.monotonic()',
         '        require(name == {3: "hia_portable_u32_added", 4: "hia_portable_u32_multiplied"}[i]\n'
         '                and len(cases) == 15, "u32 fixture changed")\n'
         '        cases.reverse()\n'
         '        started = time.monotonic()'),
        ('cases=cases, warmup_iterations=0, repetitions=1', 'cases=cases, warmup_iterations=0, repetitions=2'),
        ('choices=("six", "small", "large")', 'choices=("android-u32", "macos-u32")'),
        ('    exec(compile(body, str(path), "exec"), namespace)',
         '    start = body.index("    recovery = parser.add_mutually_exclusive_group()")\n'
         '    end = body.index(\'    parser.add_argument("--mode"\', start)\n'
         '    body = body[:start] + "    parser.set_defaults(resume_after_scene=False, resume_publication=False)\\n" + body[end:]\n'
         '    namespace.update(tracked=stdio["tracked"], finish=stdio["finish"])\n'
         '    exec(compile(stdio["modify"](body), str(path), "exec"), namespace)'),
    ]
    for old, new in changes:
        if program.count(old) != 1:
            raise ValueError("u32 scene source changed")
        program = program.replace(old, new)
    return compile(program, str(path), "exec"), stdout


if __name__ == "__main__":
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("use python3 -IB")
    if any(word.startswith("--resume") for word in sys.argv[1:]):
        raise ValueError("new independent campaign only")
    body, stdio = driver()
    exec(body, dict(__name__="__main__", __file__=__file__, stdio=stdio))
