# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reproduce the fixed Rust START transformation as source data, without launch.

The Rust golden test remains a separate gate. This author checks the complete
original literal and the three complete Rust functions it projects.
"""
from __future__ import annotations
import ast
import hashlib
from pathlib import Path
import re

from author_success import require
from qualification_io import retained_file

START_SHA = 'befcd7774b5a8d8fcb6e930f950a617451cf88c6bf8d60507a4426b533ac78e8'
ORIGINAL_SHA = '62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2'
RUNNER_SHA = '98fbe36bbafc2c6e9b39f2f8410d0993990c5ecdb701838f4415e938187c6bee'
RUST_FUNCTIONS = {
    'bounded': (183, '0aaf0d1ac119bf47498d1f7bb02c7ee83ffcefb7ba1dfc4933e7dd834d3885bc'),
    'unique': (295, '219e160167a2390ad092dbafc25633dd226a75bf8b0de2388844e9ac32651712'),
    'start_code': (1325, '94aa7a59b5254c5e0c64008e13169565c62e5a3a8d97b0dbaecaa0a3056fd954'),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def derive(jobs, implementation):
    text = implementation.decode('utf-8')
    for name, (size, digest) in RUST_FUNCTIONS.items():
        values = re.findall(r'(?ms)^(?:pub\(crate\) )?fn '+name+r'[^\n]*\n.*?^\}\n', text)
        require(len(values) == 1 and len(values[0].encode()) == size
                and sha(values[0].encode()) == digest, 'complete Rust START function differs: '+name)
    matches = re.findall(r'(?ms)^const START_CODE: &str = r#"(.*?)"#;', jobs.decode('utf-8'))
    require(len(matches) == 1 and sha(matches[0].encode()) == ORIGINAL_SHA,
            'complete original START literal differs')
    original = matches[0]
    markers = ["runner = r'''#!/usr/bin/env python3\n", '\n\'\'\'\nrunner_path = job / "runner.py"\n']
    require(all(original.count(marker) == 1 for marker in markers), 'unique original runner boundaries required')
    before, remaining = original.split(markers[0], 1)
    body, after = remaining.split(markers[1], 1)
    runner = '#!/usr/bin/env python3\n'+body+'\n'
    require(sha(runner.encode()) == RUNNER_SHA, 'complete original supervisor differs')
    boundary = 'out = open(job / "stdout.log", "ab", buffering=0)\n'
    require(runner.count(boundary) == runner.count('def pin_workload_cwd():\n')
            == runner.count('\ncwd_owner = None\n') == 1, 'fixed supervisor sections differ')
    prefix = runner.split(boundary, 1)[0]
    cwd = runner.split('def pin_workload_cwd():\n', 1)[1].split('\ncwd_owner = None\n', 1)[0]
    native = prefix+'\ndef pin_workload_cwd():\n'+cwd+'\nraise SystemExit(run_hia_native_read_job())\n'
    generated = (before+"runner = r'''"+native+"'''\nrunner_path = job / \"runner.py\"\n"+after).encode()
    ast.parse(generated)
    require(len(generated) == 25224 and sha(generated) == START_SHA,
            'complete native START source differs')
    return generated


def capture(runtime):
    root = Path(runtime)/'src/mcp/runtime'
    jobs = retained_file(root, 'jobs.rs', 2 << 20)
    implementation = retained_file(root, 'hia_native_read_sources.rs', 1 << 20)
    result = derive(jobs, implementation)
    require(retained_file(root, 'jobs.rs', 2 << 20) == jobs
            and retained_file(root, 'hia_native_read_sources.rs', 1 << 20) == implementation,
            'START source inputs changed')
    return result, {'src/mcp/runtime/jobs.rs': jobs,
                    'src/mcp/runtime/hia_native_read_sources.rs': implementation}
