#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read original command and text expressions without running a collector."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')

import ast
import hashlib
from pathlib import Path
import re
from types import SimpleNamespace

ORIGINAL_SHA256 = 'be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2'


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def load_reference(path):
    raw = Path(path).read_bytes()
    assert identity(raw)['sha256'] == ORIGINAL_SHA256
    matches = re.findall(r'const NETWORK_CODE: &str = r#"(.*?)"#;', raw.decode(), re.S)
    assert len(matches) == 1
    code = matches[0]
    module = ast.parse(code)
    functions = [node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == 'run']
    assert len(functions) == 1
    calls = [node for node in ast.walk(functions[0]) if isinstance(node, ast.Call) and ast.unparse(node.func) == 'subprocess.run']
    assert len(calls) == 1
    keywords = {item.arg: ast.unparse(item.value) for item in calls[0].keywords}
    assert keywords == {'stdout': 'subprocess.PIPE', 'stderr': 'subprocess.PIPE', 'text': 'True', 'timeout': '10'}
    strips = {}
    for node in ast.walk(functions[0]):
        if isinstance(node, ast.Call) and not node.args and not node.keywords:
            rendered = ast.unparse(node)
            if rendered in ('p.stdout.strip()', 'p.stderr.strip()'):
                strips[rendered] = compile(ast.Expression(node), str(path) + ':' + rendered, 'eval')
    assert set(strips) == {'p.stdout.strip()', 'p.stderr.strip()'}
    branches = [node for node in module.body if isinstance(node, ast.If)]
    assert len(branches) == 1 and ast.unparse(branches[0].test) == "sys.platform == 'linux'"
    catalog = {}
    for platform, body in ((1, branches[0].body), (2, branches[0].orelse)):
        assignments = [node for node in body if isinstance(node, ast.Assign)
                       and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                       and node.targets[0].id == 'result']
        assert len(assignments) == 1 and isinstance(assignments[0].value, ast.Dict)
        records = []
        for key, value in zip(assignments[0].value.keys, assignments[0].value.values):
            assert isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == 'run'
            assert len(value.args) == 1 and not value.keywords
            argv = ast.literal_eval(value.args[0])
            assert isinstance(argv, list) and argv and all(isinstance(item, str) and item and '\0' not in item for item in argv)
            records.append({'key': ast.literal_eval(key), 'argv': argv, 'timeout_seconds': 10})
        catalog[platform] = records
    assert len(catalog[1]) == 4 and len(catalog[2]) == 3
    return {'original': identity(raw), 'network_code': identity(code.encode()),
            'catalog': catalog, 'strip_expressions': strips, 'raw': raw, 'code': code}


def original_strip(reference, text, stream='stdout'):
    assert isinstance(text, str) and stream in ('stdout', 'stderr')
    result = eval(reference['strip_expressions']['p.' + stream + '.strip()'],
                  {'__builtins__': {}}, {'p': SimpleNamespace(stdout=text, stderr=text)})
    assert isinstance(result, str)
    return result
