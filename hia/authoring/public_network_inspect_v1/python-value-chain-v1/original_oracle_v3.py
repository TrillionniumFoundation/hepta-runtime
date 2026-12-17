#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the unchanged original run() body with fake I/O at one fixed call depth."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import ast
import _json
import hashlib
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

raw = Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(raw).hexdigest() == 'be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2'
code = re.findall(r'const NETWORK_CODE: &str = r#"(.*?)"#;', raw.decode(), re.S)
assert len(code) == 1
module = ast.parse(code[0])
functions = [node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == 'run']
assert len(functions) == 1
original_function_text = ast.get_source_segment(code[0], functions[0])
assert original_function_text
capture = {}


def fake_run(argv, **kwargs):
    assert argv == ['fixed-original-oracle-fixture']
    assert kwargs == {'stdout': -1, 'stderr': -1, 'text': True, 'timeout': 10}
    return SimpleNamespace(returncode=0, stdout=capture['text'], stderr='')


namespace = {'json': json, 'subprocess': SimpleNamespace(PIPE=-1, run=fake_run)}
exec(compile(ast.Module(body=functions, type_ignores=[]), str(sys.argv[1]) + ':original-run', 'exec'), namespace)
original_run = namespace['run']
observed_files = {}
for name, module in [('json', json), ('json.decoder', json.decoder), ('json.scanner', json.scanner), ('_json', _json)]:
    location = getattr(module, '__file__', None)
    if location:
        path = Path(location).resolve(strict=True)
        observed_files[str(path)] = path.read_bytes()
interpreter = Path(sys.executable).resolve(strict=True)
observed_files[str(interpreter)] = interpreter.read_bytes()
profile = {'python_version': sys.version, 'recursion_limit': sys.getrecursionlimit(),
           'default_integer_digits': sys.get_int_max_str_digits(), 'c_json_scanner': str(json.scanner.c_make_scanner),
           'original_function_sha256': hashlib.sha256(original_function_text.encode()).hexdigest(),
           'observed_files': {path: {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()} for path, data in observed_files.items()},
           'complete_transitive_dependency_seal': False, 'in_memory_module_byte_identity_claimed': False,
           'call_context': 'module loop -> unchanged original run -> original json.loads; actual SSH bootstrap context remains unqualified'}
for line in sys.stdin.buffer:
    request = json.loads(line)
    assert set(request) == {'label', 'text', 'integer_digits'} and isinstance(request['text'], str)
    sys.set_int_max_str_digits(request['integer_digits'])
    capture['text'] = request['text']
    result = original_run(['fixed-original-oracle-fixture'])
    assert result['exit_code'] == 0 and result['stderr'] == ''
    stripped = request['text'].strip()
    accepted = not (isinstance(result['data'], str) and result['data'] == stripped)
    negative_zeros = []
    python_dump = None
    if len(stripped) < 20000 and (not accepted or stripped.count('[') + stripped.count('{') < 64):
        if accepted:
            def integer_observer(token):
                if token == '-0':
                    negative_zeros.append(token)
                return int(token)
            json.loads(stripped, parse_int=integer_observer)
        python_dump = json.dumps(result['data'], sort_keys=True, ensure_ascii=True)
    response = {'label': request['label'], 'accepted': accepted, 'stripped': stripped,
                'negative_integer_zeros': len(negative_zeros) if accepted and python_dump is not None else None,
                'python_value_json': python_dump, 'type_name': type(result['data']).__name__,
                'truth': bool(result['data']), 'profile': profile}
    print(json.dumps(response, sort_keys=True, ensure_ascii=True), flush=True)

for path, data in observed_files.items():
    assert Path(path).read_bytes() == data
