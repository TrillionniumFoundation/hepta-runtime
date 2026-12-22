# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Select unchanged directory-walk and final-component creation functions."""
import ast
import re


def select(reference, private_reference):
    match = re.search(r'const PRIVATE_DIRECTORY_CODE: &str = r#"(.*?)"#;', private_reference.decode(), re.S)
    if match is None:
        raise ValueError('original embedded directory owner missing')
    selected = []
    for raw, name in ((match.group(1), 'private_job_directory'), (reference, '_retirement_open_job')):
        nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == name]
        if len(nodes) != 1:
            raise ValueError('original directory function missing: ' + name)
        selected.extend(nodes)
    return (ast.unparse(ast.Module(body=selected, type_ignores=[])) + '\n').encode()
