# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Select unchanged statement ranges from the original retirement owner."""
import ast
import copy


def select(raw):
    module = ast.parse(raw)
    functions = [n for n in module.body if isinstance(n, ast.FunctionDef)
                 and n.name == 'retire_unobserved']
    if len(functions) != 1:
        raise ValueError('original retirement owner missing')
    original = functions[0]
    if len(original.body) != 7 or not isinstance(original.body[6], ast.Try):
        raise ValueError('original retirement owner structure changed')
    body = original.body[6].body
    if len(body) != 16 or not isinstance(body[4], ast.If):
        raise ValueError('original retirement publication branch changed')
    creation = body[4]
    if ast.unparse(creation.test) != 'retained is None' or len(creation.body) != 8:
        raise ValueError('original absent-fence branch changed')
    selected = []
    for name, arguments, statements in (
            ('_retirement_publish_fence_raw', ['raw'], creation.body[3:7]),
            ('_retirement_resync_fence_raw', ['retained_fd', 'lock_fd'], body[6:9])):
        function = ast.FunctionDef(name=name,
            args=ast.arguments(posonlyargs=[], args=[ast.arg(arg=s) for s in arguments],
                               kwonlyargs=[], kw_defaults=[], defaults=[]),
            body=copy.deepcopy(statements), decorator_list=[], returns=None, type_comment=None)
        selected.append(function)
    selected_module = ast.fix_missing_locations(ast.Module(body=selected, type_ignores=[]))
    return (ast.unparse(selected_module) + '\n').encode()
