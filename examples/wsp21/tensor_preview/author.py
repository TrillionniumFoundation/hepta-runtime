"""Generate bounded integer HIA checks of IEEE binary32 parameter images."""

import ast
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent


def document(toolchain):
    sys.path.insert(0, str(Path(toolchain).resolve(strict=True)))
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg

    class Signed(Builder):
        def expr(self, node):
            if isinstance(node, ast.Constant):
                return self.c(node.value, 'bool' if type(node.value) is bool else 'i64')
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.FloorDiv, ast.Mod)):
                return self.op('int.div.checked' if isinstance(node.op, ast.FloorDiv)
                               else 'int.rem.checked',
                               [self.expr(node.left), self.expr(node.right)], 'i64')
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == 'length':
                    return self.cast(self.op('buffer.len', [self.expr(node.args[0])], 'usize'), 'i64')
                if node.func.id == 'byte':
                    buf, index = [self.expr(x) for x in node.args]
                    return self.cast(self.op('buffer.load', [buf, self.cast(index, 'usize')], 'u8'), 'i64')
            return super().expr(node)

    nodes = ast.parse((ROOT / 'kernel.author').read_text()).body
    names = {node.name: node.name for node in nodes}
    signatures = {node.name: ([a.annotation.id for a in node.args.args], node.returns.id)
                  for node in nodes}
    functions = []
    for node in nodes:
        builder = Signed(node, names, signatures)
        builder.statements(node.body)
        functions.append(dict(name=node.name, params=[builder.param(x) for x in builder.params],
                              returns=[builder.returns], effects=['read', 'write', 'trap'],
                              entry='b0', blocks=builder.blocks))
    return compact_authoring_cfg(dict(schema='hepta.hia.program.v8',
                                     module='wsp21_f32_guard', functions=functions))
