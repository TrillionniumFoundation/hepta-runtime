"""Emit assembly source only; no ELF build, fixtures, or mathematical evaluation."""
from pathlib import Path
from hia_builder import Builder
from limb_primitives import emit_primitives
from kkt_primitives import emit_copy_and_sign
from secant_support import emit_cmp,emit_decode
from secant_validation import emit_validation
from secant_nodes import emit_nodes
from secant_edges import emit_edges
from secant_backward import emit_backward
from secant_entry import emit_entry

def render():
    b=Builder()
    b.lines[0]='hia-asm.v1 hepta.hia.program.v9 finite_dag_f64_pair_v1'
    emit_primitives(b);emit_copy_and_sign(b)
    emit_cmp(b);emit_decode(b);emit_validation(b)
    emit_nodes(b);emit_edges(b);emit_backward(b);emit_entry(b)
    return '\n'.join(b.lines)+'\n'
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument('--output',required=True)
    a=p.parse_args()
    target=Path(a.output).resolve()
    with target.open('x',encoding='utf-8') as f:f.write(render())
    print(target)
