"""Generate HIA source text only. Import does not emit or run any program."""
from hia_builder import Builder
from limb_primitives66 import emit_primitives
from rawmass_signed66 import emit_copy_and_sign
from rawmass_product import emit_product
from rawmass_validation import emit_validate
from rawmass_rows import emit_rows
from rawmass_entry import emit_entry

def generate():
    b=Builder()
    b.lines[0]='hia-asm.v1 hepta.hia.program.v9 rawmass_f64_bellman_potential_v1'
    emit_primitives(b)
    emit_copy_and_sign(b)
    emit_product(b)
    emit_validate(b)
    emit_rows(b)
    emit_entry(b)
    return '\n'.join(b.lines)+'\n'
