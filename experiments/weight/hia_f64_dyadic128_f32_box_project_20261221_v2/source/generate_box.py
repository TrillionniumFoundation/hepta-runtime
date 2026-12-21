"""One symbolic source emission; no compiler, reference, or native execution."""
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hia_builder import Builder
from limb_primitives import emit_primitives
from kkt_primitives import emit_copy_and_sign
from common_math import emit_decoders
from common_f32 import emit_search
from box_kernel import emit_validation, emit_coordinate, emit_entry
from box_layout import EXPORT, OUTPUT_BYTES, MAX_INPUT_BYTES


def source_bytes():
    b = Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 f64_dyadic128_f32_box_project_v2'
    emit_primitives(b)
    emit_copy_and_sign(b)
    emit_decoders(b)
    emit_search(b)
    emit_validation(b)
    emit_coordinate(b)
    emit_entry(b)
    raw = ('\n'.join(b.lines)+'\n').encode()
    return raw, {'schema':'hepta.f64-dyadic128-f32box.symbolic-source.v2',
        'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),'export':EXPORT,
        'max_input_bytes':MAX_INPUT_BYTES,'output_bytes':OUTPUT_BYTES,
        'functions':sum(x.startswith('fn ') for x in b.lines),
        'lines':len(b.lines),'ssa_values':b.serial,
        'assembly_calls':0,'native_calls':0,'model_calls':0,'training_steps':0}


if __name__ == '__main__':
    raw, report = source_bytes()
    out = Path(__file__).with_name('f64_dyadic128_f32_box_project.hepta')
    with out.open('xb') as f: f.write(raw)
    with out.with_suffix('.generation.json').open('x') as f:
        json.dump(report,f,sort_keys=True,indent=2); f.write('\n')
    print(json.dumps(report,sort_keys=True))
