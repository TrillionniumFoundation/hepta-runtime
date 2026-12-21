"""Single create-only symbolic emission; no assembler, native, or model calls."""
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hia_builder import Builder
from r4_primitives import emit_primitives
from r4_kernel import emit_validation, emit_coordinate, emit_entry
from r4_layout import EXPORT, INPUT_BYTES, OUTPUT_BYTES


def source_bytes():
    b = Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 full196_f64_radius4_v1'
    emit_primitives(b)
    emit_validation(b)
    emit_coordinate(b)
    emit_entry(b)
    raw = ('\n'.join(b.lines) + '\n').encode()
    return raw, {'schema': 'hepta.full196-f64-r4.symbolic-emission.v1',
        'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'export': EXPORT,
        'input_bytes': INPUT_BYTES, 'output_bytes': OUTPUT_BYTES,
        'functions': sum(line.startswith('fn ') for line in b.lines), 'lines': len(b.lines),
        'ssa_values': b.serial, 'assembler_calls': 0, 'native_calls': 0,
        'reference_calls': 0, 'model_calls': 0, 'training_calls': 0}


if __name__ == '__main__':
    out = Path(__file__).with_name('full196_f64_radius4.hepta')
    if out.exists() or out.with_suffix('.generation.json').exists():
        raise FileExistsError('symbolic emission is create-only')
    raw, report = source_bytes()
    with out.open('xb') as handle:
        handle.write(raw)
    with out.with_suffix('.generation.json').open('x') as handle:
        json.dump(report, handle, sort_keys=True, indent=2); handle.write('\n')
    print(json.dumps(report, sort_keys=True))
