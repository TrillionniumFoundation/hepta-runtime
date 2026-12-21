"""Create-only symbolic HIA emission; no compiler, assembler or native execution."""
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hia_builder import Builder
from head_primitives import emit_primitives
from head_validate import emit_validation
from head_linear import emit_linear
from head_kernel import emit_kernel
from head_layout import EXPORT, MAX_ROWS, input_bytes, output_bytes


def source_bytes():
    b = Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 exact_f32_q147_f64_h49_safe_argmax_v1'
    emit_primitives(b)
    emit_validation(b)
    emit_linear(b)
    emit_kernel(b)
    raw = ('\n'.join(b.lines) + '\n').encode()
    return raw, {'schema': 'hepta.exact-q147-head.symbolic-emission.v1', 'export': EXPORT,
        'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
        'functions': sum(line.startswith('fn ') for line in b.lines), 'lines': len(b.lines),
        'ssa_values': b.serial, 'maximum_input_bytes': input_bytes(MAX_ROWS),
        'maximum_output_bytes': output_bytes(MAX_ROWS), 'assembler_calls': 0,
        'native_calls': 0, 'reference_calls': 0, 'model_calls': 0, 'training_calls': 0}


if __name__ == '__main__':
    target = Path(__file__).with_name('exact_f32_q147_f64_h49_safe_argmax.hepta')
    report_path = target.with_suffix('.generation.json')
    if target.exists() or report_path.exists():
        raise FileExistsError('single symbolic emission target already exists')
    raw, report = source_bytes()
    with target.open('xb') as stream:
        stream.write(raw)
    with report_path.open('x') as stream:
        json.dump(report, stream, sort_keys=True, indent=2); stream.write('\n')
    print(json.dumps(report, sort_keys=True))
