"""Write symbolic HIA assembly only. No parser, compiler, interpreter or tests."""
from pathlib import Path
import hashlib
import json
from hia_builder import Builder
from limb_primitives import emit_primitives
from screen_program import (emit_order_and_validation, emit_error_preparation,
                            emit_screen_row, emit_entry)


def source_bytes():
    b = Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 f32_f64_stability_screen_v1'
    emit_primitives(b)
    emit_order_and_validation(b)
    emit_error_preparation(b)
    emit_screen_row(b)
    emit_entry(b)
    raw = ('\n'.join(b.lines) + '\n').encode('utf-8')
    metadata = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                'lines': len(b.lines), 'ssa_values': b.serial,
                'operation_lines': sum(' = ' in line for line in b.lines),
                'functions': sum(line.startswith('fn ') for line in b.lines),
                'compiler_invocations': 0, 'interpreter_invocations': 0,
                'native_invocations': 0, 'fixture_evaluations': 0,
                'Actor_calls': 0, 'solver_calls': 0, 'value_DP_passes': 0}
    return raw, metadata


if __name__ == '__main__':
    raw, metadata = source_bytes()
    target = Path(__file__).with_name('f32_f64_stability_screen.hepta')
    with target.open('xb') as stream:
        stream.write(raw)
    print(json.dumps({'source': str(target), **metadata}, sort_keys=True))
