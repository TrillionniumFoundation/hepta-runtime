"""Generate symbolic assembly only; never parse, compile or execute HIA."""
import hashlib
import json
from pathlib import Path
from hia_builder import Builder
from limb_primitives import emit_primitives
from kkt_primitives import emit_kkt_primitives
from kkt_validation import emit_validation, emit_common_validation
from kkt_math import emit_math
from kkt_entry import emit_entry
from kkt_layout import EXPORT

def source_bytes():
    b = Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 q147_exact_kkt_v1'
    emit_primitives(b)
    emit_kkt_primitives(b)
    emit_validation(b)
    emit_common_validation(b)
    emit_math(b)
    emit_entry(b)
    raw = ('\n'.join(b.lines) + '\n').encode()
    return raw, {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                 'lines': len(b.lines), 'ssa_values': b.serial,
                 'functions': sum(line.startswith('fn ') for line in b.lines),
                 'export': EXPORT, 'compiler_calls': 0, 'native_calls': 0,
                 'fixture_evaluations': 0, 'solver_calls': 0, 'Actor_calls': 0, 'DP_calls': 0}

if __name__ == '__main__':
    raw, meta = source_bytes()
    path = Path(__file__).with_name('q147_exact_kkt.hepta')
    with path.open('xb') as f: f.write(raw)
    with path.with_suffix('.generation.json').open('x') as f: json.dump(meta, f, sort_keys=True, indent=2); f.write('\n')
    print(json.dumps(meta, sort_keys=True))
