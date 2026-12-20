"""Generate new symbolic HIA text only; never compile or execute any kernel."""
import hashlib
import json
from pathlib import Path
from hia_builder import Builder
from limb_primitives import emit_primitives
from kkt_primitives import emit_copy_and_sign
from common_validation import emit_validation
from common_math import emit_decoders,emit_failure,emit_endpoints,emit_comparison
from common_f32 import emit_search,emit_f32_report
from common_entry import emit_entry
from common_layout import EXPORT,MAX_STATES,MAX_COMPARISONS,MAX_INPUT_BYTES,OUTPUT_BYTES

def source_bytes():
    b=Builder()
    b.lines[0]='hia-asm.v1 hepta.hia.program.v9 terminal_common_interval_v1'
    emit_primitives(b)
    # Only exact signed-limb helpers are reused. No Q147 entry or proof emitted.
    emit_copy_and_sign(b)
    emit_validation(b);emit_decoders(b);emit_failure(b);emit_endpoints(b)
    emit_comparison(b);emit_search(b);emit_f32_report(b);emit_entry(b)
    raw=('\n'.join(b.lines)+'\n').encode()
    return raw,{'schema':'hepta.common-interval.symbolic-source.v1',
        'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
        'lines':len(b.lines),'ssa_values':b.serial,
        'functions':sum(x.startswith('fn ') for x in b.lines),
        'export':EXPORT,'max_states':MAX_STATES,'max_comparisons':MAX_COMPARISONS,
        'max_input_bytes':MAX_INPUT_BYTES,'output_bytes':OUTPUT_BYTES,
        'HIA_parse_compile_calls':0,'native_calls':0,'fixture_evaluations':0,
        'model_calls':0,'solver_calls':0,'Actor_calls':0,'DP_calls':0,
        'preparation_only':True}

if __name__=='__main__':
    raw,meta=source_bytes()
    dst=Path(__file__).with_name('terminal_common_interval.hepta')
    with dst.open('xb') as f:f.write(raw)
    with dst.with_suffix('.generation.json').open('x') as f:
        json.dump(meta,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps(meta,sort_keys=True))
