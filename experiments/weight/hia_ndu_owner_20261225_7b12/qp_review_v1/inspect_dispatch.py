# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Inspect current symbol resolution and dispatch pointers without any dot call."""
import os
for key in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
    os.environ[key]='1'
import ctypes
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
from inspect_backend import pin


def main():
    started,cpu=time.monotonic(),time.process_time()
    here=Path(__file__).resolve().parent
    recorded=json.loads((here/'CURRENT_BACKEND_OBSERVATION.json').read_bytes())
    import numpy as np
    from threadpoolctl import threadpool_info
    pools=threadpool_info()
    assert len(pools)==1 and pools[0]['architecture']=='SkylakeX' and pools[0]['num_threads']==1
    path=Path(pools[0]['filepath'])
    assert pin(path)==recorded['threadpools'][0]['binary']
    extension=Path(np._core._multiarray_umath.__file__)
    assert pin(extension)==recorded['numpy_multiarray_binary']
    library,module=ctypes.CDLL(str(path)),ctypes.CDLL(str(extension))
    selected=ctypes.c_void_p.in_dll(library,'gotoblas').value
    expected=ctypes.addressof(ctypes.c_char.in_dll(library,'gotoblas_SKYLAKEX'))
    assert selected==expected
    target=ctypes.cast(library.dgemv_t_SKYLAKEX,ctypes.c_void_p).value
    # Offset independently observed in the exact pinned cblas_dgemv disassembly.
    assert ctypes.c_void_p.from_address(selected+0x398).value==target
    assert ctypes.cast(module.scipy_cblas_dgemv64_,ctypes.c_void_p).value==ctypes.cast(library.scipy_cblas_dgemv64_,ctypes.c_void_p).value
    symbols=subprocess.run(['nm','-D','-S',str(path)],check=True,capture_output=True).stdout
    entries={}
    for line in symbols.decode().splitlines():
        parts=line.split()
        if len(parts)==4 and parts[-1] in ('dgemv_t_SKYLAKEX','scipy_cblas_dgemv64_','gotoblas_SKYLAKEX'):
            entries[parts[-1]]=dict(file_virtual_address=int(parts[0],16),bytes=int(parts[1],16))
    assert len(entries)==3
    disassemblies={}
    for name in ('scipy_cblas_dgemv64_','dgemv_t_SKYLAKEX'):
        raw=subprocess.run(['objdump','-d','--disassemble='+name,str(path)],check=True,capture_output=True).stdout
        target_file=here/'reference'/('installed_'+name+'.asm')
        with target_file.open('xb') as handle:handle.write(raw)
        disassemblies[name]=dict(file=target_file.name,**pin(target_file))
    result=dict(schema='hepta.policy159.current-double-gemv-dispatch.v1',completed=True,
        source=pin(__file__),backend_observation=pin(here/'CURRENT_BACKEND_OBSERVATION.json'),
        binary=pin(path),numpy_extension=pin(extension),symbols=entries,disassemblies=disassemblies,
        current_gotoblas_is_SKYLAKEX=True,current_gemv_t_slot_matches_named_symbol=True,
        gemv_t_slot_byte_offset=0x398,numpy_dependency_symbol_matches_library=True,
        declared_input_layout=dict(delta_shape=[3,53],delta_C_strides=[424,8],phi_shape=[53],phi_stride=8),
        source_inferred_blas_call=dict(order='ColMajor',transpose=True,m=53,n=3,lda=53,alpha=1,beta=0),
        current_metadata_only=True,actual_dot_path_traced=False,historical_backend_identity_proved=False,
        whole_machine_refinement_proved=False,new_Actor_calls=0,new_QP_queries=0,new_DP_calls=0,
        explicit_dot_invocations=0,new_scientific_native_calls=0,new_worlds=0,
        self_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started)
    raw=json.dumps(result,sort_keys=True,separators=(',',':')).encode()
    with (here/'CURRENT_DISPATCH_OBSERVATION.json').open('xb') as handle:
        handle.write(raw);handle.flush();os.fsync(handle.fileno())
    print(raw.decode())


if __name__=='__main__':
    main()
