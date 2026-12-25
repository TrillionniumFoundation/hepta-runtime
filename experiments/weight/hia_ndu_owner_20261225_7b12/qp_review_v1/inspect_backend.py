# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Current read-only backend/fenv evidence, never a historical attestation."""
import os
for key in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS',
            'VECLIB_MAXIMUM_THREADS','BLIS_NUM_THREADS'):
    os.environ[key]='1'
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import platform
import sys
import time


def pin(path):
    raw=Path(path).read_bytes()
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--library',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    started,cpu=time.monotonic(),time.process_time()
    assert platform.machine()=='x86_64' and sys.byteorder=='little'
    library=ctypes.CDLL(str(args.library.resolve()))
    function=library.hepta_review_fenv
    function.argtypes=[];function.restype=ctypes.c_uint64
    def mode():
        word=function();mxcsr=word&0xffffffff;cw=word>>32
        return dict(mxcsr=mxcsr,x87_control=cw,mxcsr_rounding=(mxcsr>>13)&3,
            x87_rounding=(cw>>10)&3,flush_to_zero=bool(mxcsr&(1<<15)),
            denormals_are_zero=bool(mxcsr&(1<<6)))
    before=mode()
    import numpy as np
    from threadpoolctl import threadpool_info
    pools=threadpool_info()
    after=mode()
    assert np.__version__=='2.3.5'
    for pool in pools:
        pool['binary']=pin(pool['filepath'])
        pool['library_basename']=Path(pool.pop('filepath')).name
    multiarray=np._core._multiarray_umath
    compiled=np.__config__.CONFIG
    config_blas=compiled['Build Dependencies']['blas']
    result=dict(schema='hepta.policy159.current-cpu-backend-observation.v1',completed=True,
        scope='fresh metadata-only process; not a saved fenv or binary attestation of prior scientific runs',
        source=pin(__file__),probe_source=pin(Path(__file__).with_name('fenv_probe.c')),
        probe_binary=pin(args.library),python_version=sys.version,numpy_version=np.__version__,
        numpy_multiarray_binary=pin(multiarray.__file__),threadpools=pools,
        numpy_build_blas={k:config_blas[k] for k in ('name','version','openblas configuration')},
        cpu_baseline=multiarray.__cpu_baseline__,cpu_dispatch=multiarray.__cpu_dispatch__,
        enabled_cpu_features=sorted(k for k,v in multiarray.__cpu_features__.items() if v),
        before_numpy_import=before,after_numpy_import=after,
        observed_RNE_and_gradual_underflow=all(v['mxcsr_rounding']==v['x87_rounding']==0
            and not v['flush_to_zero'] and not v['denormals_are_zero'] for v in (before,after)),
        numerical_model_or_dot_products=0,new_Actor_calls=0,new_QP_queries=0,new_DP_calls=0,
        fenv_native_metadata_calls=2,new_scientific_native_calls=0,new_worlds=0,
        historical_fenv_proved=False,backend_universal_error_bound_proved=False,
        self_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started,
        compilation_CPU_not_instrumented=True)
    raw=json.dumps(result,sort_keys=True,separators=(',',':')).encode()
    with args.output.open('xb') as handle:
        handle.write(raw);handle.flush();os.fsync(handle.fileno())
    print(raw.decode())


if __name__=='__main__':
    main()
