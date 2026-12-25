# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Allowlist own review source, metadata and hashes; exclude scientific bodies."""
import hashlib
import json
from pathlib import Path


def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()


def main():
    here=Path(__file__).resolve().parent
    review=json.loads((here/'INDEPENDENT_REVIEW.json').read_bytes())
    assert review['completed'] and review['review_source']==pin((here/'review_fp64.py').read_bytes())
    urls={
        'numpy_2_3_5_matmul.c.src':'https://github.com/numpy/numpy/blob/v2.3.5/numpy/_core/src/umath/matmul.c.src',
        'openblas_0_3_30_gemv.c':'https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/interface/gemv.c',
        'openblas_0_3_30_KERNEL.SKYLAKEX':'https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/kernel/x86_64/KERNEL.SKYLAKEX',
        'openblas_0_3_30_KERNEL.HASWELL':'https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/kernel/x86_64/KERNEL.HASWELL',
        'openblas_0_3_30_dgemv_t_4.c':'https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/kernel/x86_64/dgemv_t_4.c'}
    identities={name:dict(url=url,**pin((here/'reference'/name).read_bytes())) for name,url in urls.items()}
    (here/'REFERENCE_IDENTITIES.json').write_bytes(encoded(dict(schema='hepta.policy159.review-reference-pins.v1',
        sources=identities,upstream_and_disassembly_bodies_excluded=True)))
    names=['CURRENT_BACKEND_OBSERVATION.json','CURRENT_DISPATCH_OBSERVATION.json','INDEPENDENT_REVIEW.json']
    observations=[json.loads((here/name).read_bytes()) for name in names]
    costs=dict(schema='hepta.policy159.review-costs.v1',recorded_self_cpu_seconds=sum(x['self_cpu_seconds'] for x in observations),
        recorded_wall_seconds_sum=sum(x['wall_seconds'] for x in observations),
        fenv_native_metadata_calls=2,new_scientific_native_calls=0,new_Actor_calls=0,new_dot_calls=0,
        new_QP_queries=0,new_DP_calls=0,new_gradients=0,new_worlds=0,
        exact_sparse_certificate_products=114639,compilation_and_uninstrumented_inspection_cost=None,
        full_search_cost_complete=False,source_receipts={name:pin((here/name).read_bytes()) for name in names})
    (here/'COSTS.json').write_bytes(encoded(costs))
    selected=['REVIEW.md','fenv_probe.c','inspect_backend.py','inspect_dispatch.py','review_fp64.py',
        'publish_package.py',*names,'REVIEW_INTENT.json','REFERENCE_IDENTITIES.json','COSTS.json']
    base='experiments/weight/hia_ndu_owner_20261225_7b12/qp_review_v1/'
    files=[dict(local=str(here/name),repository_path=base+name,**pin((here/name).read_bytes())) for name in selected]
    manifest=dict(schema='hepta.wsp.publish-allowlist.v1',repository='hepta-runtime',files=files,
        count=len(files),bytes=sum(x['bytes'] for x in files),scope='independent QP and conditional binary64 certificate review plus current read-only CPU metadata',
        scientific_bodies_excluded=True,shared_library_binaries_excluded=True,reference_bodies_excluded=True,
        source_exact512_package_unchanged=True,production_applied=False,historical_fenv_attestation=False)
    target=here/'PUBLISH_MANIFEST_QP_REVIEW_V1.json'
    with target.open('xb') as handle:handle.write(encoded(manifest))
    print(json.dumps(dict(manifest=str(target),**pin(target.read_bytes()),files=len(files),payload_bytes=manifest['bytes']),sort_keys=True))


if __name__=='__main__':main()
