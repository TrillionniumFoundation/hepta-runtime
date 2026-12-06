#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Append private postspawn loans to a complete, fixed OwnedChild translation unit."""
import argparse
import hashlib
import json
from pathlib import Path

ORIGINAL = dict(bytes=17559, sha256='dd5e15b08d60a0f8528536205951283e5af8bdecb25a6f2985269534905e664d')
APPEND = b'''
/* Private postspawn loan; the complete preceding OwnedChild TU is unchanged. */
#include "pool_postspawn_native_bridge.h"
uint64_t runtime_pool_owned_child_postspawn_loan_native(struct pool_owned_child_native *c,
    const struct pool_owned_child_images **images,struct hia_runtime_statx_native_anchor **anchor,
    const struct pool_owned_child_capability **child,uint64_t *signal_fd_present) {
    if(images)*images=NULL;
    if(anchor)*anchor=NULL;
    if(child)*child=NULL;
    if(signal_fd_present)*signal_fd_present=0;
    if(!images || !anchor || !child || !signal_fd_present || !oc_valid(c))return POOL_INVALID;
    uint64_t count=atomic_load_explicit(&c->requests,memory_order_relaxed);
    do{if(count==UINT64_MAX)return OC_RESOURCE;}
    while(!atomic_compare_exchange_weak_explicit(&c->requests,&count,count+1,memory_order_acq_rel,memory_order_relaxed));
    *images=&c->images;*anchor=c->anchor;*child=&c->child;*signal_fd_present=c->signal_fd!=0;
    return 0;
}
uint64_t runtime_pool_owned_child_postspawn_reaped_native(struct pool_owned_child_native *c) {
    if(!oc_valid(c) || atomic_load_explicit(&c->requests,memory_order_acquire)==0)return POOL_INVALID;
    atomic_store_explicit(&c->reaped,1,memory_order_release);return 0;
}
uint64_t runtime_pool_owned_child_postspawn_release_native(struct pool_owned_child_native *c) {
    if(!oc_valid(c))return POOL_INVALID;
    uint64_t count=atomic_load_explicit(&c->requests,memory_order_acquire);
    do{if(count==0)return POOL_INVALID;}
    while(!atomic_compare_exchange_weak_explicit(&c->requests,&count,count-1,memory_order_acq_rel,memory_order_acquire));
    return 0;
}
'''


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def derive(original):
    assert pin(original) == ORIGINAL
    assert b'runtime_pool_owned_child_postspawn_' not in original
    result = original + APPEND
    assert result[:-len(APPEND)] == original and result[-len(APPEND):] == APPEND
    return result, dict(schema='hia.pool-postspawn.owned-child-private-loan-projection.v1',
        original=ORIGINAL, append=pin(APPEND), result=pin(result), complete_original_TU_inverse_exact=True,
        original_methods_unchanged=True, request_count_retained_through_loan=True,
        quiescent_teardown_precondition_unchanged=True, component_behavior_qualified=False,
        public_pool_qualified=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    original=args.original.read_bytes();result,proof=derive(original)
    args.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    (args.output/'pool_owned_child_postspawn_access.c').write_bytes(result)
    (args.output/'PROJECTION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
    assert args.original.read_bytes()==original
    print(json.dumps(dict(status='PASS',source_only=True,**pin(result))))


if __name__=='__main__':main()
