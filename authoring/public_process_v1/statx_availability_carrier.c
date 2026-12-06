// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <errno.h>
#include <stdatomic.h>
#include "statx_availability_carrier.h"
struct hia_runtime_statx_cell { _Atomic unsigned char value; };
static struct hia_runtime_statx_cell global_statx={0};
struct hia_runtime_statx_cell *hia_runtime_statx_global(void){return &global_statx;}
int hia_runtime_statx_load(struct hia_runtime_statx_cell *cell,uint64_t *value){
    if(cell!=&global_statx||!value)return EINVAL;
    *value=atomic_load_explicit(&cell->value,memory_order_relaxed);return 0;
}
int hia_runtime_statx_store(struct hia_runtime_statx_cell *cell,uint64_t value){
    if(cell!=&global_statx||(value!=1&&value!=2))return EINVAL;
    atomic_store_explicit(&cell->value,(unsigned char)value,memory_order_relaxed);return 0;
}
#ifdef HIA_OBSERVATION_AUDIT_OBSERVED
int hia_runtime_statx_set_observed(unsigned int value){
    if(value>2)return EINVAL;
    atomic_store_explicit(&global_statx.value,(unsigned char)value,memory_order_relaxed);return 0;
}
#endif

