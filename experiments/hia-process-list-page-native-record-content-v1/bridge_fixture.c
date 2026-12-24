// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
#include "record_io_native_bridge.h"
#include <string.h>
int fixture_init(struct hia_runtime_statx_native_anchor *a) {
    return hia_runtime_statx_native_init(a);
}
uint64_t fixture_record(hia_runtime_byte_image record, hia_runtime_byte_image metadata,
    struct hia_runtime_statx_native_anchor *a, const void *input, uint64_t n,
    void *output, uint64_t cap, void *work, uint64_t workcap) {
    return runtime_process_record_io_native(record,metadata,a,input,n,output,cap,work,workcap);
}
/* Private single-call observation of original native HIA effect boundaries.
 * No change to the original entry's input/output/work or return status. The
 * observer may mutate only its own disposable fixture path before the original
 * native bridge performs its next real effect. No syscall is intercepted. */
typedef void (*observer_fn)(uint64_t,uint64_t,uint64_t);
static hia_runtime_byte_image observed_image;
static observer_fn observed_effect;
uint64_t fixture_observed_record(const void *i,uint64_t n,void *o,uint64_t c,void *w,uint64_t z) {
    uint64_t ret=observed_image(i,n,o,c,w,z);
    if(ret==UINT64_C(0xfffffff0) && z>=352 && observed_effect) {
        const unsigned char *p=(const unsigned char*)w+256;
        uint64_t seq,kind,dest;
        if(!memcmp(p,"PJIOA001",8)) {
            memcpy(&seq,p+8,8);memcpy(&kind,p+16,8);memcpy(&dest,p+32,8);
            observed_effect(seq,kind,dest);
        }
    }
    return ret;
}
void fixture_set_observer(hia_runtime_byte_image image,observer_fn effect) {
    observed_image=image;observed_effect=effect;
}
