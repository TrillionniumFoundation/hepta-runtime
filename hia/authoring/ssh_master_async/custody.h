/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_ROOT_CUSTODY_H
#define HIA_ROOT_CUSTODY_H
#include "effects.h"
#define HIA_ROOT_CUSTODY_BYTES 1048576u
#define HIA_ROOT_CUSTODY_VIEW_BYTES 147840u
struct hia_root_custody { _Alignas(16) unsigned char bytes[HIA_ROOT_CUSTODY_BYTES]; };
struct hia_root_custody_view {
    uint64_t magic,self,status,root,worker,parent,calls,code,parent_span,workspace_bytes,output_bytes,reserved[5];
    unsigned char output[256],workspace[147456];
};
intptr_t ssh_root_custody_init(struct hia_root_custody *,size_t,void *,const struct hia_root_observer *);
intptr_t ssh_root_custody_view(struct hia_root_custody *,size_t,struct hia_root_custody_view *,size_t);
intptr_t ssh_master_root_transfer_custody(struct hia_master_root_parent *,size_t,struct hia_root_custody *,size_t);
#endif
