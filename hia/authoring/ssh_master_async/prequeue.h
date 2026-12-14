/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
#ifndef HIA_MASTER_PREQUEUE_H
#define HIA_MASTER_PREQUEUE_H
#include "custody.h"
struct hia_master_prequeue_view {uint64_t magic,self,worker,enabled,gate,last_ticket,flags,reserved[9];};
intptr_t ssh_master_prequeue_enable(struct hia_master_root_parent *,size_t);
intptr_t ssh_master_prequeue_view(struct hia_master_root_parent *,size_t,struct hia_master_prequeue_view *,size_t);
intptr_t ssh_master_root_bound_queue(struct hia_master_root_parent *,size_t,struct hia_root_worker *,const void *);
#endif
