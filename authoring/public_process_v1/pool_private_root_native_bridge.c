// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
/* Raw Linux transport of the HIA PrivateRoot continuation. No policy,
 * reconciliation decision, metadata fallback or entropy fallback lives here. */
#define pc_syscall pr_syscall
#define pc_copy pr_copy
#define pc_zero pr_zero
#define pc_equal pr_equal
#define pc_word pr_word
#define pc_put pr_put
#define pc_span pr_span
#define pc_cstring pr_cstring
#define pc_map_drop pr_map_drop
#define pc_map_grow pr_map_grow
#define pc_map_readonly pr_map_readonly
#define pc_clock pr_clock
#define pc_metadata_frame pr_metadata_frame
#define pc_metadata_stamp pr_metadata_stamp
#define pc_result_take pr_result_take
#define pc_result_free pr_result_free
#include "pool_private_root_native_bridge.h"

#define PR_MAGIC UINT64_C(0x3130504143525048)
#define PR_REQUEST UINT64_C(0x31303051524f5048)
#define PR_RESPONSE UINT64_C(0x31303052524f5048)
#define PR_EFFECT UINT64_C(0x31303058524f5048)
#define PR_ACK UINT64_C(0x31303041524f5048)
#define PR_GROW_MAGIC UINT64_C(0x3230305357524748)
#define PR_RESOURCE UINT64_C(0xfffffffc)
#define PR_BUSY UINT64_C(0xfffffff9)
#define PR_LIMIT UINT64_C(0x7fffffffffffffff)
#define PR_ACTION 256

struct pool_private_root_native {
    uint64_t self, magic;
    struct pool_map allocation, profile_view, input, work, initial_view;
    struct pool_map pure_work, pure_output;
    struct pool_private_root_images images;
    const struct pool_profile_native *profile;
    struct pool_entropy_anchor *entropy_anchor;
    struct hia_runtime_statx_native_anchor *metadata_anchor;
    uint64_t sequence, ledger[4], effects, poisoned;
    uint32_t busy;
#ifdef HIA_POOL_PRIVATE_ROOT_OBSERVED
    pool_private_root_observer observer;
    void *observer_context;
#endif
};

static int pr_empty(const struct pool_native_result *out) {
    if (out == NULL) return 0;
    const unsigned char *p = (const void *)out;
    for (uint64_t i = 0; i < sizeof(*out); ++i) if (p[i]) return 0;
    return 1;
}
static int pr_valid(const struct pool_private_root_native *root) {
    return root != NULL && root->self == (uint64_t)(uintptr_t)root && root->magic == PR_MAGIC &&
        root->allocation.data == (const void *)root && root->profile != NULL &&
        root->entropy_anchor != NULL && root->metadata_anchor != NULL;
}
static uint64_t pr_enter(struct pool_private_root_native *root) {
    if (!pr_valid(root) || root->poisoned) return POOL_INVALID;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&root->busy, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return PR_BUSY;
    return 0;
}
static void pr_leave(struct pool_private_root_native *root) { __atomic_store_n(&root->busy, 0, __ATOMIC_RELEASE); }
static int pr_has_fd(const struct pool_private_root_native *root, uint64_t token) {
    if (token == 0 || token > UINT64_C(2147483648)) return 0;
    for (unsigned i = 0; i < 4; ++i) if (root->ledger[i] == token) return 1;
    return 0;
}
static int pr_add_fd(struct pool_private_root_native *root, uint64_t token) {
    if (token == 0 || token > UINT64_C(2147483648) || pr_has_fd(root, token)) return 0;
    for (unsigned i = 0; i < 4; ++i) if (root->ledger[i] == 0) {root->ledger[i] = token;return 1;}
    return 0;
}
static uint64_t pr_close_fd(struct pool_private_root_native *root, uint64_t token) {
    for (unsigned i = 0; i < 4; ++i) if (token != 0 && root->ledger[i] == token) {
        root->ledger[i] = 0;
        return (uint64_t)pr_syscall(3, (long)(token - 1), 0, 0, 0, 0, 0);
    }
    return POOL_INVALID;
}
static void pr_close_unpublished(struct pool_private_root_native *root) {
    for (unsigned i = 0; i < 4; ++i) if (root->ledger[i]) (void)pr_close_fd(root, root->ledger[i]);
}
static int pr_ledger_empty(const struct pool_private_root_native *root) {
    return !(root->ledger[0] | root->ledger[1] | root->ledger[2] | root->ledger[3]);
}
static void pr_observe(struct pool_private_root_native *root, uint64_t stage,
    const uint64_t *action, void *data, uint64_t bytes) {
#ifdef HIA_POOL_PRIVATE_ROOT_OBSERVED
    if (root->observer) root->observer(root->observer_context, stage, action, data, bytes);
#else
    (void)root;(void)stage;(void)action;(void)data;(void)bytes;
#endif
}

static uint64_t pr_pure(struct pool_private_root_native *root, pool_image image,
    const void *source, uint64_t bytes, uint64_t minimum, const void **reply, uint64_t *extent) {
    if (root->pure_work.capacity < 65536 && pr_map_grow(&root->pure_work,65536,PR_LIMIT)) return PR_RESOURCE;
    if (root->pure_output.capacity < minimum && pr_map_grow(&root->pure_output,minimum,PR_LIMIT)) return PR_RESOURCE;
    pr_zero(root->pure_work.data,root->pure_work.capacity);
    for (;;) {
        uint64_t code = image(source,bytes,root->pure_output.data,root->pure_output.capacity,root->pure_work.data,root->pure_work.capacity);
        if (code == POOL_GROW) {
            const unsigned char *p = root->pure_output.data;
            if (root->pure_output.capacity < 32 || pr_word(p) != PR_GROW_MAGIC || pr_word(p+24)) return POOL_INVALID;
            uint64_t kind=pr_word(p+8),need=pr_word(p+16);
            struct pool_map *target=kind==1?&root->pure_work:kind==2?&root->pure_output:NULL;
            if (target == NULL || need <= target->capacity) return POOL_INVALID;
            if (pr_map_grow(target,need,PR_LIMIT)) return PR_RESOURCE;
            continue;
        }
        if (code >= UINT64_C(0xffffff00) || code > root->pure_output.capacity) return POOL_INVALID;
        *reply=root->pure_output.data;*extent=code;return code;
    }
}
static int pr_owned_result(const struct pool_native_result *out) {
    const struct pool_map *m=&out->allocation;
    return out->self==(uint64_t)(uintptr_t)out && out->magic==UINT64_C(0x313053524f504348) &&
        m->base!=NULL && (uintptr_t)m->base%4096==0 && m->mapped>=12288 && m->mapped%4096==0 &&
        (uintptr_t)m->base<=UINTPTR_MAX-m->mapped && m->capacity<=m->mapped-8192 &&
        m->data==m->base+m->mapped-4096-m->capacity && out->bytes==m->data && out->extent<=m->capacity;
}
static uint64_t pr_copy_reply(struct pool_private_root_native *root, uint64_t at,
    const void *source, uint64_t bytes) {
    if ((source==NULL && bytes!=0) || at > PR_LIMIT || bytes > PR_LIMIT-at) return POOL_INVALID;
    uint64_t need=at+bytes;
    if (need>root->work.capacity && pr_map_grow(&root->work,need,PR_LIMIT)) return PR_RESOURCE;
    pr_copy(root->work.data+at,source,bytes);return 0;
}

static uint64_t pr_action(struct pool_private_root_native *root) {
    if (!pr_span(root->work.capacity,PR_ACTION,128)) return POOL_INVALID;
    uint64_t a[16];pr_copy(a,root->work.data+PR_ACTION,sizeof(a));
    if (a[0]!=PR_EFFECT || a[1]==0 || a[2]<1 || a[2]>13 || a[5] || a[10] || a[11] || a[12] || a[13] || a[14] || a[15]) return POOL_INVALID;
    if (!pr_span(root->work.capacity,a[6],a[7])) return POOL_INVALID;
    uint64_t value=0,extent=0,rc=0;const void *reply=NULL;struct pool_native_result child={0};
    uint64_t small[28];pr_zero(small,sizeof(small));
    unsigned char *input=root->work.data+a[6];
    pr_observe(root,0,a,input,a[7]);
    if (a[2]==1) {
        if (a[3] || a[4] || a[6] || a[7] || a[9]) return POOL_INVALID;
        value=runtime_pool_profile_verify_native(root->profile,1,0,0,NULL,&child);
        if (value!=0) {rc=value;goto done;}
        if (!pr_owned_result(&child)) {rc=POOL_INVALID;goto done;}
        reply=child.bytes;extent=child.extent;
    } else if (a[2]==2) {
        if (a[3] || a[4] || a[6] || a[7] || a[8] || a[9]) return POOL_INVALID;
        char slash[2]={'/',0};long fd=pr_syscall(257,-100,(long)slash,524288,0,0,0);
        value=(uint64_t)fd;
        if (fd>=0) {
            value=(uint64_t)fd+1;
            if (fd>2147483647 || !pr_add_fd(root,value)) {(void)pr_syscall(3,fd,0,0,0,0,0);return POOL_INVALID;}
        }
    } else if (a[2]==3) {
        if (!pr_has_fd(root,a[3]) || a[4]!=722944 || a[8] || a[9] || !pr_cstring(input,a[7])) return POOL_INVALID;
        long fd=pr_syscall(257,(long)a[3]-1,(long)input,722944,0,0,0);value=(uint64_t)fd;
        if (fd>=0) {
            value=(uint64_t)fd+1;
            if (fd>2147483647 || !pr_add_fd(root,value)) {(void)pr_syscall(3,fd,0,0,0,0,0);return POOL_INVALID;}
        }
    } else if (a[2]==4) {
        if (a[4] || a[6] || a[7] || a[8] || a[9] || !pr_has_fd(root,a[3])) return POOL_INVALID;
        value=pr_close_fd(root,a[3]);
    } else if (a[2]==5) {
        if (a[3] || a[4] || a[7]!=16 || a[9]) return POOL_INVALID;
        value=runtime_pool_entropy_native(root->images.entropy,root->entropy_anchor,input,16,small,80);
        if (value!=80) {rc=value;goto done;}
        reply=small;extent=80;
    } else if (a[2]==6 || a[2]==13) {
        if (a[3] || a[4] || a[6] || a[7] || a[8] || a[9]) return POOL_INVALID;
        value=(uint64_t)pr_syscall(a[2]==6?39:107,0,0,0,0,0,0);
    } else if (a[2]==7) {
        if (!pr_has_fd(root,a[3]) || a[4]!=448 || a[8] || a[9] || !pr_cstring(input,a[7])) return POOL_INVALID;
        value=(uint64_t)pr_syscall(258,(long)a[3]-1,(long)input,448,0,0,0);
    } else if (a[2]==8) {
        if (!pr_has_fd(root,a[3]) || a[4] || a[6] || a[7] || a[9]) return POOL_INVALID;
        value=runtime_statx_metadata_native(root->images.metadata,root->metadata_anchor,0,(int)(a[3]-1),NULL,0,small,sizeof(small));
        if (value!=224) {rc=value;goto done;}
        reply=small;extent=224;
    } else if (a[2]==9) {
        if (a[3] || a[4] || a[9]) return POOL_INVALID;
        struct pool_directory_native_images images={root->images.directory,root->images.policy,root->images.error_text,root->images.metadata};
        value=runtime_pool_profile_directory_run_native(&images,root->metadata_anchor,input,a[7],&child);
        if (value!=0) {rc=value;goto done;}
        if (!pr_owned_result(&child)) {rc=POOL_INVALID;goto done;}
        reply=child.bytes;extent=child.extent;
    } else if (a[2]==10 || a[2]==11) {
        if (a[3] || a[4] || (a[2]==10 && a[9]!=512) || (a[2]==11 && a[9])) return POOL_INVALID;
        value=pr_pure(root,a[2]==10?root->images.policy:root->images.error_text,input,a[7],a[2]==10?512:4096,&reply,&extent);
        if (value>=UINT64_C(0xffffff00)) {rc=value;goto done;}
        if (a[2]==10 && extent>a[9]) {rc=POOL_INVALID;goto done;}
    } else if (a[2]==12) {
        if (a[3] || a[4] || a[8] || a[9] || !pr_cstring(input,a[7])) return POOL_INVALID;
        value=(uint64_t)pr_syscall(84,(long)input,0,0,0,0,0);
    }
    if (reply!=NULL) {
        pr_observe(root,1,a,(void *)reply,extent);
        rc=pr_copy_reply(root,a[8],reply,extent);
        if (rc) goto done;
    } else {
        uint64_t pair[2]={value,0};pr_observe(root,1,a,pair,sizeof(pair));
        value=pair[0];extent=pair[1];
    }
    if (!pr_equal(root->work.data+PR_ACTION,a,sizeof(a))) {rc=POOL_INVALID;goto done;}
    pr_put(root->work.data+PR_ACTION,PR_ACK);
    pr_put(root->work.data+PR_ACTION+80,value);
    pr_put(root->work.data+PR_ACTION+88,extent);
    root->effects++;
done:
    if (child.allocation.base!=NULL) {
        uint64_t freed=pr_result_free(&child);
        if (freed && !rc) rc=freed;
    }
    return rc;
}

static uint64_t pr_reply_valid(struct pool_private_root_native *root, const struct pool_map *out, uint64_t code, uint64_t operation) {
    if (code<224 || code>=UINT64_C(0xffffff00) || code>out->capacity) return 0;
    const unsigned char *p=out->data;uint64_t path=pr_word(p+32),error=pr_word(p+40),ready=pr_word(p+24);
    if (pr_word(p)!=PR_RESPONSE || pr_word(p+8)>1 || pr_word(p+16)!=operation || ready>1 || pr_word(p+56) ||
        path>code-224 || error!=code-224-path || (pr_word(p+8)==0)!=(error==0) || pr_word(p+48)>4095) return 0;
    uint64_t held=pr_word(root->work.data+128);
    if (ready) {
        if (!pr_has_fd(root,held)) return 0;
        for (unsigned i=0;i<4;++i) if (root->ledger[i] && root->ledger[i]!=held) return 0;
    } else if (!pr_ledger_empty(root)) return 0;
    return 1;
}
static uint64_t pr_run(struct pool_private_root_native *root, uint64_t operation, struct pool_native_result *out) {
    if (!pr_empty(out) || root->sequence==UINT64_MAX) return POOL_INVALID;
    struct pool_map request={0},result={0};uint64_t rc=PR_RESOURCE;
    uint64_t n=root->profile_view.capacity;
    if (n>PR_LIMIT-64 || pr_map_grow(&request,64+n,PR_LIMIT) || pr_map_grow(&result,256,PR_LIMIT)) goto done;
    pr_put(request.data,PR_REQUEST);pr_put(request.data+8,operation);pr_put(request.data+16,root->sequence+1);pr_put(request.data+24,n);
    pr_copy(request.data+64,root->profile_view.data,n);
    if (pr_map_readonly(&request)) goto done;
    root->sequence++;
    for (;;) {
        uint64_t code=root->images.root(request.data,request.capacity,result.data,result.capacity,root->work.data,root->work.capacity);
        if (code==POOL_GROW) {
            const unsigned char *p=result.data;
            if (pr_word(p)!=PR_GROW_MAGIC || pr_word(p+24)) {rc=POOL_INVALID;break;}
            uint64_t kind=pr_word(p+8),need=pr_word(p+16);
            struct pool_map *target=kind==1?&root->work:kind==2?&result:NULL;
            if (target==NULL || need<=target->capacity) {rc=POOL_INVALID;break;}
            if (pr_map_grow(target,need,PR_LIMIT)) {rc=PR_RESOURCE;break;}
            continue;
        }
        if (code==POOL_CALL) {
            rc=pr_action(root);
            if (rc) break;
            continue;
        }
        if (!pr_reply_valid(root,&result,code,operation)) {rc=POOL_INVALID;break;}
        if (pr_map_readonly(&result)) {rc=PR_RESOURCE;break;}
        out->extent=code;out->effects=root->effects;pr_result_take(out,&result);rc=0;break;
    }
done:
    pr_map_drop(&request);pr_map_drop(&result);
    if (rc) root->poisoned=1;
    return rc;
}

static void pr_destroy(struct pool_private_root_native *root) {
    struct pool_map allocation=root->allocation;
    pr_map_drop(&root->profile_view);pr_map_drop(&root->input);pr_map_drop(&root->work);
    pr_map_drop(&root->initial_view);pr_map_drop(&root->pure_work);pr_map_drop(&root->pure_output);
    root->magic=0;root->self=0;pr_map_drop(&allocation);
}
static uint64_t pr_create(const struct pool_private_root_images *images,const struct pool_profile_native *profile,
    struct pool_entropy_anchor *entropy,struct hia_runtime_statx_native_anchor *metadata,
    struct pool_private_root_native **result,struct pool_native_result *out,
    void (*observer)(void *,uint64_t,const uint64_t *,void *,uint64_t),void *observer_context) {
    if (images==NULL || profile==NULL || result==NULL || *result!=NULL || !pr_empty(out) ||
        images->root==NULL || images->entropy==NULL || images->policy==NULL || images->directory==NULL ||
        images->metadata==NULL || images->error_text==NULL || runtime_pool_entropy_anchor_validate_native(entropy)!=0 ||
        hia_runtime_statx_native_validate(metadata)!=0) return POOL_INVALID;
    const void *view=NULL;uint64_t bytes=0;
    uint64_t rc=runtime_pool_profile_view_native(profile,&view,&bytes);
    if (rc || view==NULL || bytes<256 || bytes>PR_LIMIT-64) return rc?rc:POOL_INVALID;
    struct pool_map allocation={0};
    if (pr_map_grow(&allocation,sizeof(struct pool_private_root_native),PR_LIMIT)) return PR_RESOURCE;
    struct pool_private_root_native *root=(void *)allocation.data;
    root->self=(uint64_t)(uintptr_t)root;root->magic=PR_MAGIC;root->allocation=allocation;
    root->images=*images;root->profile=profile;root->entropy_anchor=entropy;root->metadata_anchor=metadata;
#ifdef HIA_POOL_PRIVATE_ROOT_OBSERVED
    root->observer=observer;root->observer_context=observer_context;
#else
    (void)observer;(void)observer_context;
#endif
    if (pr_map_grow(&root->profile_view,bytes,PR_LIMIT)) {pr_destroy(root);return PR_RESOURCE;}
    pr_copy(root->profile_view.data,view,bytes);
    if (pr_map_readonly(&root->profile_view)) {pr_destroy(root);return PR_RESOURCE;}
    rc=pr_run(root,1,out);
    if (rc) {pr_close_unpublished(root);pr_destroy(root);return rc;}
    if (pr_word(out->bytes+8)) {pr_destroy(root);return 0;}
    if (pr_word(out->bytes+24)!=1) {pr_result_free(out);pr_close_unpublished(root);pr_destroy(root);return POOL_INVALID;}
    if (pr_map_grow(&root->initial_view,out->extent,PR_LIMIT)) {
        /* The published root has not escaped. Run its original Drop before
         * disposing it. If Drop cannot complete, return retained custody. */
        struct pool_native_result drop={0};uint64_t cleanup=pr_run(root,3,&drop);
        if (!cleanup) (void)pr_result_free(&drop);
        (void)pr_result_free(out);
        if (cleanup) {*result=root;return cleanup;}
        pr_destroy(root);return PR_RESOURCE;
    }
    pr_copy(root->initial_view.data,out->bytes,out->extent);
    if (pr_map_readonly(&root->initial_view)) {
        struct pool_native_result drop={0};uint64_t cleanup=pr_run(root,3,&drop);
        if (!cleanup) (void)pr_result_free(&drop);
        (void)pr_result_free(out);
        if (cleanup) {*result=root;return cleanup;}
        pr_destroy(root);return PR_RESOURCE;
    }
    *result=root;return 0;
}

uint64_t runtime_pool_private_root_create_native(const struct pool_private_root_images *i,const struct pool_profile_native *p,
    struct pool_entropy_anchor *e,struct hia_runtime_statx_native_anchor *m,struct pool_private_root_native **r,struct pool_native_result *o) {
    return pr_create(i,p,e,m,r,o,NULL,NULL);
}
static uint64_t pr_invoke(struct pool_private_root_native *root,uint64_t operation,struct pool_native_result *out) {
    if (!pr_empty(out)) return POOL_INVALID;
    uint64_t rc=pr_enter(root);if (rc) return rc;
    if (root->work.capacity<512 || pr_word(root->work.data+40)!=1) {pr_leave(root);return POOL_INVALID;}
    rc=pr_run(root,operation,out);pr_leave(root);return rc;
}
uint64_t runtime_pool_private_root_verify_native(struct pool_private_root_native *r,struct pool_native_result *o) {return pr_invoke(r,2,o);}
uint64_t runtime_pool_private_root_drop_native(struct pool_private_root_native *r,struct pool_native_result *o) {return pr_invoke(r,3,o);}
uint64_t runtime_pool_private_root_remove_empty_native(struct pool_private_root_native *r,struct pool_native_result *o) {return pr_invoke(r,4,o);}
uint64_t runtime_pool_private_root_view_native(const struct pool_private_root_native *r,const void **p,uint64_t *n) {
    if (p==NULL || n==NULL) return POOL_INVALID;
    *p=NULL;*n=0;
    if (!pr_valid(r) || r->poisoned || __atomic_load_n(&r->busy,__ATOMIC_ACQUIRE) || r->work.capacity<512 ||
        pr_word(r->work.data+40)!=1 || r->initial_view.data==NULL) return POOL_INVALID;
    *p=r->initial_view.data;*n=r->initial_view.capacity;return 0;
}
uint64_t runtime_pool_private_root_free_native(struct pool_private_root_native *root) {
    uint64_t rc=pr_enter(root);if (rc) return rc;
    if (root->work.capacity>=512 && pr_word(root->work.data+40)==1) {
        struct pool_native_result out={0};rc=pr_run(root,3,&out);
        if (rc) {pr_leave(root);return rc;}
        rc=pr_result_free(&out);if (rc) {pr_leave(root);return rc;}
    }
    if (!pr_ledger_empty(root)) {pr_leave(root);return POOL_INVALID;}
    pr_destroy(root);return 0;
}
uint64_t runtime_pool_private_root_result_free_native(struct pool_native_result *out) {return pr_result_free(out);}
#ifdef HIA_POOL_PRIVATE_ROOT_OBSERVED
uint64_t runtime_pool_private_root_create_observed_native(const struct pool_private_root_images *i,const struct pool_profile_native *p,
    struct pool_entropy_anchor *e,struct hia_runtime_statx_native_anchor *m,struct pool_private_root_native **r,
    struct pool_native_result *o,pool_private_root_observer observer,void *context) {
    return pr_create(i,p,e,m,r,o,observer,context);
}
#endif
