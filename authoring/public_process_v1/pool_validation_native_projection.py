#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole-file reversible transport derivation; original validation HIA unchanged."""
import hashlib
import json
from pathlib import Path

C_PIN = "8405872b5311426b3f42b5a7cc5038754e6d1e1be1a26d4066399c87a7e37def"
H_PIN = "08acb36dba2b6490f278eaa0952679513e04e1ab4bb1cd7ef9fc0cea72a9386b"

def pin(b):
    return dict(bytes=len(b), sha256=hashlib.sha256(b).hexdigest())

def function(raw, start):
    at = raw.index(start)
    opening = raw.index("{", at)
    depth = 1
    end = opening + 1
    while depth:
        depth += (raw[end] == "{") - (raw[end] == "}")
        end += 1
    return raw[at:end]

def derive(source, header):
    assert pin(source)["sha256"] == C_PIN and pin(header)["sha256"] == H_PIN
    c, h = source.decode(), header.decode()
    edits = {"c": [], "h": []}
    def change(which, old, new, count=1):
        nonlocal c, h
        raw = c if which == "c" else h
        assert raw.count(old) == count, (which, old[:100], raw.count(old), count)
        raw = raw.replace(old, new)
        edits[which].append(dict(old=old, new=new, count=count))
        if which == "c": c = raw
        else: h = raw
    for which, raw in (("c", c), ("h", h)):
        change(which, "hia_pool_validation_", "runtime_pool_validation_native_", raw.count("hia_pool_validation_"))
        raw = c if which == "c" else h
        change(which, "HIA_POOL_VALIDATION_TEST", "HIA_POOL_VALIDATION_NATIVE_TEST", raw.count("HIA_POOL_VALIDATION_TEST"))
    begin = c.index("#define _GNU_SOURCE")
    end = c.index("#define INVALID", begin)
    change("c", c[begin:end], '#include "pool_validation_native_bridge.h"\n#include "pool_core_native_threads.h"\n\n')
    change("c", "static _Atomic uint64_t generations = 1;", "/* Sequence is borrowed from the one explicit private process capability. */")
    change("c", "    _Atomic uint64_t stop;", "    _Atomic uint64_t *stop;")
    change("c", "&owner->stop", "owner->stop", c.count("&owner->stop"))
    old = function(c, "static void mapping_drop(")
    change("c", old, 'static void mapping_drop(struct mapping *p) { pc_map_drop((struct pool_map *)p); }')
    old = function(c, "static int mapping_grow(")
    change("c", old, 'static int mapping_grow(struct mapping *p, uint64_t need) {\n    long rc=pc_map_grow((struct pool_map *)p,need,UINT32_MAX); return rc == 0 ? 0 : (int)-rc;\n}')
    old = function(c, "static int clock_words(")
    change("c", old, 'static int clock_words(uint64_t *low,uint64_t *high) {\n    long rc=pc_clock(low,high); return rc == 0 ? 0 : (int)-rc;\n}')
    change("c", "(uint64_t)syscall(SYS_gettid)", "(uint64_t)pc_syscall(186,0,0,0,0,0,0)")
    start = c.index("    long page_value = sysconf(")
    end = c.index("    memcpy(ticket->state.data", start)
    change("c", c[start:end], "    long readonly_code=pc_map_readonly((struct pool_map *)&input);\n    if(readonly_code!=0){mapping_drop(&input);return (int)-readonly_code;}\n")
    change("c", "static struct runtime_pool_validation_native_owner *create(hia_pool_image image, uint64_t threads)",
        "static struct runtime_pool_validation_native_owner *create(hia_pool_image image, uint64_t threads, _Atomic uint64_t *stop, struct pool_validation_native_serial *serial)")
    change("c", "    if (image == NULL || threads == 0 || threads > 512) { errno = EINVAL; return NULL; }",
        "    if (image == NULL || threads == 0 || threads > 512 || stop == NULL || (uintptr_t)stop % 8 ||\n        atomic_load_explicit(stop,memory_order_acquire)>1 || !pool_validation_native_serial_valid(serial)) return NULL;")
    change("c", "&generations", "&serial->next", c.count("&generations"))
    change("c", "{ errno = EOVERFLOW; return NULL; }", "{ return NULL; }")
    change("c", "owner->image = image;", "owner->stop = stop; owner->image = image;")
    change("c", "{ free(owner); errno = code; return NULL; }", "{ free(owner); /* raw mutex initialization failed */ return NULL; }")
    change("c", "if (owner->wake < 0) { code = errno; goto fail_available; }", "if (owner->wake < 0) { code = -owner->wake; goto fail_available; }")
    change("c", "free(owner); errno = code; return NULL;", "free(owner); /* raw constructor resource failure */ return NULL;")
    change("c", "runtime_pool_validation_native_create(hia_pool_image image) { return create(image, 512); }",
        "runtime_pool_validation_native_create(hia_pool_image image, _Atomic uint64_t *stop, struct pool_validation_native_serial *serial) { return create(image, 512, stop, serial); }")
    change("c", "runtime_pool_validation_native_create_with_threads(hia_pool_image image, uint64_t n) { return create(image, n); }",
        "runtime_pool_validation_native_create_with_threads(hia_pool_image image, uint64_t n, _Atomic uint64_t *stop, struct pool_validation_native_serial *serial) { return create(image, n, stop, serial); }")
    change("c", "(void)pthread_join(worker->thread, NULL);", "(void)pn_thread_join(&worker->thread, NULL);")
    change("c", "code = pthread_join(thread, NULL);", "code = pn_thread_join(&thread, NULL);")
    change("c", "(void)context; (void)call; (void)error; pthread_exit(NULL); return 0;",
        "(void)context; (void)call;\n    /* Test-only explicit executor failure, not a foreign unwind on raw TLS. */\n    static const unsigned char message[]=\"blocking validation thread terminated without a result\";\n    error->bytes=malloc(sizeof(message)-1);if(error->bytes==NULL)return ENOMEM;\n    memcpy(error->bytes,message,sizeof(message)-1);error->extent=sizeof(message)-1;error->status=2;return 0;")
    serial = '''\n#define POOL_VALIDATION_SERIAL_MAGIC UINT64_C(0x314c5253564f5048)
int pool_validation_native_serial_valid(const struct pool_validation_native_serial *s) {
    return s != NULL && (uintptr_t)s % 8 == 0 && s->self == (uint64_t)(uintptr_t)s &&
        s->magic == POOL_VALIDATION_SERIAL_MAGIC && s->reserved == 0 &&
        atomic_load_explicit(&s->next,memory_order_relaxed) != 0;
}
uint64_t pool_validation_native_serial_init(struct pool_validation_native_serial *s) {
    if(s==NULL || (uintptr_t)s%8)return UINT64_C(0xffffffff);
    if(pool_validation_native_serial_valid(s))return 0;
    if(s->self || s->magic || s->reserved || atomic_load_explicit(&s->next,memory_order_relaxed))return UINT64_C(0xffffffff);
    s->self=(uint64_t)(uintptr_t)s;s->magic=POOL_VALIDATION_SERIAL_MAGIC;
    atomic_init(&s->next,1);return 0;
}
int runtime_pool_validation_native_error_copy(struct runtime_pool_validation_native_error *e,
    uint64_t status,const void *bytes,uint64_t extent) {
    if(e==NULL || e->bytes || e->extent || e->status || status>2 ||
        (extent && bytes==NULL) || (!status && extent))return EINVAL;
    if(extent){e->bytes=malloc(extent);if(e->bytes==NULL)return ENOMEM;memcpy(e->bytes,bytes,extent);}
    e->status=status;e->extent=extent;return 0;
}
'''
    change("c", "static uint64_t word(", serial + "\nstatic uint64_t word(")
    change("h", '#include "pool_profile_file_carrier.h"', '#include "pool_profile_native_support.h"\n#include <stdatomic.h>\ntypedef pool_image hia_pool_image;')
    change("h", "#define HIA_POOL_VALIDATION_CARRIER_H", "#define HIA_POOL_VALIDATION_CARRIER_H\n#include <stdint.h>\n/* New raw-thread ABI: shared stop and a nonresetting private serial capability. */\nstruct pool_validation_native_serial { uint64_t self,magic; _Atomic uint64_t next; uint64_t reserved; };\nuint64_t pool_validation_native_serial_init(struct pool_validation_native_serial *);\nint pool_validation_native_serial_valid(const struct pool_validation_native_serial *);")
    change("h", "runtime_pool_validation_native_create(hia_pool_image);",
        "runtime_pool_validation_native_create(hia_pool_image, _Atomic uint64_t *, struct pool_validation_native_serial *);")
    change("h", "runtime_pool_validation_native_create_with_threads(hia_pool_image, uint64_t);",
        "runtime_pool_validation_native_create_with_threads(hia_pool_image, uint64_t, _Atomic uint64_t *, struct pool_validation_native_serial *);")
    change("h", "unsigned char *bytes; /* malloc-owned exact child diagnostic */", "unsigned char *bytes; /* owned by this native transport; allocate with error_copy */")
    change("h", "typedef int (*runtime_pool_validation_native_check)",
        "int runtime_pool_validation_native_error_copy(struct runtime_pool_validation_native_error *, uint64_t, const void *, uint64_t);\ntypedef int (*runtime_pool_validation_native_check)")
    # Inverse is checked for every replacement, not just for a final digest.
    for which, final, expected in (("c",c,source),("h",h,header)):
        inverse = final
        for row in reversed(edits[which]):
            assert inverse.count(row["new"]) == row["count"], (which,row["new"][:80])
            inverse = inverse.replace(row["new"],row["old"])
        assert inverse.encode() == expected
    proof=dict(schema="hepta.runtime.pool-validation-native-whole-inverse.v1",
        original_c=pin(source),original_header=pin(header),new_c=pin(c.encode()),new_header=pin(h.encode()),
        changes=edits,complete_original_hia_unchanged=True,raw_thread_callbacks_must_not_unwind=True,
        native_explicit_executor_error_is_not_pthread_exit=True,public_pool_qualified=False)
    return c.encode(),h.encode(),proof

if __name__ == "__main__":
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument("--original",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    c,h,proof=derive((a.original/"pool_validation_carrier.c").read_bytes(),(a.original/"pool_validation_carrier.h").read_bytes())
    a.output.mkdir(parents=True,exist_ok=True)
    (a.output/"pool_validation_native_bridge.c").write_bytes(c)
    (a.output/"pool_validation_native_bridge.h").write_bytes(h)
    (a.output/"pool_validation_native_projection.json").write_text(json.dumps(proof,indent=2,sort_keys=True)+"\n")
