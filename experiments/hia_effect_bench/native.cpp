// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Same SysV byte ABI as the fixed HIA kernels. Buffers are pairwise disjoint.
#include <atomic>
#include <cstdint>
#include <cstring>

using B = uint8_t;
using U = uint64_t;
constexpr U BAD = 0xffffffffu, SMALL = BAD-1, LIMIT = BAD-2;
#define ARGS const B* src, U n, B* out, U cap, B* work, U space

extern "C" [[noreturn]] void benchmark_bounds() {
    std::atomic_signal_fence(std::memory_order_seq_cst);
    __builtin_trap();
}

extern "C" U cpp_bytesum(ARGS) {
    uint32_t h = 5381;
    for (U i=0;i<n;++i) h = (h*33)^src[i];
    if (!cap) benchmark_bounds();
    out[0]=B(h);
    std::atomic_signal_fence(std::memory_order_seq_cst);
    if (!space) benchmark_bounds();
    work[0]=B(h);
    return h;
}

static U read_le(const B* p) {
    U v;
    std::memcpy(&v,p,8);
    return v;
}

static void put_le(B* p,U v) {
    std::memcpy(p,&v,8);
}

extern "C" U cpp_multi(ARGS) {
    (void)work;
    (void)space;
    if (n<24 || n>=(1ull<<28) || std::memcmp(src,"HMRFQ001",8) || read_le(src+16)!=n-24) return BAD;
    U flag = read_le(src+8);
    if (flag>1) return BAD;
    U text=n-24+1+26*flag;
    if (cap<32+text) return SMALL;
    std::memcpy(out,"HMRFR001",8);
    put_le(out+8,flag);
    put_le(out+16,text);
    put_le(out+24,0);
    if (flag) std::memcpy(out+32,"multi-file read rejected: ",26);
    std::memcpy(out+32+26*flag,src+24,n-24);
    out[32+text-1]=10;
    return 32;
}

static B code(B c) {
    switch (c) {
        case 34: case 92: return c;
        case 8: return 'b';
        case 9: return 't';
        case 10: return 'n';
        case 12: return 'f';
        case 13: return 'r';
        default: return 0;
    }
}

extern "C" U cpp_wire(ARGS) {
    (void)work;
    (void)space;
    if (n>65536) return LIMIT;
    U size=79;
    for (U i=0;i<n;++i) {
        B c=src[i];
        size+=code(c)?2:(c<32?6:1);
        if (size>65536) return LIMIT;
    }
    if (cap<size) return SMALL;
    constexpr char prefix[]="{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"";
    constexpr char suffix[]="\"}],\"isError\":false}";
    static_assert(sizeof(prefix)==60 && sizeof(suffix)==21);
    std::memcpy(out,prefix,59);
    U pos=59;
    for (U i=0;i<n;++i) {
        B c=src[i];
        if (B a=code(c)) {
            out[pos++]=92;
            out[pos++]=a;
        } else if (c<32) {
            constexpr char hex[]="0123456789abcdef";
            std::memcpy(out+pos,"\\u00",4);
            pos+=4;
            out[pos++]=hex[c>>4];
            out[pos++]=hex[c&15];
        } else out[pos++]=c;
    }
    std::memcpy(out+pos,suffix,20);
    return size;
}
