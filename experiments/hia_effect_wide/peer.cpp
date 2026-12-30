// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <immintrin.h>

using B=uint8_t;
using U=uint64_t;

static B symbol(B c) {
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

template<bool Wide>
static inline U wire(const B* src,U n,B* out,U cap) {
    constexpr U limit=0xfffffffdu;
    if(n>65536) return limit;
    U len=79,i=0;
    while(i<n && len<=65536-6*64) {
        U chunk=std::min<U>(n-i,64);
        auto v=chunk==64 ? _mm512_loadu_si512(src+i)
                         : _mm512_mask_loadu_epi8(_mm512_set1_epi8(32),(U(1)<<chunk)-1,src+i);
        auto ctrl=_mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32));
        auto quoted=_mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
                    _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        len+=chunk;
        if(ctrl|quoted) {
            auto group=_mm512_and_si512(v,_mm512_set1_epi8(-6));
            auto brief=_mm512_cmpeq_epi8_mask(group,_mm512_set1_epi8(8))|
                       _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(10));
            len+=_mm_popcnt_u64(ctrl|quoted)+4*_mm_popcnt_u64(ctrl & ~brief);
        }
        i+=chunk;
    }
    while(i<n) {
        B c=src[i++];
        len+=symbol(c)?2:(c<32?6:1);
        if(len>65536) return limit;
    }
    if(len>cap) return limit+1;
    constexpr char prefix[]="{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"";
    constexpr char suffix[]="\"}],\"isError\":false}";
    static_assert(sizeof(prefix)==60 && sizeof(suffix)==21);
    std::memcpy(out,prefix,59);
    B* dst=out+59;
    if(len==79+n) {
        if constexpr (Wide) {
            U p=0;
            for(;n-p>=64;p+=64) _mm512_storeu_si512(dst+p,_mm512_loadu_si512(src+p));
            if(n!=p) {
                U mask=(U(1)<<(n-p))-1;
                auto last=_mm512_maskz_loadu_epi8(mask,src+p);
                _mm512_mask_storeu_epi8(dst+p,mask,last);
            }
        } else std::memcpy(dst,src,n);
    } else {
        U p=0;
        for(U j=0;j<n;++j) {
            B c=src[j];
            if(B a=symbol(c)) {
                dst[p++]=92;
                dst[p++]=a;
            } else if(c<32) {
                constexpr char hex[]="0123456789abcdef";
                std::memcpy(dst+p,"\\u00",4);
                dst[p+4]=hex[c>>4];
                dst[p+5]=hex[c&15];
                p+=6;
            } else dst[p++]=c;
        }
    }
    std::memcpy(out+len-20,suffix,20);
    return len;
}

extern "C" U cvec(const B* s,U n,B* d,U cap,B*,U) {return wire<true>(s,n,d,cap);}
extern "C" U cmem(const B* s,U n,B* d,U cap,B*,U) {return wire<false>(s,n,d,cap);}
