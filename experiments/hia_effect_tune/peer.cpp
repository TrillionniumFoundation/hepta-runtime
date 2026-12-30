// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <immintrin.h>

using B=uint8_t;
using U=uint64_t;

constexpr B codes[32]={0,0,0,0,0,0,0,0,'b','t','n',0,'f','r'};
constexpr char hex[]="0123456789abcdef";

constexpr auto tokens() {
    std::array<U,256> a{};
    for(U i=0;i<256;++i) {
        U c=i<32 ? codes[i] : (i==34 || i==92 ? i : 0);
        if(c) a[i]=0x020300000000005cull|(c<<8);
        else if(i<32) a[i]=0x063f00003030755cull|(U(hex[i>>4])<<32)|(U(hex[i&15])<<40);
    }
    return a;
}
constexpr auto table=tokens();

static inline U special(B* dst,B c) {
    U t=table[c];
    _mm512_mask_storeu_epi8(dst,(t>>48)&255,_mm512_set1_epi64(t));
    return t>>56;
}

template<bool light>
static inline void scatter(const B* src,U n,B* dst) {
    U at=0,p=0;
    while(at<n) {
        U width=std::min<U>(n-at,64);
        U active=light && width==64 ? ~U(0) : _bzhi_u64(~U(0),width);
        auto v=light && width==64 ? _mm512_loadu_si512(src+at)
                                 : _mm512_mask_loadu_epi8(_mm512_set1_epi8(32),active,src+at);
        U esc=_mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32))|
              _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
              _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        if(!esc) {
            if(light && width==64) _mm512_storeu_si512(dst+p,v);
            else _mm512_mask_storeu_epi8(dst+p,active,v);
            p+=width;
        } else {
            while(esc) {
                U bit=_blsi_u64(esc);
                U before=active & (bit-1);
                active^=before|bit;
                B c=_mm_cvtsi128_si32(_mm512_castsi512_si128(_mm512_maskz_compress_epi8(bit,v)));
                _mm512_mask_compressstoreu_epi8(dst+p,before,v);
                p+=_mm_popcnt_u64(before);
                p+=special(dst+p,c);
                esc=_blsr_u64(esc);
            }
            _mm512_mask_compressstoreu_epi8(dst+p,active,v);
            p+=_mm_popcnt_u64(active);
        }
        at+=width;
    }
}

constexpr auto spellings() {
    std::array<long long,256> a{};
    for(U i=0;i<256;++i) a[i]=table[i] ? table[i]&0xffffffffffffull : i;
    return a;
}
alignas(64) constexpr auto bytes=spellings();

static inline __m512i lookup(const B* s) {
    auto v=_mm512_cvtepu8_epi64(_mm_loadl_epi64(reinterpret_cast<const __m128i_u*>(s)));
    return _mm512_i64gather_epi64(v,bytes.data(),8);
}
static inline B* commit(B* d,__m512i v) {
    U mask=_mm512_test_epi8_mask(v,v);
    _mm512_mask_compressstoreu_epi8(d,mask,v);
    return d+_mm_popcnt_u64(mask);
}
template<bool pair>
static inline void grouped(const B* s,U n,B* d) {
    if constexpr(pair) {
        while(n>=16) {
            auto v=lookup(s);
            auto w=lookup(s+8);
            d=commit(commit(d,v),w);
            n-=16;
            s+=16;
        }
    }
    while(n>=8) {
        d=commit(d,lookup(s));
        s+=8;
        n-=8;
    }
    if(n) {
        auto k=(1u<<n)-1;
        auto ids=_mm512_cvtepu8_epi64(_mm_maskz_loadu_epi8(k,s));
        auto v=_mm512_mask_i64gather_epi64(_mm512_setzero_si512(),k,ids,bytes.data(),8);
        commit(d,v);
    }
}

template<unsigned Method>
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
        len+=c<32 ? (codes[c]?2:6) : (c==34 || c==92 ? 2 : 1);
        if(len>65536) return limit;
    }
    if(len>cap) return limit+1;
    constexpr char prefix[]="{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"";
    constexpr char suffix[]="\"}],\"isError\":false}";
    static_assert(sizeof(prefix)==60 && sizeof(suffix)==21);
    std::memcpy(out,prefix,59);
    B* dst=out+59;
    if(len==79+n) {
        std::memcpy(dst,src,n);
    } else if constexpr(Method==1 || Method==3) {
        scatter<Method==3>(src,n,dst);
    } else if constexpr(Method>=4) {
        grouped<Method==5>(src,n,dst);
    } else {
        U p=0;
        for(U j=0;j<n;++j) {
            B c=src[j];
            if constexpr(Method==2) {
                if(c<32 || c==34 || c==92) p+=special(dst+p,c);
                else dst[p++]=c;
            } else if(c<32) {
                if(B a=codes[c]) {
                    dst[p++]=92;
                    dst[p++]=a;
                } else {
                    std::memcpy(dst+p,"\\u00",4);
                    dst[p+4]=48+(c>>4);
                    dst[p+5]=hex[c&15];
                    p+=6;
                }
            } else if(c==34 || c==92) {
                dst[p++]=92;
                dst[p++]=c;
            } else dst[p++]=c;
        }
    }
    std::memcpy(out+len-20,suffix,20);
    return len;
}

extern "C" U cbranch(const B* s,U n,B* d,U cap,B*,U) {return wire<0>(s,n,d,cap);}
extern "C" U ctile(const B* s,U n,B* d,U cap,B*,U) {return wire<1>(s,n,d,cap);}
extern "C" U ctable(const B* s,U n,B* d,U cap,B*,U) {return wire<2>(s,n,d,cap);}

extern "C" U clane(const B* s,U n,B* d,U cap,B*,U) {return wire<3>(s,n,d,cap);}
extern "C" U cgather(const B* s,U n,B* d,U cap,B*,U) {return wire<4>(s,n,d,cap);}
extern "C" U cduet(const B* s,U n,B* d,U cap,B*,U) {return wire<5>(s,n,d,cap);}
