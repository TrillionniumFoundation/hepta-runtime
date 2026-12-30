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

alignas(64) constexpr B brief[64]={
    0,0,0,0,0,0,0,0,98,116,110,0,102,114,0,0,
    0,0,0,0,0,0,0,0,98,116,110,0,102,114,0,0,
    0,0,0,0,0,0,0,0,98,116,110,0,102,114,0,0,
    0,0,0,0,0,0,0,0,98,116,110,0,102,114,0,0};
static inline __m512i pairs(__m256i v,uint32_t escape) {
    auto words=_mm512_cvtepu8_epi16(v);
    auto pair=_mm512_or_si512(_mm512_slli_epi16(words,8),_mm512_set1_epi16(92));
    return _mm512_mask_mov_epi16(words,escape,pair);
}
template<unsigned Method>
static inline void by_block(const B* src,U n,B* dst) {
    while(n) {
        U width=std::min<U>(n,64);
        U active=_bzhi_u64(~U(0),width);
        auto v=width==64 ? _mm512_loadu_si512(src) : _mm512_maskz_loadu_epi8(active,src);
        U ctrl=active & _mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32));
        U esc=ctrl | _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
                     _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        if(!esc && width==64) {
            _mm512_storeu_si512(dst,v);
            dst+=64;
        } else {
            auto bits=_mm512_and_si512(v,_mm512_set1_epi8(-6));
            auto small=_mm512_cmpeq_epi8_mask(bits,_mm512_set1_epi8(8))|
                       _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(10));
            if(ctrl & ~small) {
                U count=width+_mm_popcnt_u64(esc)+4*_mm_popcnt_u64(ctrl & ~small);
                if constexpr(Method==1) grouped<false>(src,width,dst);
                else scatter<true>(src,width,dst);
                dst+=count;
                src+=width;
                n-=width;
                continue;
            }
            auto codes=_mm512_mask_shuffle_epi8(v,ctrl,_mm512_load_si512(brief),v);
            auto lo=pairs(_mm512_castsi512_si256(codes),uint32_t(esc));
            auto hi=pairs(_mm512_extracti64x4_epi64(codes,1),uint32_t(esc>>32));
            dst=commit(commit(dst,lo),hi);
        }
        src+=width;
        n-=width;
    }
}

static inline U get(const B* src) {
    U value;
    std::memcpy(&value,src,8);
    return value;
}
static inline void put(B* out,U v) {
    std::memcpy(out,&v,8);
}

static inline bool valid(const B* src,U n) {
    while(n) {
        if(n>=64 && !_mm512_movepi8_mask(_mm512_loadu_si512(src))) {
            src+=64;
            n-=64;
            continue;
        }
        B c=*src++;
        --n;
        if(c<128) continue;
        if(c<194 || c>244) return false;
        U extra=c<224 ? 1 : c<240 ? 2 : 3;
        if(n<extra) return false;
        B low=c==224 ? 160 : c==240 ? 144 : 128;
        B high=c==237 ? 159 : c==244 ? 143 : 191;
        if(src[0]<low || src[0]>high) return false;
        for(U j=1;j<extra;++j) if((src[j]&192)!=128) return false;
        src+=extra;
        n-=extra;
    }
    return true;
}

template<unsigned Method>
static inline U construct(const B* s,U size,B* out,U cap,B* w,U extent) {
    constexpr U invalid=0xffffffffu;
    if(size<64 || get(s)!=3544422320499348040ull || get(s+8)!=1) return invalid;
    U error=get(s+16),policy=get(s+24),n=get(s+32);
    if(error>1 || policy>2 || n!=size-64 || (get(s+40)|get(s+48)|get(s+56))) return invalid;
    if(n>3074457345618258580ull) return 0xfffffffcu;
    if(cap<32) return 0xfffffffeu;
    auto grow=[&](U kind,U required) {
        put(out,3616443635283937096ull);
        put(out+8,kind);
        put(out+16,required);
        put(out+24,0);
        return U(0xffffffd0u);
    };
    if(extent<16384+n) return grow(1,16384+n);
    const B* src=s+64;
    U encoded=n;
    bool ascii=true;
    for(U i=0;i<n;) {
        U q=std::min<U>(n-i,64);
        auto v=q==64 ? _mm512_loadu_si512(src+i) :
               _mm512_mask_loadu_epi8(_mm512_set1_epi8(32),_bzhi_u64(~U(0),q),src+i);
        if(_mm512_movepi8_mask(v)) ascii=false;
        auto ctl=_mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32));
        auto esc=ctl|_mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
                     _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        if(esc) {
            auto bits=_mm512_and_si512(v,_mm512_set1_epi8(-6));
            auto briefMask=_mm512_cmpeq_epi8_mask(bits,_mm512_set1_epi8(8))|
                           _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(10));
            encoded+=_mm_popcnt_u64(esc)+4*_mm_popcnt_u64(ctl & ~briefMask);
        }
        i+=q;
    }
    if(!ascii && !valid(src,n)) return invalid;
    std::memcpy(w+16384,src,n);
    U prefix=policy==1 ? 35 : 59;
    U cursor=65+prefix+encoded;
    U sizeOut=cursor+19-error;
    put(w+8248,cursor);
    put(w+8232,0);
    if(sizeOut<cursor) return 0xfffffffcu;
    if(cap<sizeOut) return grow(2,sizeOut);
    put(w+8232,1);
    put(out,3544424519522603592ull);
    put(out+8,0);
    put(out+16,error);
    put(out+24,policy);
    put(out+32,64);
    put(out+40,sizeOut-64);
    put(out+48,0);
    put(out+56,0);
    if(policy==1) std::memcpy(out+64,"{\"content\":[{\"type\":\"text\",\"text\":\"",35);
    else std::memcpy(out+64,"{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"",59);
    B* d=out+64+prefix;
    if(encoded==n) std::memcpy(d,src,n);
    else if constexpr(Method==0) grouped<false>(src,n,d);
    else if constexpr(Method==3) grouped<true>(src,n,d);
    else if constexpr(Method==4) scatter<true>(src,n,d);
    else by_block<Method>(src,n,d);
    if(error) std::memcpy(out+cursor-1,"\"}],\"isError\":true}",19);
    else std::memcpy(out+cursor-1,"\"}],\"isError\":false}",20);
    return 64;
}

#define EXPORT(name,idx) extern "C" U name(const B*s,U n,B*d,U cap,B*w,U len) {return construct<idx>(s,n,d,cap,w,len);}
EXPORT(cgroups,0)
EXPORT(cblock,1)
EXPORT(csplit,2)
EXPORT(cduet,3)
EXPORT(clane,4)
