// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Vectorized peers of the mixed-payload HIA plans. Exact borrowed-buffer ABI.
use std::arch::x86_64::*;
use std::ptr::copy_nonoverlapping;

const CODES:[u8;32]=*b"\0\0\0\0\0\0\0\0btn\0fr\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const HEX:&[u8;16]=b"0123456789abcdef";

const fn tokens()->[u64;256] {
    let mut t=[0u64;256];
    let mut i=0;
    while i<256 {
        let c=if i<32 {CODES[i] as u64} else if i==34 || i==92 {i as u64} else {0};
        t[i]=if c!=0 {
            0x020300000000005c | (c<<8)
        } else if i<32 {
            0x063f00003030755c | (HEX[i>>4] as u64)<<32 | (HEX[i&15] as u64)<<40
        } else {0};
        i+=1;
    }
    t
}
static TOKENS:[u64;256]=tokens();

#[inline(always)]
unsafe fn special(dst:*mut u8,code:u8)->usize {
    let t=TOKENS[code as usize];
    _mm512_mask_storeu_epi8(dst.cast(),(t>>48)&255,_mm512_set1_epi64(t as i64));
    (t>>56) as usize
}

#[inline(always)]
unsafe fn scatter<const LIGHT:bool>(src:*const u8,n:usize,dst:*mut u8) {
    let mut at=0;
    let mut p=0;
    while at<n {
        let width=(n-at).min(64);
        let mut active=if LIGHT && width==64 {!0} else {_bzhi_u64(!0,width as u32)};
        let v=if LIGHT && width==64 {_mm512_loadu_si512(src.add(at).cast())}
            else {_mm512_mask_loadu_epi8(_mm512_set1_epi8(32),active,src.add(at).cast())};
        let mut esc=_mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32))|
                    _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
                    _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        if esc==0 {
            if LIGHT && width==64 {_mm512_storeu_si512(dst.add(p).cast(),v)}
            else {_mm512_mask_storeu_epi8(dst.add(p).cast(),active,v)}
            p+=width;
        } else {
            while esc!=0 {
                let bit=_blsi_u64(esc);
                let before=active & (bit-1);
                active^=before|bit;
                let c=_mm_cvtsi128_si32(_mm512_castsi512_si128(_mm512_maskz_compress_epi8(bit,v)));
                _mm512_mask_compressstoreu_epi8(dst.add(p).cast(),before,v);
                p+=before.count_ones() as usize;
                p+=special(dst.add(p),c as u8);
                esc=_blsr_u64(esc);
            }
            _mm512_mask_compressstoreu_epi8(dst.add(p).cast(),active,v);
            p+=active.count_ones() as usize;
        }
        at+=width;
    }
}

const fn spellings()->[i64;256] {
    let t=tokens();
    let mut a=[0i64;256];
    let mut i=0;
    while i<256 {
        a[i]=if t[i]==0 {i as i64} else {(t[i]&0xffffffffffff) as i64};
        i+=1;
    }
    a
}
#[repr(align(64))]
struct Bytes([i64;256]);
static BYTES:Bytes=Bytes(spellings());

#[inline(always)]
unsafe fn lookup(s:*const u8)->__m512i {
    let ids=_mm512_cvtepu8_epi64(_mm_loadl_epi64(s.cast()));
    _mm512_i64gather_epi64::<8>(ids,BYTES.0.as_ptr())
}
#[inline(always)]
unsafe fn commit(d:*mut u8,v:__m512i)->*mut u8 {
    let mask=_mm512_test_epi8_mask(v,v);
    _mm512_mask_compressstoreu_epi8(d.cast(),mask,v);
    d.add(mask.count_ones() as usize)
}
#[inline(always)]
unsafe fn grouped<const PAIR:bool>(mut s:*const u8,mut n:usize,mut d:*mut u8) {
    if PAIR {
        while n>=16 {
            let v=lookup(s);
            let w=lookup(s.add(8));
            d=commit(commit(d,v),w);
            n-=16;
            s=s.add(16);
        }
    }
    while n>=8 {
        d=commit(d,lookup(s));
        s=s.add(8);
        n-=8;
    }
    if n!=0 {
        let k=(1u16<<n)-1;
        let ids=_mm512_cvtepu8_epi64(_mm_maskz_loadu_epi8(k,s.cast()));
        let v=_mm512_mask_i64gather_epi64::<8>(_mm512_setzero_si512(),k as u8,ids,BYTES.0.as_ptr());
        commit(d,v);
    }
}

#[inline(always)]
unsafe fn pairs(v:__m256i,escape:u32)->__m512i {
    let words=_mm512_cvtepu8_epi16(v);
    let pair=_mm512_or_si512(_mm512_slli_epi16::<8>(words),_mm512_set1_epi16(92));
    _mm512_mask_mov_epi16(words,escape,pair)
}

#[inline(always)]
unsafe fn by_block<const MODE:u8>(mut src:*const u8,mut n:usize,mut dst:*mut u8) {
    let map=_mm512_broadcast_i32x4(_mm_loadu_si128(CODES.as_ptr().cast()));
    while n!=0 {
        let width=n.min(64);
        let active=_bzhi_u64(!0,width as u32);
        let v=if width==64 {_mm512_loadu_si512(src.cast())} else {_mm512_maskz_loadu_epi8(active,src.cast())};
        let ctrl=active & _mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32));
        let esc=ctrl | _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
                       _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        if esc==0 && width==64 {
            _mm512_storeu_si512(dst.cast(),v);
            dst=dst.add(64);
        } else {
            let low=_mm512_and_si512(v,_mm512_set1_epi8(-6));
            let brief=_mm512_cmpeq_epi8_mask(low,_mm512_set1_epi8(8))|
                      _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(10));
            if ctrl & !brief !=0 {
                let count=width+esc.count_ones() as usize+4*(ctrl & !brief).count_ones() as usize;
                if MODE==1 {grouped::<false>(src,width,dst)} else {scatter::<true>(src,width,dst)}
                dst=dst.add(count);
                src=src.add(width);
                n-=width;
                continue;
            }
            let codes=_mm512_mask_shuffle_epi8(v,ctrl,map,v);
            let lo=pairs(_mm512_castsi512_si256(codes),esc as u32);
            let hi=pairs(_mm512_extracti64x4_epi64::<1>(codes),(esc>>32) as u32);
            dst=commit(commit(dst,lo),hi);
        }
        src=src.add(width);
        n-=width;
    }
}

#[inline(always)]
unsafe fn valid(src:*const u8,n:usize)->bool {
    let mut pos=0;
    while pos<n {
        let b=*src.add(pos);
        pos+=1;
        if b<128 {continue}
        let (mut acc,width,low)=match b {
            194..=223=>((b&31) as u32,1,128),
            224..=239=>((b&15) as u32,2,2048),
            240..=244=>((b&7) as u32,3,65536),
            _=>return false,
        };
        if width>n-pos {return false}
        for _ in 0..width {
            let next=*src.add(pos);
            if next&192!=128 {return false}
            acc=(acc<<6)|((next&63) as u32);
            pos+=1;
        }
        if acc<low || acc>1114111 || (55296..=57343).contains(&acc) {return false}
    }
    true
}

#[inline(always)]
unsafe fn construct<const MODE:u8>(s:*const u8,size:usize,out:*mut u8,cap:usize,w:*mut u8,space:usize)->u64 {
    let get=|offset:usize|s.add(offset).cast::<usize>().read_unaligned();
    let set=|offset:usize,v:usize|out.add(offset).cast::<usize>().write_unaligned(v);
    let put=|offset:usize,v:usize|w.add(offset).cast::<usize>().write_unaligned(v);
    let invalid=0xffff_ffff;
    if size<64 || get(0)!=3544422320499348040 || get(8)!=1 {return invalid}
    let (error,policy,n)=(get(16),get(24),get(32));
    if error>1 || policy>2 || n!=size-64 || (get(40)|get(48)|get(56))!=0 {return invalid}
    if n>3074457345618258580 {return 0xffff_fffc}
    if cap<32 {return 0xffff_fffe}
    let grow=|kind,need| {
        set(0,3616443635283937096);
        set(8,kind);
        set(16,need);
        set(24,0);
        0xffff_ffd0
    };
    if space<16384+n {return grow(1,16384+n)}
    let src=s.add(64);
    let mut total=n;
    let mut ascii=true;
    let mut i=0;
    while i<n {
        let q=(n-i).min(64);
        let v=if q==64 {_mm512_loadu_si512(src.add(i).cast())}
            else {_mm512_mask_loadu_epi8(_mm512_set1_epi8(32),_bzhi_u64(!0,q as u32),src.add(i).cast())};
        ascii &= _mm512_movepi8_mask(v)==0;
        let ctrl=_mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32));
        let esc=ctrl|_mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
                     _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        if esc!=0 {
            let bits=_mm512_and_si512(v,_mm512_set1_epi8(-6));
            let brief=_mm512_cmpeq_epi8_mask(bits,_mm512_set1_epi8(8))|
                      _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(10));
            total+=esc.count_ones() as usize+4*(ctrl & !brief).count_ones() as usize;
        }
        i+=q;
    }
    if !ascii && !valid(src,n) {return invalid}
    copy_nonoverlapping(src,w.add(16384),n);
    let prefix:&[u8]=if policy==1 {b"{\"content\":[{\"type\":\"text\",\"text\":\""}
                         else {b"{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\""};
    let suffix:&[u8]=if error==1 {b"\"}],\"isError\":true}"} else {b"\"}],\"isError\":false}"};
    let cursor=65+prefix.len()+total;
    put(8232,0);
    put(8248,cursor);
    let Some(need)=cursor.checked_add(suffix.len()-1) else {return 0xffff_fffc};
    if need>cap {return grow(2,need)}
    put(8232,1);
    set(0,3544424519522603592);
    set(8,0);
    set(16,error);
    set(24,policy);
    set(32,64);
    set(40,need-64);
    set(48,0);
    set(56,0);
    copy_nonoverlapping(prefix.as_ptr(),out.add(64),prefix.len());
    let dst=out.add(64+prefix.len());
    if n==total {copy_nonoverlapping(src,dst,n)}
    else if MODE==0 {grouped::<false>(src,n,dst)}
    else if MODE==3 {grouped::<true>(src,n,dst)}
    else if MODE==4 {scatter::<true>(src,n,dst)}
    else {by_block::<MODE>(src,n,dst)}
    copy_nonoverlapping(suffix.as_ptr(),out.add(cursor-1),suffix.len());
    64
}

macro_rules! export {
    ($name:ident,$i:literal)=> {
        #[no_mangle]
        pub unsafe extern "C" fn $name(s:*const u8,n:usize,d:*mut u8,cap:usize,w:*mut u8,len:usize)->u64 {
            construct::<$i>(s,n,d,cap,w,len)
        }
    }
}
export!(rgroups,0);
export!(rblock,1);
export!(rsplit,2);
export!(rduet,3);
export!(rlane,4);
