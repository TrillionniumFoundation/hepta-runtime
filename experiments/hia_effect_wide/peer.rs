// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Vectorized peers of the two HIA plans. Exact borrowed-buffer ABI.
use std::arch::x86_64::*;
use std::ptr::copy_nonoverlapping;

#[inline(always)]
fn symbol(c:u8)->u8 {
    match c {
        34|92=>c, 8=>b'b',9=>b't',10=>b'n',12=>b'f',13=>b'r', _=>0
    }
}

#[inline(always)]
unsafe fn wire<const WIDE:bool>(src:*const u8,n:usize,out:*mut u8,cap:usize)->u64 {
    const LIMIT:u64=0xffff_fffd;
    if n>65536 {return LIMIT}
    let mut len=79usize;
    let mut i=0;
    while i<n && len<=65536-6*64 {
        let chunk=(n-i).min(64);
        let v=if chunk==64 {_mm512_loadu_si512(src.add(i).cast())}
              else {_mm512_mask_loadu_epi8(_mm512_set1_epi8(32),(1u64<<chunk)-1,src.add(i).cast())};
        let ctrl=_mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32));
        let quoted=_mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
                   _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        len+=chunk;
        if ctrl|quoted!=0 {
            let group=_mm512_and_si512(v,_mm512_set1_epi8(-6));
            let short=_mm512_cmpeq_epi8_mask(group,_mm512_set1_epi8(8))|
                      _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(10));
            len+=(ctrl|quoted).count_ones() as usize+4*(ctrl & !short).count_ones() as usize;
        }
        i+=chunk;
    }
    while i<n {
        let c=*src.add(i);
        len+=if symbol(c)!=0 {2} else if c<32 {6} else {1};
        if len>65536 {return LIMIT}
        i+=1;
    }
    if len>cap {return LIMIT+1}
    let prefix:&[u8;59]=b"{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"";
    let suffix:&[u8;20]=b"\"}],\"isError\":false}";
    copy_nonoverlapping(prefix.as_ptr(),out,59);
    let dst=out.add(59);
    if len==79+n {
        if WIDE {
            let mut p=0;
            while n-p>=64 {
                let word=_mm512_loadu_si512(src.add(p).cast());
                _mm512_storeu_si512(dst.add(p).cast(),word);
                p+=64;
            }
            if n!=p {
                let mask=(1u64<<(n-p))-1;
                let last=_mm512_maskz_loadu_epi8(mask,src.add(p).cast());
                _mm512_mask_storeu_epi8(dst.add(p).cast(),mask,last);
            }
        } else {
            copy_nonoverlapping(src,dst,n);
        }
    } else {
        let mut p=0;
        for j in 0..n {
            let c=*src.add(j);
            let code=symbol(c);
            if code!=0 {
                *dst.add(p)=92;
                *dst.add(p+1)=code;
                p+=2;
            } else if c<32 {
                let hex=b"0123456789abcdef";
                copy_nonoverlapping(b"\\u00".as_ptr(),dst.add(p),4);
                *dst.add(p+4)=hex[(c>>4) as usize];
                *dst.add(p+5)=hex[(c&15) as usize];
                p+=6;
            } else {
                *dst.add(p)=c;
                p+=1;
            }
        }
    }
    copy_nonoverlapping(suffix.as_ptr(),out.add(len-20),20);
    len as u64
}

#[no_mangle]
pub unsafe extern "C" fn rvec(src:*const u8,n:usize,out:*mut u8,cap:usize,_w:*mut u8,_k:usize)->u64 {
    wire::<true>(src,n,out,cap)
}
#[no_mangle]
pub unsafe extern "C" fn rmem(src:*const u8,n:usize,out:*mut u8,cap:usize,_w:*mut u8,_k:usize)->u64 {
    wire::<false>(src,n,out,cap)
}
