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
unsafe fn scatter(src:*const u8,n:usize,dst:*mut u8) {
    let mut at=0;
    let mut p=0;
    while at<n {
        let width=(n-at).min(64);
        let mut active=_bzhi_u64(!0,width as u32);
        let v=_mm512_mask_loadu_epi8(_mm512_set1_epi8(32),active,src.add(at).cast());
        let mut esc=_mm512_cmplt_epu8_mask(v,_mm512_set1_epi8(32))|
                    _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(34))|
                    _mm512_cmpeq_epi8_mask(v,_mm512_set1_epi8(92));
        if esc==0 {
            _mm512_mask_storeu_epi8(dst.add(p).cast(),active,v);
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

#[inline(always)]
unsafe fn wire<const METHOD:u8>(src:*const u8,n:usize,out:*mut u8,cap:usize)->u64 {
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
        len+=if c<32 {if CODES[c as usize]==0 {6} else {2}} else if c==34 || c==92 {2} else {1};
        if len>65536 {return LIMIT}
        i+=1;
    }
    if len>cap {return LIMIT+1}
    let prefix:&[u8;59]=b"{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"";
    let suffix:&[u8;20]=b"\"}],\"isError\":false}";
    copy_nonoverlapping(prefix.as_ptr(),out,59);
    let dst=out.add(59);
    if len==79+n {
        copy_nonoverlapping(src,dst,n);
    } else if METHOD==1 {
        scatter(src,n,dst);
    } else {
        let mut p=0;
        for i in 0..n {
            let c=*src.add(i);
            if METHOD==2 {
                if c<32 || c==34 || c==92 {
                    p+=special(dst.add(p),c);
                } else {
                    *dst.add(p)=c;
                    p+=1;
                }
            } else if c<32 {
                let code=CODES[c as usize];
                if code!=0 {
                    *dst.add(p)=92;
                    *dst.add(p+1)=code;
                    p+=2;
                } else {
                    copy_nonoverlapping(b"\\u00".as_ptr(),dst.add(p),4);
                    *dst.add(p+4)=48+(c>>4);
                    *dst.add(p+5)=HEX[(c&15) as usize];
                    p+=6;
                }
            } else if c==34 || c==92 {
                *dst.add(p)=92;
                *dst.add(p+1)=c;
                p+=2;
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
pub unsafe extern "C" fn rbranch(src:*const u8,n:usize,out:*mut u8,cap:usize,_w:*mut u8,_k:usize)->u64 {
    wire::<0>(src,n,out,cap)
}
#[no_mangle]
pub unsafe extern "C" fn rtile(src:*const u8,n:usize,out:*mut u8,cap:usize,_w:*mut u8,_k:usize)->u64 {
    wire::<1>(src,n,out,cap)
}
#[no_mangle]
pub unsafe extern "C" fn rtable(src:*const u8,n:usize,out:*mut u8,cap:usize,_w:*mut u8,_k:usize)->u64 {
    wire::<2>(src,n,out,cap)
}
