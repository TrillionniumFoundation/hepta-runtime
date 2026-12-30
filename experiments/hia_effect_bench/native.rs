// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Rust version of the fixed buffer ABI. Callers provide disjoint, live blocks of
// the given extents. Raw pointers match the ABI; each destination is preflighted.
use std::ptr::{copy_nonoverlapping as copy,read_unaligned,write_unaligned};
use std::sync::atomic::{compiler_fence,Ordering};
const BAD:u64 = 0xffff_ffff;
const SMALL:u64 = BAD-1;
const LIMIT:u64 = BAD-2;

extern "C" {
    fn benchmark_bounds()->!;
}

#[no_mangle]
pub unsafe extern "C" fn rust_bytesum(src:*const u8,n:usize,out:*mut u8,cap:usize,
                                       work:*mut u8,space:usize)->u64 {
    let mut h=5381u32;
    for i in 0..n {
        h=h.wrapping_mul(33)^u32::from(*src.add(i));
    }
    if cap==0 { benchmark_bounds() }
    *out=h as u8;
    compiler_fence(Ordering::SeqCst);
    if space==0 { benchmark_bounds() }
    *work=h as u8;
    h as u64
}

#[no_mangle]
pub unsafe extern "C" fn rust_multi(src:*const u8,n:usize,out:*mut u8,cap:usize,
                                     _work:*mut u8,_space:usize)->u64 {
    if n<24 || n>=(1<<28) || read_unaligned(src.cast::<u64>())!=u64::from_le_bytes(*b"HMRFQ001")
        || read_unaligned(src.add(16).cast::<u64>())!=(n-24) as u64 { return BAD }
    let flag=read_unaligned(src.add(8).cast::<u64>());
    if flag>1 { return BAD }
    let text=n-24+1+26*(flag as usize);
    if cap<32+text { return SMALL }
    copy(b"HMRFR001".as_ptr(),out,8);
    write_unaligned(out.add(8).cast::<u64>(),flag);
    write_unaligned(out.add(16).cast::<u64>(),text as u64);
    write_unaligned(out.add(24).cast::<u64>(),0);
    if flag!=0 { copy(b"multi-file read rejected: ".as_ptr(),out.add(32),26) }
    copy(src.add(24),out.add(32+26*(flag as usize)),n-24);
    *out.add(32+text-1)=10;
    32
}

#[inline(always)]
fn code(c:u8)->u8 {
    match c {
        34|92=>c,8=>b'b',9=>b't',10=>b'n',12=>b'f',13=>b'r',_=>0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_wire(src:*const u8,n:usize,out:*mut u8,cap:usize,
                                    _work:*mut u8,_space:usize)->u64 {
    if n>65536 { return LIMIT }
    let mut size=79usize;
    for i in 0..n {
        let c=*src.add(i);
        size+=if code(c)!=0 {2} else if c<32 {6} else {1};
        if size>65536 { return LIMIT }
    }
    if cap<size { return SMALL }
    let prefix:&[u8;59]=b"{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"";
    let suffix:&[u8;20]=b"\"}],\"isError\":false}";
    copy(prefix.as_ptr(),out,59);
    let mut pos=59;
    for i in 0..n {
        let c=*src.add(i);
        let a=code(c);
        if a!=0 {
            *out.add(pos)=92;
            *out.add(pos+1)=a;
            pos+=2;
        } else if c<32 {
            let hex=b"0123456789abcdef";
            copy(b"\\u00".as_ptr(),out.add(pos),4);
            *out.add(pos+4)=hex[(c>>4) as usize];
            *out.add(pos+5)=hex[(c&15) as usize];
            pos+=6;
        } else {
            *out.add(pos)=c;
            pos+=1;
        }
    }
    copy(suffix.as_ptr(),out.add(pos),20);
    size as u64
}
