// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#![no_std]

#[no_mangle]
pub extern "C" fn rust_madd(a: u32,b: u32,c: u32) -> u32 {
    a.wrapping_mul(b).wrapping_add(c)
}

#[no_mangle]
pub extern "C" fn rust_mask(a: u32,b: u32,c: u32) -> u32 {
    (a&c)|(b&!c)
}

#[no_mangle]
pub extern "C" fn rust_affine(a: u32,b: u32,c: u32) -> u32 {
    a.wrapping_mul(2).wrapping_add(b.wrapping_mul(3)).wrapping_add(c.wrapping_mul(5))
}

#[no_mangle]
pub extern "C" fn rust_median(a: u32,b: u32,c: u32) -> u32 {
    c.clamp(a.min(b),a.max(b))
}

#[no_mangle]
pub extern "C" fn rust_dist(a: u32,b: u32,c: u32) -> u32 {
    a.abs_diff(b).wrapping_add(c)
}

#[no_mangle]
pub extern "C" fn rust_credit(a: u32,b: u32,c: u32) -> u32 {
    a.checked_add(b).unwrap_or(c)
}

#[no_mangle]
pub extern "C" fn rust_route(a: u32,b: u32,c: u32) -> u32 {
    if a<b { (a^c).wrapping_add(a&b) } else { b.wrapping_sub(c)^(c|a) }
}

#[no_mangle]
pub extern "C" fn rust_defer(a: u32,b: u32,mut c: u32) -> u32 {
    if a<b { return c; }
    for _ in 0..8 {
        c = c.wrapping_mul(1664525).wrapping_add(a)^b;
    }
    c
}

#[no_mangle]
pub extern "C" fn rust_blend(a: u32,b: u32,c: u32) -> u32 {
    let lhs=(a^c).wrapping_add(a&b);
    let rhs=b.wrapping_sub(c)^(c|a);
    let choose=0u32.wrapping_sub((a<b) as u32);
    rhs^((rhs^lhs)&choose)
}
