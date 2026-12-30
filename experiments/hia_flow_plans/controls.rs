// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#![no_std]

#[no_mangle]
pub extern "C" fn rs_flow_mix(a: u32, b: u32) -> u32 {
    if a < b { a.wrapping_mul(b) } else { a ^ b }
}

#[no_mangle]
pub extern "C" fn rs_flow_exchange(a: u32, b: u32, n: u32) -> u32 {
    if n & 1 != 0 { b } else { a }
}

#[no_mangle]
pub extern "C" fn rs_flow_logic(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32) -> u32 {
    let mask = (d & !c) | e;
    let altered = mask ^ f;
    let product = a.wrapping_add(b).wrapping_mul(altered);
    let normal = if b != c { product } else { altered };
    let special = if a == b { product.wrapping_sub(d) } else { mask };
    if (c < d) & ((e <= f) | (f < a)) { normal } else { special }
}

#[no_mangle]
pub extern "C" fn rs_flow_saturate(a: u32, b: u32) -> u32 {
    a.saturating_add(b)
}

#[no_mangle]
pub extern "C" fn rs_z(a: u32, b: u32) -> u32 {
    a.wrapping_mul(65537).wrapping_add(b)
}
