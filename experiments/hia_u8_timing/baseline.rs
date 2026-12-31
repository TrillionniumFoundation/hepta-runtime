// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#![no_std]

#[no_mangle]
pub extern "C" fn rst0(x: u8) -> u8 {
    let a = x.wrapping_add(x);
    a.wrapping_add(a).wrapping_sub(x)
}

#[no_mangle]
pub extern "C" fn rst1(x: u8) -> u8 {
    x.wrapping_mul(x).wrapping_add(255).wrapping_add(1)
}

#[no_mangle]
pub extern "C" fn rst2(x: u8) -> u8 {
    x.wrapping_add(x.wrapping_sub(x))
}
