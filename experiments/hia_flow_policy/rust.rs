// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#![no_std]
#[no_mangle]
pub extern "C" fn rust_sat(a:u32, b:u32) -> u32 {
    a.saturating_add(b)
}
