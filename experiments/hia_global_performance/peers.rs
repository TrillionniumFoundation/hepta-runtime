// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Helpers are visible to the optimizer with normal Rust inlining.
#![no_std]

macro_rules! nested {
    ($name:ident,$ty:ty) => {
        mod $name {
            pub fn fn3(x:$ty)->$ty { x.wrapping_sub(3) }
            pub fn fn2(x:$ty)->$ty { fn3(x) }
            pub fn fn1(x:$ty)->$ty { fn2(x) }
            pub fn plus(x:$ty)->$ty { x.wrapping_add(1) }
        }
    }
}
nested!(byte,u8);
nested!(word,u32);
fn twice(x:u32)->u32 { x.wrapping_add(x) }
fn adjust(x:u32)->u32 { x.wrapping_mul(3).wrapping_add(5) }
macro_rules! export {
    ($name:ident($($x:ident),*)=$body:expr) => {
        #[no_mangle]
        pub extern "C" fn $name($($x:u32),*)->u32 { $body }
    }
}
export!(rust_depth8_source(x)=byte::fn1(x as u8) as u32);
export!(rust_depth8b_source(x)=byte::fn1(x as u8) as u32);
export!(rust_depth32_source(x)=word::fn1(x));
export!(rust_repeat8_source(x)=byte::plus(byte::plus(x as u8)) as u32);
export!(rust_repeat32_source(x)=word::plus(word::plus(x)));
export!(rust_repeat32b_source(x)=word::plus(word::plus(x)));
export!(rust_call8_source(x)=byte::plus(x as u8) as u32);
export!(rust_static_depth_source()=byte::fn1(1) as u32);
export!(rust_static_repeat_source()=byte::plus(byte::plus(253)) as u32);
export!(rust_branch_source(x,flag)=if flag&1!=0 { x.wrapping_add(1) } else { twice(x).wrapping_add(2) });
export!(rust_pair_source(x,y)=adjust(x).wrapping_add(adjust(y)));

export!(rust_depth8_leaf(x)=x.wrapping_sub(3)&255);
export!(rust_depth8b_leaf(x)=x.wrapping_sub(3)&255);
export!(rust_depth32_leaf(x)=x.wrapping_sub(3));
export!(rust_repeat8_leaf(x)=x.wrapping_add(2)&255);
export!(rust_repeat32_leaf(x)=x.wrapping_add(2));
export!(rust_repeat32b_leaf(x)=x.wrapping_add(2));
export!(rust_call8_leaf(x)=x.wrapping_add(1)&255);
export!(rust_static_depth_leaf()=254);
export!(rust_static_repeat_leaf()=255);
export!(rust_branch_leaf(x,flag)={
    let inc=x.wrapping_add(1);
    if flag&1!=0 {inc} else {inc.wrapping_add(inc)}
});
export!(rust_branch_shift(x,flag)=x.wrapping_add(1)<<((flag&1)^1));
export!(rust_pair_leaf(x,y)=x.wrapping_add(y).wrapping_mul(3).wrapping_add(10));
#[cfg(pair_follow)]
#[no_mangle]
pub extern "C" fn rust_pair_balanced(x:u32,y:u32)->u32 {
    let sum=x.wrapping_add(y);
    sum.wrapping_add(10).wrapping_add(sum.wrapping_add(sum))
}
