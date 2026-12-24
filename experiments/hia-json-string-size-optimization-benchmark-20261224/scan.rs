#[no_mangle]
pub unsafe extern "C" fn json_string_size(p:*const u8,n:u64)->u64 {
 let bytes=std::slice::from_raw_parts(p,n as usize);
 let mut sum=2u32;
 for &b in bytes {sum+=if matches!(b,8|9|10|12|13|34|92) {2} else if b<32 {6} else {1};}
 u64::from(sum)
}
