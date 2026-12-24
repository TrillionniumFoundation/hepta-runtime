// Independent exact pinned serde_json Value formatting for raw IEEE binary64 bits.
#[no_mangle]
pub unsafe extern "C" fn finite_reference(bits:u64,out:*mut u8,n:usize)->u32{
 if n<24{return 0xffffffff}
 let number=match serde_json::Number::from_f64(f64::from_bits(bits)){Some(v)=>v,None=>return 0xffffffff};
 let bytes=match serde_json::to_vec(&serde_json::Value::Number(number)){Ok(v)=>v,Err(_)=>return 0xffffffff};
 if bytes.len()>n{return 0xffffffff}
 std::ptr::copy_nonoverlapping(bytes.as_ptr(),out,bytes.len());bytes.len() as u32
}
