// Independent test-only original serde_json Value writer, raw source bytes.
#[no_mangle]
pub unsafe extern "C" fn raw_json_size(data:*const u8,n:usize)->u64{
 if n>1<<20{return 0xffffffff}
 let raw=std::slice::from_raw_parts(data,n);
 let v:serde_json::Value=match serde_json::from_slice(raw){Ok(v)=>v,Err(_)=>return 0xffffffff};
 serialized_json_size(&v).map(|n|n as u64).unwrap_or(0xffffffff)
}
