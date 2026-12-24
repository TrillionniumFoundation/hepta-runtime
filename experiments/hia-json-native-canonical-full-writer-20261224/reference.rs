// Test-only exact original serde_json Value canonical writer.
#[no_mangle]
pub unsafe extern "C" fn canonical_reference(data:*const u8,n:usize,out:*mut u8,cap:usize)->u32{
 if n>1<<20||cap>1<<20{return 0xffffffff}
 let raw=std::slice::from_raw_parts(data,n);
 let v:serde_json::Value=match serde_json::from_slice(raw){Ok(v)=>v,Err(_)=>return 0xffffffff};
 let bytes=match serde_json::to_vec(&v){Ok(v)=>v,Err(_)=>return 0xffffffff};
 if bytes.len()>cap{return 0xffffffff}
 std::ptr::copy_nonoverlapping(bytes.as_ptr(),out,bytes.len());bytes.len() as u32
}
