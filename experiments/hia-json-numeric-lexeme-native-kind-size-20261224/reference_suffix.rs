// Test-only reference of the pinned Runtime Rust JSON parser/writer.
#[no_mangle]
pub unsafe extern "C" fn number_reference(data:*const u8,n:usize,out:*mut u64)->u32{
 if n>1<<20{return 0xffffffff}
 let raw=std::slice::from_raw_parts(data,n);
 let v:serde_json::Value=match serde_json::from_slice(raw){Ok(v)=>v,Err(_)=>return 0xffffffff};
 let number=match v.as_number(){Some(x)=>x,None=>return 0xffffffff};
 let kind=if number.is_f64(){2}else if number.is_i64(){0}else{1};
 let f=match serde_json::from_slice::<f64>(raw){Ok(v)=>v,Err(_)=>return 0xfffffffc};
 let size=match serialized_json_size(&v){Ok(v)=>v,Err(_)=>return 0xffffffff};
 *out.add(0)=f.to_bits();*out.add(1)=size as u64;
 kind
}
