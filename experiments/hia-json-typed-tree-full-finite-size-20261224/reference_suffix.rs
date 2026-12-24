// Test-only independent typed-record construction, not Runtime input admission.
use serde_json::{Value,Number,Map};
fn take<'a>(data:&mut &'a [u8],n:usize)->Option<&'a [u8]> {
 if n>data.len(){return None}
 let (a,b)=data.split_at(n);*data=b;Some(a)
}
fn parse(data:&mut &[u8],depth:usize)->Option<Value>{
 if depth>8{return None}
 let tag=take(data,1)?[0];
 let value=u64::from_le_bytes(take(data,8)?.try_into().ok()?);
 let len=usize::try_from(value).ok()?;
 Some(match tag{
  0 if value==0=>Value::Null,
  1 if value==0=>Value::Bool(false),
  2 if value==0=>Value::Bool(true),
  3=>Value::Number(Number::from(value)),
  4=>Value::Number(Number::from(value as i64)),
  5=>Value::String(std::str::from_utf8(take(data,len)?).ok()?.to_owned()),
  6 if len<=255=>{let mut a=Vec::with_capacity(len);for _ in 0..len{a.push(parse(data,depth+1)?)}Value::Array(a)},
  7 if len<=127=>{let mut m=Map::new();for _ in 0..len{
    let key=match parse(data,depth+1)?{Value::String(s)=>s,_=>return None};
    let item=parse(data,depth+1)?;if m.insert(key,item).is_some(){return None}
   }Value::Object(m)},
  8=>Value::Number(Number::from_f64(f64::from_bits(value))?),
  _=>return None,
 })
}
#[no_mangle]
pub unsafe extern "C" fn typed_tree_reference(data:*const u8,n:usize)->u64{
 if n>1<<20{return 0xffffffff}
 let mut raw=std::slice::from_raw_parts(data,n);
 if take(&mut raw,8)!=Some(b"HJSZ0005"){return 0xffffffff}
 match parse(&mut raw,0){Some(v) if raw.is_empty()=>serialized_json_size(&v).map(|n|n as u64).unwrap_or(0xffffffff),_=>0xffffffff}
}
