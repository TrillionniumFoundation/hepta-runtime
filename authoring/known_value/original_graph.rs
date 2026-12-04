// Qualification only. Value construction and Serialize are the unchanged locked serde_json crate.
use serde_json::{Map,Number,Value};
use std::io::{self,Read,Write};
fn u64at(b:&[u8],at:usize)->u64{u64::from_le_bytes(b[at..at+8].try_into().unwrap())}
fn graph_value(b:&[u8])->Value{
 let count=u64at(b,24)as usize;let start=64+count*64;
 let mut values:Vec<Option<Value>>=(0..count).map(|_|None).collect();
 for index in (0..count).rev(){
  let at=64+index*64;let kind=u64at(b,at);let x=u64at(b,at+8);let n=u64at(b,at+16)as usize;
  let value=match kind{
   0=>Value::Null,1=>Value::Bool(x!=0),2=>Value::Number(Number::from(x as i64)),3=>Value::Number(Number::from(x)),
   4=>Value::Number(Number::from_f64(f64::from_bits(x)).unwrap()),
   5=>Value::String(std::str::from_utf8(&b[start+x as usize..start+x as usize+n]).unwrap().to_owned()),
   6|7=>{
    let mut child=index+1;let end=u64at(b,at+24)as usize;let mut array=Vec::new();let mut object=Map::new();
    while child<end{
     let ca=64+child*64;let v=values[child].take().unwrap();
     if kind==6{array.push(v)}else{
      let ka=start+u64at(b,ca+40)as usize;let kl=u64at(b,ca+48)as usize;
      let key=std::str::from_utf8(&b[ka..ka+kl]).unwrap().to_owned();assert!(object.insert(key,v).is_none());
     }
     child=u64at(b,ca+24)as usize;
    }
    if kind==6{assert_eq!(array.len(),n);Value::Array(array)}else{assert_eq!(object.len(),n);Value::Object(object)}
   },
   8=>Value::Number(serde_json::from_slice::<Number>(&b[start+x as usize..start+x as usize+n]).unwrap()),
   _=>panic!("unknown test graph tag")
  };
  values[index]=Some(value);
 }
 values[0].take().unwrap()
}
fn append(v:&Value,key:Option<&str>,nodes:&mut Vec<[u64;8]>,data:&mut Vec<u8>){
 let at=nodes.len();nodes.push([0;8]);
 if let Some(k)=key{nodes[at][5]=data.len()as u64;nodes[at][6]=k.len()as u64;data.extend(k.as_bytes())}
 match v{
  Value::Null=>{},
  Value::Bool(x)=>{nodes[at][0]=1;nodes[at][1]=u64::from(*x)},
  Value::Number(x)=>{
   if x.is_f64(){nodes[at][0]=4;nodes[at][1]=x.as_f64().unwrap().to_bits()}
   else if let Some(n)=x.as_u64(){nodes[at][0]=3;nodes[at][1]=n}
   else{nodes[at][0]=2;nodes[at][1]=x.as_i64().unwrap()as u64}
  },
  Value::String(x)=>{nodes[at][0]=5;nodes[at][1]=data.len()as u64;nodes[at][2]=x.len()as u64;data.extend(x.as_bytes())},
  Value::Array(xs)=>{nodes[at][0]=6;nodes[at][2]=xs.len()as u64;for x in xs{append(x,None,nodes,data)}},
  Value::Object(xs)=>{nodes[at][0]=7;nodes[at][2]=xs.len()as u64;for(k,v)in xs.iter().rev(){append(v,Some(k),nodes,data)}}
 }
 nodes[at][3]=nodes.len()as u64;
}
fn graph(v:&Value)->Vec<u8>{
 let mut nodes=Vec::new();let mut data=Vec::new();append(v,None,&mut nodes,&mut data);
 let mut out=b"HJVGRQ01".to_vec();
 for n in [1,0,nodes.len()as u64,0,data.len()as u64,0,0]{out.extend(n.to_le_bytes())}
 for node in nodes{for n in node{out.extend(n.to_le_bytes())}}
 out.extend(data);out
}
fn main(){
 let mut input=io::stdin().lock();let mut output=io::BufWriter::new(io::stdout().lock());
 loop{
  let mut len=[0;8];match input.read_exact(&mut len){Ok(())=>{},Err(e)if e.kind()==io::ErrorKind::UnexpectedEof=>break,Err(e)=>panic!("{e}")}
  let mut b=vec![0;u64::from_le_bytes(len)as usize];input.read_exact(&mut b).unwrap();
  let result=if &b[..8]==b"HJVRAW01"{
   assert_eq!(u64at(&b,16)as usize,b.len()-24);
   if u64at(&b,8)==1{serde_json::from_slice::<Value>(&b[24..])}else{serde_json::from_slice::<Map<String,Value>>(&b[24..]).map(Value::Object)}
  }else{Ok(graph_value(&b))};
  match result{
   Ok(v)=>{
    let g=graph(&v);let compact=serde_json::to_vec(&v).unwrap();let pretty=serde_json::to_vec_pretty(&v).unwrap();
    for n in [0,g.len()as u64,compact.len()as u64,pretty.len()as u64]{output.write_all(&n.to_le_bytes()).unwrap()}
    output.write_all(&g).unwrap();output.write_all(&compact).unwrap();output.write_all(&pretty).unwrap();
   },
   Err(error)=>{
    let text=error.to_string();for n in [1,0,0,text.len()as u64]{output.write_all(&n.to_le_bytes()).unwrap()}
    output.write_all(text.as_bytes()).unwrap();
   }
  }
 }
 output.flush().unwrap();
}
