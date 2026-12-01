use std::io::{self, BufRead, Write, Cursor};
fn decode(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0);
    text.as_bytes().chunks_exact(2).map(|p| {
        fn d(c:u8)->u8 { match c { b'0'..=b'9'=>c-b'0',b'a'..=b'f'=>c-b'a'+10,_=>panic!("invalid fixture hex") } }
        (d(p[0])<<4)|d(p[1])
    }).collect()
}
fn encode(raw:&[u8])->String {
    const H:&[u8;16]=b"0123456789abcdef";
    let mut out=String::with_capacity(raw.len()*2);
    for c in raw { out.push(H[(c>>4)as usize]as char);out.push(H[(c&15)as usize]as char); }
    out
}
fn main(){
    let mut out=io::BufWriter::new(io::stdout().lock());
    for (ordinal,line) in io::stdin().lock().lines().enumerate() {
        let raw=decode(&line.unwrap());
        let row=match serde_json::from_reader::<_,serde_json::Value>(Cursor::new(&raw)) {
            Ok(value)=>serde_json::json!({"ordinal":ordinal,"valid":true,"canonical_hex":encode(&serde_json::to_vec(&value).unwrap())}),
            Err(error)=>serde_json::json!({"ordinal":ordinal,"valid":false,"error":error.to_string(),"line":error.line(),"column":error.column()})
        };
        serde_json::to_writer(&mut out,&row).unwrap();out.write_all(b"\n").unwrap();
    }
    out.flush().unwrap();
}
