

// Additive qualification adapter. The exact original 34 test methods above
// remain byte-for-byte unchanged. Results come only from the pinned HIA
// executable; the original parser and decompressor are never called here.
use std::io::Read as QaRead;
use std::sync::atomic::{AtomicU64 as QaAtomicU64, Ordering as QaOrdering};
static QA_NATIVE_SEQUENCE: QaAtomicU64 = QaAtomicU64::new(0);

fn qa_root() -> std::path::PathBuf {
    std::env::var_os("HIA_ELF_NATIVE_EVIDENCE").expect("explicit evidence").into()
}
fn qa_product() -> std::path::PathBuf {
    std::env::var_os("HIA_ELF_NATIVE_PRODUCT").expect("explicit HIA product").into()
}
fn qa_sha(bytes: &[u8]) -> String { hex(&Sha256::digest(bytes)) }
fn qa_new_file(path: &std::path::Path, bytes: &[u8]) {
    let mut f=std::fs::OpenOptions::new().create_new(true).write(true).open(path).unwrap();
    f.write_all(bytes).unwrap();
}
fn qa_json(path: &std::path::Path, value: &serde_json::Value) {
    qa_new_file(path, &serde_json::to_vec_pretty(value).unwrap());
}

// Reject duplicate object fields in observed native JSON, including nested
// objects, before converting it back into the original public Rust types.
struct QaUnique(serde_json::Value);
impl<'de> serde::Deserialize<'de> for QaUnique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self,D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value=QaUnique;
            fn expecting(&self,f:&mut std::fmt::Formatter)->std::fmt::Result {f.write_str("unique-field JSON")}
            fn visit_bool<E:serde::de::Error>(self,v:bool)->Result<QaUnique,E>{Ok(QaUnique(v.into()))}
            fn visit_i64<E:serde::de::Error>(self,v:i64)->Result<QaUnique,E>{Ok(QaUnique(v.into()))}
            fn visit_u64<E:serde::de::Error>(self,v:u64)->Result<QaUnique,E>{Ok(QaUnique(v.into()))}
            fn visit_f64<E:serde::de::Error>(self,v:f64)->Result<QaUnique,E>{serde_json::Number::from_f64(v).map(|x|QaUnique(x.into())).ok_or_else(||E::custom("nonfinite number"))}
            fn visit_str<E:serde::de::Error>(self,v:&str)->Result<QaUnique,E>{Ok(QaUnique(v.into()))}
            fn visit_string<E:serde::de::Error>(self,v:String)->Result<QaUnique,E>{Ok(QaUnique(v.into()))}
            fn visit_unit<E:serde::de::Error>(self)->Result<QaUnique,E>{Ok(QaUnique(serde_json::Value::Null))}
            fn visit_none<E:serde::de::Error>(self)->Result<QaUnique,E>{Ok(QaUnique(serde_json::Value::Null))}
            fn visit_seq<A:serde::de::SeqAccess<'de>>(self,mut a:A)->Result<QaUnique,A::Error>{
                let mut v=Vec::new();while let Some(x)=a.next_element::<QaUnique>()?{v.push(x.0);}
                Ok(QaUnique(v.into()))
            }
            fn visit_map<A:serde::de::MapAccess<'de>>(self,mut a:A)->Result<QaUnique,A::Error>{
                let mut v=serde_json::Map::new();
                while let Some(k)=a.next_key::<String>()? {
                    if v.contains_key(&k){return Err(serde::de::Error::custom("duplicate native JSON field"));}
                    v.insert(k,a.next_value::<QaUnique>()?.0);
                } Ok(QaUnique(v.into()))
            }
        }
        d.deserialize_any(V)
    }
}

struct QaNativeSession {
    child: std::process::Child,
    input: Option<std::process::ChildStdin>,
    output: Option<std::process::ChildStdout>,
    folder: std::path::PathBuf,
    method: String,
    calls: usize,
}
impl QaNativeSession {
    fn new()->Self {
        let method=std::thread::current().name().expect("original named method").to_owned();
        let folder=qa_root().join("sessions").join(method.replace("::","__"));
        std::fs::create_dir(&folder).unwrap();
        let product=qa_product();let bytes=std::fs::read(&product).unwrap();
        assert_eq!(bytes.len(),862676);
        assert_eq!(qa_sha(&bytes),"2cb31aab3e2641ff71f94af20fc96dea8cbcae1c7f348918ef040031c0f6121b");
        let stderr=std::fs::OpenOptions::new().create_new(true).write(true).open(folder.join("stderr")).unwrap();
        let mut child=std::process::Command::new("strace")
            .args(["-f","-e","trace=execve,execveat,open,openat,openat2,clone,clone3,fork,vfork,socket,socketpair,connect","-o"])
            .arg(folder.join("native.trace")).arg("--").arg(&product)
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
            .stderr(stderr).spawn().unwrap();
        let input=child.stdin.take();let output=child.stdout.take();
        qa_json(&folder.join("start.json"),&serde_json::json!({"method":method,"pid":child.id(),"product":product,"sha256":qa_sha(&bytes)}));
        Self{child,input,output,folder,method,calls:0}
    }
    fn call(&mut self,request:&[u8])->Vec<u8>{
        let input=self.input.as_mut().unwrap();input.write_all(&(request.len() as u64).to_le_bytes()).unwrap();
        input.write_all(request).unwrap();input.flush().unwrap();
        let output=self.output.as_mut().unwrap();let mut word=[0u8;8];output.read_exact(&mut word).unwrap();
        let n=u64::from_le_bytes(word);
        assert!(n<=3_288_334_336,"original worker output bound");
        let mut response=vec![0u8;usize::try_from(n).unwrap()];output.read_exact(&mut response).unwrap();
        self.calls+=1;response
    }
}
impl Drop for QaNativeSession {
    fn drop(&mut self) {
        drop(self.input.take());
        if std::thread::panicking() {
            let _=self.child.kill();drop(self.output.take());let _=self.child.wait();return;
        }
        let mut tail=Vec::new();self.output.as_mut().unwrap().read_to_end(&mut tail).unwrap();
        drop(self.output.take());
        let status=self.child.wait().unwrap();
        qa_new_file(&self.folder.join("stdout.after-last-frame"),&tail);
        qa_json(&self.folder.join("terminal.json"),&serde_json::json!({"method":self.method,"calls":self.calls,"success":status.success(),"exit_code":status.code(),"extra_stdout_bytes":tail.len()}));
        assert!(tail.is_empty(),"native process produced an extra response");
        assert!(status.success(),"native process did not cleanly exit");
        assert!(std::fs::read(self.folder.join("stderr")).unwrap().is_empty(),"native stderr");
    }
}
std::thread_local! {
    static QA_NATIVE: std::cell::RefCell<Option<QaNativeSession>>=const{std::cell::RefCell::new(None)};
}
fn qa_wire(op:u64,options:u64,max_file:u64,entries:u32,artifact_bytes:u64,path:&str,sha:&str,raw:&[u8])->Vec<u8>{
    let mut b=Vec::new();b.extend_from_slice(b"HREELFO1");
    for x in [op,options,max_file,u64::from(entries),artifact_bytes,path.len() as u64,sha.len() as u64,raw.len() as u64]{b.extend_from_slice(&x.to_le_bytes());}
    b.extend_from_slice(path.as_bytes());b.extend_from_slice(sha.as_bytes());b.extend_from_slice(raw);b
}
fn qa_observe(op:u64,request:&[u8])->serde_json::Value{
    let n=QA_NATIVE_SEQUENCE.fetch_add(1,QaOrdering::SeqCst);
    let folder=qa_root().join("cases").join(format!("{n:06}"));std::fs::create_dir(&folder).unwrap();
    qa_new_file(&folder.join("request.bin"),request);
    let response=QA_NATIVE.with(|s|{
        let mut s=s.borrow_mut();if s.is_none(){*s=Some(QaNativeSession::new());}
        s.as_mut().unwrap().call(request)
    });
    qa_new_file(&folder.join("native.json"),&response);
    let value=serde_json::from_slice::<QaUnique>(&response).unwrap().0;
    qa_json(&folder.join("receipt.json"),&serde_json::json!({"index":n,"method":std::thread::current().name(),"operation":op,"request_bytes":request.len(),"request_sha256":qa_sha(request),"response_bytes":response.len(),"response_sha256":qa_sha(&response)}));
    value
}
fn qa_u64(v:&serde_json::Value)->u64{v.as_u64().expect("exact u64 field")}
fn qa_u32(v:&serde_json::Value)->u32{u32::try_from(qa_u64(v)).unwrap()}
fn qa_str(v:&serde_json::Value)->String{v.as_str().expect("string field").to_owned()}
fn qa_static(v:&serde_json::Value)->&'static str{Box::leak(qa_str(v).into_boxed_str())}
fn qa_optional<T>(v:&serde_json::Value,f:impl FnOnce(&serde_json::Value)->T)->Option<T>{
    if v.is_null(){None}else{Some(f(v))}
}
fn qa_range(v:&serde_json::Value)->ElfNoteRange{ElfNoteRange{offset:qa_u64(&v["offset"]),bytes:qa_u64(&v["bytes"])}}
fn qa_kind(v:&serde_json::Value)->ElfNoteTableKind{
    match v.as_str().unwrap(){"program"=>ElfNoteTableKind::Program,"section"=>ElfNoteTableKind::Section,_=>panic!("unknown table kind")}
}
fn qa_table(v:&serde_json::Value)->ElfNoteTable{
    ElfNoteTable{kind:qa_kind(&v["kind"]),index:qa_u32(&v["index"]),name:qa_optional(&v["name"],qa_str),location:qa_range(&v["location"]),alignment:qa_u32(&v["alignment"])}
}
fn qa_abi(v:&serde_json::Value)->ElfGnuAbiTag{
    ElfGnuAbiTag{os:qa_u32(&v["os"]),os_name:qa_optional(&v["os_name"],qa_static),major:qa_u32(&v["major"]),minor:qa_u32(&v["minor"]),subminor:qa_u32(&v["subminor"])}
}
fn qa_gnu(v:&serde_json::Value)->ElfGnuNote{
    ElfGnuNote{build_id_hex:qa_optional(&v["build_id_hex"],qa_str),abi_tag:qa_optional(&v["abi_tag"],qa_abi),gold_version:qa_optional(&v["gold_version"],qa_str)}
}
fn qa_entry(v:&serde_json::Value)->ElfNoteEntry{
    let d=&v["descriptor"];
    ElfNoteEntry{index:qa_u32(&v["index"]),table_kind:qa_kind(&v["table_kind"]),table_index:qa_u32(&v["table_index"]),
        location:qa_range(&v["location"]),namesz:qa_u32(&v["namesz"]),descsz:qa_u32(&v["descsz"]),r#type:qa_u32(&v["type"]),
        type_name:qa_static(&v["type_name"]),owner:qa_str(&v["owner"]),owner_bytes_hex:qa_str(&v["owner_bytes_hex"]),
        descriptor:ElfNoteDescriptor{location:qa_range(&d["location"]),bytes:qa_u32(&d["bytes"]),sha256:qa_str(&d["sha256"]),hex:qa_optional(&d["hex"],qa_str)},
        gnu:qa_optional(&v["gnu"],qa_gnu)}
}
fn qa_report(v:&serde_json::Value)->ElfNotesReport{
    let a=&v["artifact"];let c=&v["coverage"];
    let report=ElfNotesReport{
        artifact:ElfNotesArtifact{path:qa_str(&a["path"]),sha256:qa_str(&a["sha256"]),bytes:qa_u64(&a["bytes"])},
        format:qa_static(&v["format"]),byte_order:qa_static(&v["byte_order"]),machine:qa_u32(&v["machine"]),r#type:qa_u32(&v["type"]),type_name:qa_static(&v["type_name"]),
        tables:v["tables"].as_array().unwrap().iter().map(qa_table).collect(),entries:v["entries"].as_array().unwrap().iter().map(qa_entry).collect(),
        coverage:ElfNotesCoverage{status:qa_static(&c["status"]),examined_tables:qa_u32(&c["examined_tables"]),examined_entries:qa_u32(&c["examined_entries"])},
        limitations:v["limitations"].as_array().unwrap().iter().map(qa_str).collect()};
    assert_eq!(serde_json::to_value(&report).unwrap(),*v,"lossless native report conversion");report
}
fn qa_failure(v:&serde_json::Value)->ElfNotesFailure{
    let e=&v["error"];
    let error=match e["kind"].as_str().unwrap(){
        "format"=>ElfNotesFailure::Format{message:qa_str(&e["message"])},
        "unsupported"=>ElfNotesFailure::Unsupported{message:qa_str(&e["message"])},
        "entry_budget"=>ElfNotesFailure::EntryBudget{max_entries:qa_u32(&e["max_entries"])},
        "text_budget"=>ElfNotesFailure::TextBudget{limit_bytes:qa_u64(&e["limit_bytes"])},
        "section_names_budget"=>ElfNotesFailure::SectionNamesBudget{minimum_required_bytes:e["minimum_required_bytes"].as_str().unwrap().parse().unwrap(),max_file_bytes:qa_u64(&e["max_file_bytes"])},
        _=>panic!("unknown native failure")};
    assert_eq!(serde_json::json!({"error":error,"display":error.to_string()}),*v,"lossless native failure conversion");error
}
fn parse_elf_notes(bytes:&[u8],artifact:ElfNotesArtifact,max_file_bytes:u64,max_entries:u32)->Result<ElfNotesReport,ElfNotesFailure>{
    let value=qa_observe(1,&qa_wire(1,0,max_file_bytes,max_entries,artifact.bytes,&artifact.path,&artifact.sha256,bytes));
    if let Some(ok)=value.get("ok"){
        assert_eq!(value.as_object().unwrap().len(),1);
        Ok(qa_report(ok))
    }else{Err(qa_failure(&value))}
}
mod compression {
    pub(super) use super::super::compression::DecodedNames;
    pub(super) fn decode_names(raw:&[u8],wide:bool,little:bool,source_bytes:u64,max_file_bytes:u64)->Result<DecodedNames,super::ElfNotesFailure>{
        let v=super::qa_observe(2,&super::qa_wire(2,u64::from(wide)|(u64::from(little)<<1),max_file_bytes,0,source_bytes,"","",raw));
        let Some(ok)=v.get("ok")else{return Err(super::qa_failure(&v));};
        assert_eq!(v.as_object().unwrap().len(),1);assert_eq!(ok.as_object().unwrap().len(),1);
        if let Some(text)=ok.get("available_hex"){
            let text=text.as_str().unwrap();assert_eq!(text.len()%2,0);
            let bytes:Vec<u8>=text.as_bytes().chunks_exact(2).map(|x|u8::from_str_radix(std::str::from_utf8(x).unwrap(),16).unwrap()).collect();
            assert_eq!(super::hex(&bytes),text);Ok(DecodedNames::Available(bytes))
        }else{Ok(DecodedNames::Unsupported(super::qa_u32(&ok["unsupported"])))}
    }
}

// The sole direct dependency test uses Read::read_to_end, with seven complete
// Zstandard frames. This test-only Read surface invokes the exact HIA codec
// image directly. It has no ELF-header adapter or host decoder.
struct QaGuard {
    base:*mut libc::c_void, mapped:usize, ptr:*mut u8, length:usize, pages:usize,
}
impl QaGuard {
    fn new(length:usize,fill:u8)->Self{
        assert!(length>0);let pages=length.div_ceil(4096)*4096;let mapped=pages+8192;
        unsafe{
            let base=libc::mmap(std::ptr::null_mut(),mapped,libc::PROT_NONE,libc::MAP_PRIVATE|libc::MAP_ANONYMOUS,-1,0);
            assert_ne!(base,libc::MAP_FAILED);
            let start=base.cast::<u8>().add(4096);
            assert_eq!(libc::mprotect(start.cast(),pages,libc::PROT_READ|libc::PROT_WRITE),0);
            let ptr=start.add(pages-length);std::ptr::write_bytes(ptr,fill,length);
            Self{base,mapped,ptr,length,pages}
        }
    }
    fn write(&mut self,b:&[u8]){assert_eq!(b.len(),self.length);unsafe{std::ptr::copy_nonoverlapping(b.as_ptr(),self.ptr,b.len());}}
    fn protect(&self,flags:i32){unsafe{assert_eq!(libc::mprotect(self.base.cast::<u8>().add(4096).cast(),self.pages,flags),0);}}
    fn bytes(&self)->&[u8]{unsafe{std::slice::from_raw_parts(self.ptr,self.length)}}
}
impl Drop for QaGuard{fn drop(&mut self){unsafe{assert_eq!(libc::munmap(self.base,self.mapped),0);}}}
fn qa_gzip(path:&std::path::Path,b:&[u8]){
    let f=std::fs::OpenOptions::new().create_new(true).write(true).open(path).unwrap();
    let mut z=flate2::write::GzEncoder::new(f,flate2::Compression::default());z.write_all(b).unwrap();z.finish().unwrap();
}
fn qa_direct_zstd(data:&[u8])->std::io::Result<Vec<u8>>{
    let product=std::fs::read(qa_product()).unwrap();assert_eq!(product.len(),862676);
    assert_eq!(qa_sha(&product),"2cb31aab3e2641ff71f94af20fc96dea8cbcae1c7f348918ef040031c0f6121b");
    let image=&product[337696..337696+259486];
    assert_eq!(qa_sha(image),"98fbee899c0da30e88bff2df362355733cb53fb221d9837a9f9e5d280dc4783e");
    let mut code=QaGuard::new(image.len(),0);code.write(image);code.protect(libc::PROT_READ|libc::PROT_EXEC);
    let mut request=Vec::from(&b"HREDECO1"[..]);
    for x in [2u64,1_048_576,data.len()as u64,0,0]{request.extend_from_slice(&x.to_le_bytes());}request.extend_from_slice(data);
    let mut input=QaGuard::new(request.len(),0);input.write(&request);input.protect(libc::PROT_READ);
    let output=QaGuard::new(32+1_048_576,0xa5);let workspace=QaGuard::new(8*1024*1024,0x5a);
    let f:unsafe extern "C" fn(*const u8,usize,*mut u8,usize,*mut u8,usize)->usize=unsafe{std::mem::transmute(code.ptr)};
    let n=unsafe{f(input.ptr,input.length,output.ptr,output.length,workspace.ptr,workspace.length)};
    let sequence=QA_NATIVE_SEQUENCE.fetch_add(1,QaOrdering::SeqCst);
    let folder=qa_root().join("direct").join(format!("{sequence:06}"));std::fs::create_dir(&folder).unwrap();
    qa_new_file(&folder.join("input.bin"),input.bytes());qa_gzip(&folder.join("output.full.gz"),output.bytes());qa_gzip(&folder.join("workspace.full.gz"),workspace.bytes());
    qa_json(&folder.join("receipt.json"),&serde_json::json!({"index":sequence,"method":std::thread::current().name(),"operation":3,"return":n,"input_sha256":qa_sha(input.bytes()),"output_sha256":qa_sha(output.bytes()),"workspace_sha256":qa_sha(workspace.bytes()),"output_capacity":output.length,"workspace_capacity":workspace.length,"observer_output_limit":1048576,"elf_header_adapter":false}));
    assert_eq!(input.bytes(),request);assert!(n>=32&&n<=output.length,"native codec refused");
    let bytes=&output.bytes()[..n];assert_eq!(&bytes[..8],b"HREDECR1");
    let word=|at:usize|u64::from_le_bytes(bytes[at..at+8].try_into().unwrap());
    assert_eq!(word(16)as usize+32,n);
    if word(8)==0{assert_eq!(word(24),0);Ok(bytes[32..].to_vec())}
    else{
        assert_eq!(word(8),1);assert_ne!(word(24),0);assert_ne!(word(24),8,"observer limit cannot stand in for a decoder-bound failure");
        let diagnostic=std::str::from_utf8(&bytes[32..]).unwrap();
        Err(std::io::Error::new(std::io::ErrorKind::InvalidData,diagnostic.to_owned()))
    }
}
mod ruzstd {
    pub mod decoding {
        pub struct StreamingDecoder{data:Vec<u8>,result:Option<std::io::Result<std::io::Cursor<Vec<u8>>>>}
        impl StreamingDecoder{
            pub fn new(mut input:impl std::io::Read)->std::io::Result<Self>{
                let mut data=Vec::new();input.read_to_end(&mut data)?;
                Ok(Self{data,result:None})
            }
        }
        impl std::io::Read for StreamingDecoder{
            fn read(&mut self,output:&mut[u8])->std::io::Result<usize>{
                if self.result.is_none(){self.result=Some(super::super::qa_direct_zstd(&self.data).map(std::io::Cursor::new));}
                match self.result.as_mut().unwrap(){
                    Ok(cursor)=>std::io::Read::read(cursor,output),
                    Err(error)=>Err(std::io::Error::new(error.kind(),error.to_string()))
                }
            }
        }
    }
}
