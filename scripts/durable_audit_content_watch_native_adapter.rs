// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Qualification-only transport for the unchanged original namespace methods.
//! Watch policy, serials, LRU, read budgets and loss handling execute HIA.
//! The fingerprint function below remains the complete original Rust oracle.
//! Rust supplies original Arc<File>/Mutex handles and the original test reader;
//! it does not parse events, choose evictions, advance generations or re-arm.
#![allow(dead_code)]
use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_WATCHES: usize = 128;
const MAX_CONTENT_DIRECTORIES: usize = 258;
const CONTENT_SET_ID: u64 = 1 << 63;
const MAX_DRAIN_READS: usize = 64;
const MAX_DRAIN_EVENTS: usize = 16_384;
const YIELD: i64 = 0xffff_ffe0;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version { Watch(u64,u64), Fingerprint([u8;32]) }
fn word(data: &[u8], at: usize) -> u64 { u64::from_le_bytes(data[at..at+8].try_into().unwrap()) }
fn sha(raw: &[u8]) -> String { Sha256::digest(raw).iter().map(|byte| format!("{byte:02x}")).collect() }
fn checked(path: &Path, expected: &str) -> Vec<u8> {
 let raw=std::fs::read(path).unwrap();
 assert_eq!(sha(&raw),expected,"physical QA input {}",path.display());
 raw
}
struct Mapping { address: usize, size: usize }
unsafe impl Send for Mapping {}
unsafe impl Sync for Mapping {}
impl Mapping {
 fn sealed(raw:&[u8]) -> Self {
  let fd=unsafe{libc::memfd_create(c"hia-durable-watch-qa".as_ptr(),libc::MFD_CLOEXEC|libc::MFD_ALLOW_SEALING)};
  assert!(fd>=0);
  let mut file=unsafe{File::from_raw_fd(fd)};file.write_all(raw).unwrap();
  assert_eq!(unsafe{libc::fcntl(fd,libc::F_ADD_SEALS,15)},0);
  assert_eq!(unsafe{libc::fcntl(fd,libc::F_GET_SEALS)},15);
  let address=unsafe{libc::mmap(std::ptr::null_mut(),raw.len(),libc::PROT_READ|libc::PROT_EXEC,libc::MAP_PRIVATE,fd,0)};
  assert_ne!(address,libc::MAP_FAILED);
  Self{address:address as usize,size:raw.len()}
 }
}
impl Drop for Mapping { fn drop(&mut self) { assert_eq!(unsafe{libc::munmap(self.address as *mut libc::c_void,self.size)},0); } }
type Create=unsafe extern "C" fn(usize)->i64;
type Invoke=unsafe extern "C" fn(usize,usize,usize,usize,usize,i64)->i64;
type Ack=unsafe extern "C" fn(usize,usize,usize,u64,u64)->i64;
type Destroy=unsafe extern "C" fn(usize)->i64;
type Allocate=unsafe extern "C" fn(usize,u64,usize,usize)->i64;
struct Api {
 policy:Mapping,engine:Mapping,create:Create,invoke:Invoke,read_start:Invoke,read_ack:Ack,destroy:Destroy,
 counter:usize,counter_allocate:Allocate,counter_destroy:Destroy,calls:AtomicUsize,
}
unsafe impl Send for Api {}
unsafe impl Sync for Api {}
impl Api {
 fn load()->Self {
  let descriptor=PathBuf::from(std::env::var("HIA_WATCH_ASSETS").unwrap());
  let expected=std::env::var("HIA_WATCH_ASSETS_SHA256").unwrap();
  let bytes=checked(&descriptor,&expected);let assets:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
  assert_eq!(assets["schema"],"hepta.runtime.durable-watch-native-method-assets.v1");
  let path=PathBuf::from(assets["policy_manifest"].as_str().unwrap());
  let manifest=checked(&path,assets["policy_manifest_sha256"].as_str().unwrap());
  let metadata:serde_json::Value=serde_json::from_slice(&manifest).unwrap();
  assert_eq!(metadata["compiler_commit"],"d3e2c90173cf733e42b299d0c4274df4b593a12f");
  assert_eq!(metadata["compiler_sha256"],"bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0");
  assert_eq!(metadata["source_sha256"],"f444078906ad47c8c863272732968e36520694267b8098d9b71f72147f225ca7");
  let parent=path.parent().unwrap();
  checked(&parent.join(metadata["source"].as_str().unwrap()),metadata["source_sha256"].as_str().unwrap());
  let image=checked(&parent.join(metadata["image"].as_str().unwrap()),metadata["image_sha256"].as_str().unwrap());
  let packed=checked(Path::new(assets["packed"].as_str().unwrap()),"a131462adb3d23857e8b96c71557f5a0f2907ace7daab70064cfb73be159c2db");
  assert_eq!(&packed[..8],b"HRAAWPK1");assert_eq!(packed.len(),3178);
  assert_eq!(word(&packed,8),3178);assert_eq!(word(&packed,16),3066);
  assert_eq!(&packed[88..112],&[0;24]);
  assert_eq!(sha(&packed[112..]),"dc59f1eba64112eca31a4dec5c3ab0d409906cfa76958d8ae965a9c4a8167186");
  let offsets=[0,158,162,407,1914,2199,2400,2703];
  for (i,offset)in offsets.iter().enumerate(){assert_eq!(word(&packed,24+i*8),*offset);}
  let policy=Mapping::sealed(&image);let engine=Mapping::sealed(&packed[112..]);let b=engine.address;
  let create:Create=unsafe{std::mem::transmute(b)};
  let invoke:Invoke=unsafe{std::mem::transmute(b+158)};
  let read_start:Invoke=unsafe{std::mem::transmute(b+162)};
  let read_ack:Ack=unsafe{std::mem::transmute(b+407)};
  let destroy:Destroy=unsafe{std::mem::transmute(b+1914)};
  let counter_create:Create=unsafe{std::mem::transmute(b+2199)};
  let counter_allocate:Allocate=unsafe{std::mem::transmute(b+2400)};
  let counter_destroy:Destroy=unsafe{std::mem::transmute(b+2703)};
  let counter=unsafe{counter_create(policy.address)};assert!(counter>0);
  Self{policy,engine,create,invoke,read_start,read_ack,destroy,counter:counter as usize,counter_allocate,counter_destroy,calls:AtomicUsize::new(0)}
 }
 fn scope(&self,count:usize)->Option<u64>{
  let mut output=[0xa5u8;48];
  assert_eq!(unsafe{(self.counter_allocate)(self.counter,count as u64,output.as_mut_ptr()as usize,32)},32);
  self.calls.fetch_add(1,Ordering::Relaxed);
  assert_eq!(&output[32..],&[0xa5;16]);assert_eq!(&output[..8],b"HRAAWN02");
  trace("actual-counter",&count.to_le_bytes(),&output[..32],32);
  match word(&output,8){0=>Some(word(&output,16)),1=>None,_=>panic!("unknown HIA scope result")}
 }
}
impl Drop for Api { fn drop(&mut self) { assert_eq!(unsafe{(self.counter_destroy)(self.counter)},0); } }
fn trace(kind:&str,request:&[u8],response:&[u8],code:i64) {
 static LOG:OnceLock<Mutex<File>>=OnceLock::new();
 let log=LOG.get_or_init(||Mutex::new(std::fs::OpenOptions::new().create_new(true).write(true).open(std::env::var("HIA_WATCH_TRACE").unwrap()).unwrap()));
 let thread=std::thread::current();
 let row=serde_json::json!({"kind":kind,"method":thread.name(),"request":request.iter().map(|x|format!("{x:02x}")).collect::<String>(),"response":response.iter().map(|x|format!("{x:02x}")).collect::<String>(),"code":code});
 let mut log=log.lock().unwrap();serde_json::to_writer(&mut *log,&row).unwrap();log.write_all(b"\n").unwrap();log.flush().unwrap();
}
fn api()->Arc<Api>{static API:OnceLock<Arc<Api>>=OnceLock::new();API.get_or_init(||Arc::new(Api::load())).clone()}
enum Pin { Shared(Arc<File>), RetainedRaw(RawFd) }
impl AsRawFd for Pin { fn as_raw_fd(&self)->RawFd{match self{Self::Shared(x)=>x.as_raw_fd(),Self::RetainedRaw(x)=>*x}} }
struct Watch { _pin:Pin,identity:(u64,u64),wd:i32,id:u64,generation:u64,dead:bool }
struct Watcher {
 context:usize,api:Arc<Api>,_scope_pins:Vec<Arc<File>>,
 watches:VecDeque<Watch>,next:u64,limit:usize,content:bool,
}
impl Watcher {
 fn new(limit:usize)->Result<Self>{Self::new_scope(limit,false,0,Vec::new())}
 fn new_scope(limit:usize,content:bool,scope:u64,pins:Vec<Arc<File>>)->Result<Self>{
  let api=api();let context=unsafe{(api.create)(api.policy.address)};assert!(context>0,"mechanical allocation {context}");
  let mut watcher=Self{context:context as usize,api,_scope_pins:pins,watches:VecDeque::new(),next:0,limit,content};
  let result=watcher.request(frame(0,limit as u64,content as u64,scope,0,0),-1,None)?;
  decode(&result)?;
  Ok(watcher)
 }
 fn refresh(&mut self){
  let state=unsafe{std::slice::from_raw_parts((self.context+8192)as *const u8,65536)};
  assert_eq!(&state[..8],b"HRAAWW01");
  let count=word(state,24)as usize;assert!(count<=258);self.next=word(state,32);self.watches.clear();
  for i in 0..count {
   let at=18432+i*64;let slot=word(state,at+48)as usize;assert!((1..=259).contains(&slot));
   let raw=unsafe{std::slice::from_raw_parts((self.context+1024+slot*16)as *const u8,16)};
   let fd=word(raw,0)as i64;assert!((0..=i32::MAX as i64).contains(&fd));
   let pin=match word(raw,8){
    1=>Pin::RetainedRaw(fd as RawFd),
    2=>Pin::Shared(self._scope_pins.iter().find(|x|x.as_raw_fd()==fd as RawFd).expect("actual retained composite FD").clone()),
    _=>panic!("invalid native pin state"),
   };
   self.watches.push_back(Watch{_pin:pin,identity:(word(state,at),word(state,at+8)),wd:word(state,at+16)as i32,id:word(state,at+24),generation:word(state,at+32),dead:word(state,at+40)!=0});
  }
 }
 fn request(&mut self,wire:[u8;64],directory:RawFd,mut reader:Option<&mut dyn FnMut(&File,&mut[u8])->std::io::Result<usize>>)->Result<[u8;112]>{
  let saved=wire;let mut output=[0xa5u8;128];
  let start=if reader.is_some(){self.api.read_start}else{self.api.invoke};
  let mut code=unsafe{start(self.context,wire.as_ptr()as usize,64,output.as_mut_ptr()as usize,112,directory as i64)};
  self.api.calls.fetch_add(1,Ordering::Relaxed);
  while code==YIELD{
   let read=reader.as_mut().expect("unexpected suspended read in default native mechanism");
   let action=unsafe{std::slice::from_raw_parts((self.context+8192+256)as *const u8,96)};
   assert_eq!(&action[..8],b"HRAAWFX1");assert_eq!(word(action,16),2);assert_eq!(word(action,32),2048);assert_eq!(word(action,40),16384);
   let fd=unsafe{*((self.context+48)as *const i64)};assert!((0..=i32::MAX as i64).contains(&fd));
   // A borrowed view of the engine's unique File descriptor. It never runs
   // File::drop and never duplicates or closes the actual inotify stream.
   let events=ManuallyDrop::new(unsafe{File::from_raw_fd(fd as RawFd)});
   let bytes=unsafe{std::slice::from_raw_parts_mut((self.context+8192+2048)as *mut u8,16384)};
   let (count,error)=match (**read)(&events,bytes){
    Ok(count)=>(count as u64,0),
    Err(error)=>(0,error.raw_os_error().map(|x|x as u64).unwrap_or_else(||match error.kind(){std::io::ErrorKind::Interrupted=>libc::EINTR as u64,std::io::ErrorKind::WouldBlock=>libc::EAGAIN as u64,_=>libc::EIO as u64})),
   };
   code=unsafe{(self.api.read_ack)(self.context,output.as_mut_ptr()as usize,112,count,error)};
   self.api.calls.fetch_add(1,Ordering::Relaxed);
  }
  assert_eq!(code,112,"HIA/mechanical non-length status");
  assert_eq!(wire,saved);assert_eq!(&output[112..],&[0xa5;16]);assert_eq!(&output[..8],b"HRAAWR01");
  self.refresh();
  trace("actual-watch",&wire,&output[..112],code);
  Ok(output[..112].try_into().unwrap())
 }
 fn ensure_content(&mut self)->Result<()>{
  let actual=unsafe{*((self.context+8192+40)as *const u64)}!=0;
  if actual!=self.content {let reply=self.request(frame(8,0,self.content as u64,0,0,0),-1,None)?;decode(&reply)?;}
  Ok(())
 }
 fn changed(&mut self,wd:i32,mask:u32)->Result<()>{
  let reply=self.request(frame(3,0,0,0,wd as u32 as u64,mask as u64),-1,None)?;decode(&reply)?;Ok(())
 }
 fn drain(&mut self)->Result<()>{let reply=self.request(frame(2,0,0,0,0,0),-1,None)?;decode(&reply)?;Ok(())}
 fn drain_with_reader(&mut self,mut reader:impl FnMut(&File,&mut[u8])->std::io::Result<usize>)->Result<()>{
  let reply=self.request(frame(2,0,0,0,0,0),-1,Some(&mut reader))?;decode(&reply)?;Ok(())
 }
 fn version(&mut self,directory:&File)->Result<Version>{self.version_with_pin(directory,None)}
 fn version_with_pin(&mut self,directory:&File,shared_pin:Option<&Arc<File>>)->Result<Version>{
  self.ensure_content()?;
  if let Some(pin)=shared_pin {assert_eq!(pin.as_raw_fd(),directory.as_raw_fd());assert!(self._scope_pins.iter().any(|x|Arc::ptr_eq(x,pin)));}
  let reply=self.request(frame(1,0,0,0,0,0),directory.as_raw_fd(),None)?;decode(&reply)
 }
 fn version_with_reader(&mut self,directory:&File,shared_pin:Option<&Arc<File>>,mut reader:impl FnMut(&File,&mut[u8])->std::io::Result<usize>)->Result<Version>{
  self.ensure_content()?;
  if let Some(pin)=shared_pin {assert_eq!(pin.as_raw_fd(),directory.as_raw_fd());assert!(self._scope_pins.iter().any(|x|Arc::ptr_eq(x,pin)));}
  let reply=self.request(frame(1,0,0,0,0,0),directory.as_raw_fd(),Some(&mut reader))?;decode(&reply)
 }
}
impl Drop for Watcher {
 fn drop(&mut self){if self.context!=0{assert_eq!(unsafe{(self.api.destroy)(self.context)},0,"actual retained watch destruction");self.context=0;}}
}
fn frame(operation:u64,limit:u64,content:u64,scope:u64,wd:u64,mask:u64)->[u8;64]{
 let mut result=[0u8;64];result[..8].copy_from_slice(b"HRAAWQ01");
 for(i,v)in[operation,limit,content,scope,wd,mask,0].iter().enumerate(){result[8+i*8..16+i*8].copy_from_slice(&v.to_le_bytes());}
 result
}
fn decode(reply:&[u8;112])->Result<Version>{
 match word(reply,8){
  0=>Ok(Version::Watch(word(reply,32),word(reply,40))),
  1=>Err(anyhow!("complete native content scope unavailable")),
  2=>{
   let errno=word(reply,16);
   if errno!=0{return Err(std::io::Error::from_raw_os_error(errno as i32).into());}
   let message=match word(reply,88){
    2=>"namespace event stream closed",
    3=>"invalid namespace event read length",
    4=>"namespace event drain budget exhausted",
    5=>"truncated namespace event",
    6=>"truncated namespace event name",
    7=>"namespace epoch exhausted",
    8=>"namespace descriptor is not a directory",
    x=>panic!("unexpected HIA error reason {x}"),
   };Err(anyhow!(message))
  },
  x=>panic!("unexpected HIA response status {x}"),
 }
}
fn content_version(directory:&File)->Result<Option<Version>>{
 static CONTENT:OnceLock<Mutex<Option<Watcher>>>=OnceLock::new();
 let mut state=CONTENT.get_or_init(||Mutex::new(None)).lock().map_err(|_|anyhow!("archive content watcher unavailable"))?;
 if state.is_none(){*state=Watcher::new(MAX_WATCHES).ok();}
 if let Some(watcher)=&mut *state{watcher.content=true;return Ok(watcher.version(directory).ok());}
 Ok(None)
}
struct ContentWatchState { watcher:Watcher,invalid:bool }
struct ContentWatchSet { id:u64,state:Mutex<ContentWatchState> }
impl ContentWatchSet {
 fn new(directories:&[Arc<File>])->Result<Option<Self>>{
  let Some(id)=api().scope(directories.len())else{return Ok(None)};
  let mut watcher=match Watcher::new_scope(directories.len(),true,id,directories.to_vec()){Ok(x)=>x,Err(_)=>return Ok(None)};
  for directory in directories{if watcher.version_with_pin(directory,Some(directory)).is_err(){return Ok(None);}}
  let reply=watcher.request(frame(4,0,0,0,0,0),-1,None)?;
  match word(&reply,8){
   0=>Ok(Some(Self{id,state:Mutex::new(ContentWatchState{watcher,invalid:false})})),
   1=>Ok(None),
   x=>panic!("unexpected composite construction status {x}"),
  }
 }
 fn version(&self)->Result<Option<Version>>{
  let mut state=self.state.lock().map_err(|_|anyhow!("archive content watch set unavailable"))?;
  let reply=state.watcher.request(frame(5,0,0,0,0,0),-1,None)?;
  state.invalid=word(&reply,96)!=0;
  match word(&reply,8){0=>Ok(Some(decode(&reply)?)),1=>Ok(None),x=>panic!("unexpected composite version status {x}")}
 }
}

// Complete unchanged original fingerprint body: reference-only domain.
fn fingerprint(directory: &File) -> Result<Version> {
	let fd = unsafe {
		libc::openat(
			directory.as_raw_fd(),
			c".".as_ptr(),
			libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
		)
	};
	if fd < 0 {
		return Err(std::io::Error::last_os_error().into());
	}
	let pointer = unsafe { libc::fdopendir(fd) };
	if pointer.is_null() {
		unsafe { libc::close(fd) };
		return Err(std::io::Error::last_os_error().into());
	}
	struct Stream(*mut libc::DIR);
	impl Drop for Stream {
		fn drop(&mut self) {
			unsafe { libc::closedir(self.0) };
		}
	}
	let stream = Stream(pointer);
	let mut hash = Sha256::new();
	loop {
		#[cfg(target_os = "linux")]
		let errno = unsafe { libc::__errno_location() };
		#[cfg(target_os = "macos")]
		let errno = unsafe { libc::__error() };
		#[cfg(not(any(target_os = "linux", target_os = "macos")))]
		anyhow::bail!("namespace cache validation unavailable on this platform");
		#[cfg(any(target_os = "linux", target_os = "macos"))]
		{
			unsafe { *errno = 0 };
			let entry = unsafe { libc::readdir(stream.0) };
			if entry.is_null() {
				if unsafe { *errno } != 0 {
					return Err(std::io::Error::last_os_error().into());
				}
				break;
			}
			let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
			if name == b"." || name == b".." {
				continue;
			}
			hash.update((name.len() as u64).to_le_bytes());
			hash.update(name);
			hash.update(unsafe { (*entry).d_ino }.to_le_bytes());
			hash.update([unsafe { (*entry).d_type }]);
		}
	}
	Ok(Version::Fingerprint(hash.finalize().into()))
}


#[path="../src/mcp/runtime/namespace_version_tests.rs"]
mod tests;
#[path="../src/mcp/runtime/namespace_content_watch_tests.rs"]
mod content_watch_tests;
#[path="../src/mcp/runtime/namespace_drain_budget_tests.rs"]
mod drain_budget_tests;
