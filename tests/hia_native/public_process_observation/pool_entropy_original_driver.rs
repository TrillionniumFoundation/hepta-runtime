#![allow(dead_code,unused_imports,unsafe_op_in_unsafe_fn)]
#[macro_use] extern crate cfg_if;
use std::io::{Read,BufRead,Write};
use std::sync::{Mutex,OnceLock,Barrier,Arc};
use serde::{Serialize,Deserialize};
use serde_json::{json,Value};
use core::mem::MaybeUninit;
use util::{slice_as_uninit_mut,slice_assume_init_mut};
pub use error::Error;

ORIGINAL_MODULES

ORIGINAL_PUBLIC_FUNCTIONS

#[derive(Clone,Debug,Serialize,Deserialize)]
struct Step {kind:u64,arg:u64,n:u64,value:i64,errno:i32,#[serde(default)]seed:u8}
#[derive(Clone,Deserialize)]
struct Case {id:String,#[serde(default)]steps:Vec<Step>,#[serde(default)]calls:Vec<Vec<u8>>,#[serde(default)]threads:usize,#[serde(default)]fallback:bool,#[serde(default)]mixed:bool}
#[derive(Default)]
struct Script {steps:Vec<Step>,cursor:usize,events:Vec<Value>,threads:usize,fallback:bool,mixed:bool}
static SCRIPT:OnceLock<Mutex<Script>>=OnceLock::new();
static BARRIER:OnceLock<Arc<Barrier>>=OnceLock::new();
thread_local!{static INDEX:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};}

unsafe fn observed(kind:u64,arg:u64,p:*mut u8,n:usize)->i64 {
    let tid=INDEX.with(|i|i.get());
    let mut g=SCRIPT.get().unwrap().lock().unwrap();
    let (value,errno,seed)=if g.threads!=0 {
        match kind {
            2 if n==0=>{let fallback=g.fallback || (g.mixed && tid%2==1);drop(g);BARRIER.get().unwrap().wait();g=SCRIPT.get().unwrap().lock().unwrap();(if fallback{-1}else{0},if fallback{38}else{0},0)},
            2|11=>(n as i64,0,(tid as u8).wrapping_mul(17).wrapping_add(7)),
            7=>(1073741000+arg as i64,0,0),8=>(1,0,0),9=>(0,0,0),_=>panic!("unknown effect")
        }
    } else {
        let step=g.steps.get(g.cursor).expect("script exhausted").clone();g.cursor+=1;
        assert_eq!((kind,arg,n as u64),(step.kind,step.arg,step.n),"{}",g.cursor);
        (step.value,step.errno,step.seed)
    };
    if (kind==2 || kind==11) && value>0 && value as usize<=n {
        for i in 0..value as usize {p.add(i).write(seed.wrapping_add(i as u8));}
    }
    g.events.push(json!({"kind":kind,"arg":arg,"n":n,"value":value,"errno":errno,"thread":tid}));
    *::libc::__errno_location()=errno;value
}

mod scripted_libc {
    pub use ::libc::*;
    pub unsafe fn syscall(number:c_long,p:*mut c_void,n:usize,flags:c_int)->c_long {
        assert_eq!(number,SYS_getrandom);assert_eq!(flags,0);super::observed(2,0,p.cast(),n) as c_long
    }
    pub unsafe fn open(path:*const c_char,flags:c_int)->c_int {
        assert_eq!(flags,O_RDONLY|O_CLOEXEC);
        let path=std::ffi::CStr::from_ptr(path).to_bytes();
        let kind=if path==b"/dev/random"{0}else{assert_eq!(path,b"/dev/urandom");1};
        super::observed(7,kind,std::ptr::null_mut(),0) as c_int
    }
    pub unsafe fn read(fd:c_int,p:*mut c_void,n:size_t)->ssize_t {
        super::observed(11,fd as u64,p.cast(),n) as ssize_t
    }
    pub unsafe fn poll(p:*mut pollfd,n:nfds_t,timeout:c_int)->c_int {
        assert_eq!((n,timeout),(1,-1));assert_eq!((*p).events,POLLIN);assert_eq!((*p).revents,0);
        super::observed(8,(*p).fd as u64,std::ptr::null_mut(),0) as c_int
    }
    pub unsafe fn close(fd:c_int)->c_int {super::observed(9,fd as u64,std::ptr::null_mut(),0) as c_int}
}

fn one(case:Case)->Value {
    let script=Script{steps:case.steps.clone(),threads:case.threads,fallback:case.fallback,mixed:case.mixed,..Default::default()};
    assert!(SCRIPT.set(Mutex::new(script)).is_ok());
    let mut rows=Vec::new();
    if case.threads!=0 {
        assert!(BARRIER.set(Arc::new(Barrier::new(case.threads))).is_ok());
        let handles:Vec<_>=(0..case.threads).map(|i|std::thread::spawn(move||{
            INDEX.with(|index|index.set(i));let mut b=vec![0;16];let result=getrandom(&mut b);
            json!({"thread":i,"bytes":b,"error":result.err().map(|e|e.code().get()).unwrap_or(0)})
        })).collect();
        for h in handles {rows.push(h.join().unwrap());}
    } else {
        for mut b in case.calls {
            let result=getrandom(&mut b);
            rows.push(json!({"bytes":b,"error":result.err().map(|e|e.code().get()).unwrap_or(0)}));
        }
    }
    let script=SCRIPT.get().unwrap().lock().unwrap();
    assert_eq!(script.cursor,script.steps.len());
    json!({"id":case.id,"rows":rows,"events":script.events})
}

fn physical(v:Value)->Value {
    use ring::rand::SecureRandom;
    let blocked=v["blocked"].as_i64().unwrap_or(0);
    if blocked!=0 {unsafe {
        let mut filters=[
            ::libc::sock_filter{code:0x20,jt:0,jf:0,k:0},
            ::libc::sock_filter{code:0x15,jt:0,jf:1,k: ::libc::SYS_getrandom as u32},
            ::libc::sock_filter{code:0x06,jt:0,jf:0,k:0x00050000|blocked as u32},
            ::libc::sock_filter{code:0x06,jt:0,jf:0,k:0x7fff0000},
        ];
        let prog=::libc::sock_fprog{len:filters.len() as u16,filter:filters.as_mut_ptr()};
        assert_eq!(::libc::prctl(::libc::PR_SET_NO_NEW_PRIVS,1,0,0,0),0);
        assert_eq!(::libc::prctl(::libc::PR_SET_SECCOMP,2,&prog),0);
    }}
    if v["fd0"].as_bool().unwrap_or(false) {unsafe{::libc::close(0);}}
    eprintln!("HIA_ENTROPY_BEGIN");let rng=ring::rand::SystemRandom::new();let mut rows=Vec::new();
    for _ in 0..2 {let mut b=[0u8;16];let result=rng.fill(&mut b);rows.push(json!({"ok":result.is_ok(),"bytes":b}));}
    eprintln!("HIA_ENTROPY_END");
    let fd0=unsafe{::libc::fcntl(0,::libc::F_GETFD)};
    json!({"rows":rows,"fd0_open":fd0>=0,"blocked":blocked})
}

fn main() {
    let args:Vec<_>=std::env::args().collect();
    if args.get(1).map(|s|s.as_str())==Some("--case") {
        let mut s=String::new();std::io::stdin().read_to_string(&mut s).unwrap();
        println!("{}",one(serde_json::from_str(&s).unwrap()));return;
    }
    if args.get(1).map(|s|s.as_str())==Some("--physical") {
        let mut s=String::new();std::io::stdin().read_to_string(&mut s).unwrap();
        println!("{}",physical(serde_json::from_str(&s).unwrap()));return;
    }
    for line in std::io::stdin().lock().lines() {
        let line=line.unwrap();let mut child=std::process::Command::new(&args[0]).arg("--case")
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(line.as_bytes()).unwrap();
        let out=child.wait_with_output().unwrap();assert!(out.status.success(),"{}",String::from_utf8_lossy(&out.stderr));
        std::io::stdout().write_all(&out.stdout).unwrap();
    }
}
