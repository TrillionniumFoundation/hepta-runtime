// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Actual installed std RandomState, OnceLock and Linux futex code are unchanged.
use std::hash::{BuildHasher,RandomState};
use std::io::{Read,Write};
use std::panic::{catch_unwind,AssertUnwindSafe};
unsafe extern "C" {
    fn hia_std_entropy_fixture_config(workers:u64,failures:u64,signals:u64,close:u64)->u64;
    fn hia_std_entropy_fixture_arm(index:u64)->u64;
    fn hia_std_entropy_fixture_disarm(index:u64)->u64;
    fn hia_std_entropy_fixture_wait_first()->u64;
    fn hia_std_entropy_fixture_control(expected:u64)->u64;
    fn hia_std_entropy_fixture_finish()->u64;
    fn hia_std_entropy_fixture_count()->u64;
    fn hia_std_entropy_fixture_open_count()->u64;
    fn hia_std_entropy_fixture_proof_count()->u64;
    fn hia_std_entropy_fixture_fd()->u64;
    fn hia_std_entropy_fixture_fd_flags()->i64;
    fn hia_std_entropy_fixture_event(i:u64,out:*mut u8,n:u64)->u64;
    fn hia_std_entropy_fixture_proof(i:u64,out:*mut u8,n:u64)->u64;
}
fn word(b:&[u8],at:usize)->u64{u64::from_le_bytes(b[at..at+8].try_into().unwrap())}
fn put(b:&mut Vec<u8>,n:u64){b.extend_from_slice(&n.to_le_bytes());}
fn worker(index:u64)->(u64,u64,String) {
    assert_eq!(unsafe{hia_std_entropy_fixture_arm(index)},0);
    let result=catch_unwind(AssertUnwindSafe(||RandomState::new().hash_one(0x12345678u32)));
    assert_eq!(unsafe{hia_std_entropy_fixture_disarm(index)},0);
    match result {
        Ok(hash)=>(0,hash,String::new()),
        Err(payload)=>{
            let text=if let Some(s)=payload.downcast_ref::<String>(){s.clone()}
                else if let Some(s)=payload.downcast_ref::<&str>(){s.to_string()}
                else{panic!("unexpected non-string panic payload")};
            (1,0,text)
        }
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_|{}));
    let mut input=Vec::new();std::io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len(),64);assert_eq!(&input[..8],b"HPRSEC01");
    assert!(input[40..].iter().all(|x|*x==0));
    let workers=word(&input,8);let failures=word(&input,16);
    let signals=word(&input,24);let close=word(&input,32);
    let os_error=format!("{:?}",std::io::Error::from_raw_os_error(13));
    assert_eq!(unsafe{hia_std_entropy_fixture_config(workers,failures,signals,close)},0);
    let mut threads=Vec::new();threads.push(std::thread::spawn(||worker(0)));
    assert_eq!(unsafe{hia_std_entropy_fixture_wait_first()},0);
    for i in 1..workers{threads.push(std::thread::spawn(move||worker(i)));}
    assert_eq!(unsafe{hia_std_entropy_fixture_control(0)},0);
    let rows:Vec<_>=threads.into_iter().map(|t|t.join().unwrap()).collect();
    assert_eq!(unsafe{hia_std_entropy_fixture_finish()},0);
    let count=unsafe{hia_std_entropy_fixture_count()};
    let proofs=unsafe{hia_std_entropy_fixture_proof_count()};
    let mut out=Vec::new();out.extend_from_slice(b"HPRSECO1");
    for n in [workers,failures,signals,close,unsafe{hia_std_entropy_fixture_open_count()},count,proofs]{put(&mut out,n);}
    put(&mut out,os_error.len() as u64);out.extend_from_slice(os_error.as_bytes());
    for (index,(panic,hash,text)) in rows.into_iter().enumerate(){
        for n in [index as u64,panic,hash,text.len() as u64]{put(&mut out,n);}
        out.extend_from_slice(text.as_bytes());
    }
    for i in 0..count{
        let mut row=[0u8;96];assert_eq!(unsafe{hia_std_entropy_fixture_event(i,row.as_mut_ptr(),96)},0);out.extend_from_slice(&row);
    }
    for i in 0..proofs{
        let mut row=[0u8;304];assert_eq!(unsafe{hia_std_entropy_fixture_proof(i,row.as_mut_ptr(),304)},0);out.extend_from_slice(&row);
    }
    put(&mut out,unsafe{hia_std_entropy_fixture_fd()});put(&mut out,unsafe{hia_std_entropy_fixture_fd_flags()} as u64);
    std::io::stdout().write_all(&out).unwrap();
}
