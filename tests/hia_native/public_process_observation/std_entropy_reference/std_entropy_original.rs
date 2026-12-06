// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Actual installed std::hash::RandomState. No original std function is edited.
// Only the owned executable's explicit libc dependency fixture is scripted.
use std::hash::{BuildHasher,RandomState};
use std::io::{Read,Write};
use std::panic::{catch_unwind,AssertUnwindSafe};

unsafe extern "C" {
    fn hia_std_entropy_fixture_config(raw:*const u8,n:u64)->u64;
    fn hia_std_entropy_fixture_arm()->u64;
    fn hia_std_entropy_fixture_disarm()->u64;
    fn hia_std_entropy_fixture_count()->u64;
    fn hia_std_entropy_fixture_used()->u64;
    fn hia_std_entropy_fixture_error()->u64;
    fn hia_std_entropy_fixture_fd()->u64;
    fn hia_std_entropy_fixture_event(i:u64,out:*mut u8,n:u64)->u64;
    fn hia_std_entropy_fixture_close_stdin()->i64;
}
fn word(b:&[u8],at:usize)->u64 {u64::from_le_bytes(b[at..at+8].try_into().unwrap())}
fn put(b:&mut Vec<u8>,n:u64){b.extend_from_slice(&n.to_le_bytes());}
fn main() {
    std::panic::set_hook(Box::new(|_|{}));
    let mut input=Vec::new();std::io::stdin().read_to_end(&mut input).unwrap();
    assert!(input.len()>=64 && &input[..8]==b"HPRSET01");
    let calls=word(&input,8);let close=word(&input,16);let steps=word(&input,24);
    assert!((1..=16).contains(&calls) && close<=1 && steps<=512 && input.len()==64+steps as usize*48);
    assert!(input[32..64].iter().all(|x|*x==0));
    assert_eq!(unsafe{hia_std_entropy_fixture_config(input[64..].as_ptr(),steps*48)},0);
    let mut errors=vec![0u64];
    for i in 0..steps as usize {let e=word(&input,64+i*48+32);if e!=0 && !errors.contains(&e){errors.push(e);}}
    errors.sort_unstable();
    let mut error_texts=Vec::new();
    for e in &errors {
        let text=if *e==0 {
            let error=std::io::empty().read_exact(&mut [0u8;16]).unwrap_err();format!("{error:?}")
        }else{format!("{:?}",std::io::Error::from_raw_os_error(*e as i32))};
        error_texts.push((*e,text));
    }
    let close_result=if close==1{unsafe{hia_std_entropy_fixture_close_stdin()}}else{0};
    assert_eq!(close_result,0);
    let mut rows=Vec::new();
    for _ in 0..calls {
        let before=unsafe{hia_std_entropy_fixture_count()};
        let result=std::thread::spawn(|| {
            assert_eq!(unsafe{hia_std_entropy_fixture_arm()},0);
            let result=catch_unwind(AssertUnwindSafe(||RandomState::new().hash_one(0x12345678u32)));
            assert_eq!(unsafe{hia_std_entropy_fixture_disarm()},0);
            match result {
                Ok(hash)=>(false,hash,String::new()),
                Err(payload)=>{
                    let text=if let Some(s)=payload.downcast_ref::<String>(){s.clone()}
                        else if let Some(s)=payload.downcast_ref::<&str>(){s.to_string()}
                        else{panic!("unexpected non-string panic payload")};
                    (true,0,text)
                }
            }
        }).join().unwrap();
        let after=unsafe{hia_std_entropy_fixture_count()};rows.push((result,before,after));
    }
    let count=unsafe{hia_std_entropy_fixture_count()};
    let mut out=Vec::new();out.extend_from_slice(b"HPRSETO1");
    for n in [calls,count,unsafe{hia_std_entropy_fixture_used()},unsafe{hia_std_entropy_fixture_error()},
        unsafe{hia_std_entropy_fixture_fd()},close_result as u64,error_texts.len() as u64]{put(&mut out,n);}
    for (e,text) in error_texts {put(&mut out,e);put(&mut out,text.len() as u64);out.extend_from_slice(text.as_bytes());}
    for ((panic,hash,text),before,after) in rows {
        for n in [u64::from(panic),hash,text.len() as u64,before,after]{put(&mut out,n);}
        out.extend_from_slice(text.as_bytes());
    }
    for i in 0..count {
        let mut row=[0u8;80];assert_eq!(unsafe{hia_std_entropy_fixture_event(i,row.as_mut_ptr(),80)},0);
        out.extend_from_slice(&row);
    }
    std::io::stdout().write_all(&out).unwrap();
}
