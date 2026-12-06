// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Test transport only. ORIGINAL_ITEMS contains complete fixed original functions.
use std::{env, path::PathBuf, sync::Barrier, thread};
use std::os::unix::ffi::OsStrExt;

ORIGINAL_ITEMS

enum Loan { Cached(&'static File), Owned(File) }
impl Loan {
    fn file(&self) -> &File { match self { Self::Cached(f) => f, Self::Owned(f) => f } }
}
const PATHS: [&str; 5] = [JOB_POLL_PATH, JOB_WITNESS_PATH, JOB_TERMINAL_PATH,
    JOB_LIFECYCLE_PATH, JOB_TERMINAL_RECEIPT_PATH];
const PINS: [&str; 4] = [JOB_POLL_SHA, JOB_WITNESS_SHA, JOB_TERMINAL_SHA, JOB_LIFECYCLE_SHA];

fn selected_role(role: usize) -> bool {
    if role == 4 { selected(PATHS[role]) }
    else { hia_wire_candidate::image_selected(PATHS[role], PINS[role]) }
}
fn acquire_role(role: usize) -> Result<Loan> {
    Ok(match role {
        0 => Loan::Cached(job_poll_image()?),
        1 => Loan::Cached(job_witness_image()?),
        2 => Loan::Cached(job_terminal_image()?),
        3 => Loan::Cached(job_lifecycle_image()?),
        4 => Loan::Owned(raw_receipt_image()?),
        _ => unreachable!(),
    })
}
fn identity(file: &File) -> Value {
    let fd=file.as_raw_fd();let info=file.metadata().unwrap();
    let mut bytes=vec![0;info.len() as usize];file.read_exact_at(&mut bytes,0).unwrap();
    json!({"bytes":bytes.len(),"sha256":hia_contract::sha256(&bytes),
        "offset":unsafe{libc::lseek(fd,0,libc::SEEK_CUR)},"mode":info.mode()&0o777,
        "seals":unsafe{libc::fcntl(fd,libc::F_GET_SEALS)},
        "cloexec":unsafe{libc::fcntl(fd,libc::F_GETFD)}==libc::FD_CLOEXEC})
}
fn describe(role: usize,result:Result<Loan>,held:&mut Vec<Loan>)->Value {
    match result {
        Ok(loan)=>{
            let row=json!({"role":role,"selected":selected_role(role),"ok":true,
                "ownership":if role==4{2}else{1},"fd":loan.file().as_raw_fd(),
                "identity":identity(loan.file())});
            held.push(loan);row
        }
        Err(error)=>json!({"role":role,"selected":selected_role(role),"ok":false,
            "error":error.to_string(),"chain":format!("{error:#}")}),
    }
}
fn decode(raw:&str)->Vec<u8>{
    assert_eq!(raw.len()%2,0);
    (0..raw.len()).step_by(2).map(|at|u8::from_str_radix(&raw[at..at+2],16).unwrap()).collect()
}
fn main(){
    let mut input=String::new();io::stdin().read_to_string(&mut input).unwrap();
    let command:Value=serde_json::from_str(&input).unwrap();
    let roles:Vec<usize>=command["roles"].as_array().unwrap().iter().map(|v|v.as_u64().unwrap() as usize).collect();
    assert!(roles.iter().all(|r|*r<5));
    if let Some(path)=command["manifest"].as_str(){install(Path::new(path),command["pin"].as_str().unwrap()).unwrap();}
    let environment:Vec<_>=PATHS.into_iter().chain(PINS).map(|key|{
        let value=env::var_os(key).map(|value|value.as_bytes().to_vec());
        json!({"key":key,"value_bytes":value})
    }).collect();
    let selections:Vec<_>=roles.iter().map(|r|selected_role(*r)).collect();
    if command["close_stdin"]==true{assert_eq!(unsafe{libc::close(0)},0);}
    let mut held=Vec::new();let mut rows=Vec::new();
    let rounds=command["rounds"].as_u64().unwrap_or(2);
    if command["concurrent"]==true{
        assert_eq!(roles.len(),1);let role=roles[0];
        let barrier=Arc::new(Barrier::new(16));
        let threads:Vec<_>=(0..16).map(|_|{let start=barrier.clone();thread::spawn(move||{start.wait();acquire_role(role)})}).collect();
        for handle in threads{rows.push(describe(role,handle.join().unwrap(),&mut held));}
    }else{
        for round in 0..rounds{
            if round==1{
                if let Some(mutation)=command["mutation"].as_object(){
                    let role=mutation["role"].as_u64().unwrap() as usize;
                    let path=PathBuf::from(env::var_os(PATHS[role]).unwrap());
                    if mutation["action"]=="remove"{std::fs::remove_file(path).unwrap();}
                    else{std::fs::write(path,decode(mutation["bytes"].as_str().unwrap())).unwrap();}
                }
            }
            for &role in &roles{rows.push(describe(role,acquire_role(role),&mut held));}
        }
    }
    let identities:Vec<_>=held.iter().map(|loan|identity(loan.file())).collect();
    let descriptors:Vec<_>=held.iter().map(|loan|loan.file().as_raw_fd()).collect();
    let errno_display:Vec<_>=(1..=133).map(|n|json!([n,std::io::Error::from_raw_os_error(n).to_string()])).collect();
    println!("{}",json!({"selections":selections,"rows":rows,"terminal_identities":identities,
        "descriptors":descriptors,"environment":environment,"errno_display":errno_display,
        "helper_executed":false,"public_status_executed":false}));
}
