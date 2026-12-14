// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Test driver only. ORIGINAL_ITEMS are whole pinned Runtime source fragments.
use std::{env, path::PathBuf, sync::Barrier, thread};

ORIGINAL_ITEMS

enum Loan {
    Cached(&'static File),
    Owned(File),
}
impl Loan {
    fn file(&self) -> &File {
        match self { Self::Cached(f) => f, Self::Owned(f) => f }
    }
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
fn source_fd(role: usize) -> i32 {
    admitted_image(RELEASE.get().unwrap(), PATHS[role]).unwrap().as_raw_fd()
}
fn identity(file: &File) -> Value {
    let fd = file.as_raw_fd();
    let info = file.metadata().unwrap();
    let mut bytes = vec![0; info.len() as usize];
    file.read_exact_at(&mut bytes, 0).unwrap();
    json!({"bytes":bytes.len(), "sha256":hia_contract::sha256(&bytes),
        "offset":unsafe{libc::lseek(fd,0,libc::SEEK_CUR)}, "mode":info.mode()&0o777,
        "seals":unsafe{libc::fcntl(fd,libc::F_GET_SEALS)},
        "cloexec":unsafe{libc::fcntl(fd,libc::F_GETFD)}==libc::FD_CLOEXEC,
        "fd_at_least_3":fd>=3})
}
fn describe(role: usize, result: Result<Loan>, held: &mut Vec<Loan>) -> Value {
    match result {
        Ok(loan) => {
            let fd = loan.file().as_raw_fd();
            let value = json!({"selected":selected_role(role), "ok":true,
                "ownership":if role==4 {2} else {1}, "identity":identity(loan.file()),
                "fd":fd, "different_from_source":fd!=source_fd(role)});
            held.push(loan);
            value
        },
        Err(error) => {
            let context = if let Some(kind) = error.downcast_ref::<JobStatusUnavailable>() {
                match kind { JobStatusUnavailable::Poll=>1, JobStatusUnavailable::Terminal=>2,
                    JobStatusUnavailable::Lifecycle=>3 }
            } else {
                assert!(role==0 && error.to_string().starts_with("HIA job observation admission failed: "));
                1
            };
            json!({"selected":selected_role(role), "ok":false, "context":context,
                "original_error":error.to_string(), "original_chain":format!("{error:#}")})
        },
    }
}

fn block_dup_eintr(fd: i32) {
    let code = [
        libc::sock_filter{code:0x20,jt:0,jf:0,k:0},
        libc::sock_filter{code:0x15,jt:0,jf:5,k:libc::SYS_fcntl as u32},
        libc::sock_filter{code:0x20,jt:0,jf:0,k:24},
        libc::sock_filter{code:0x15,jt:0,jf:3,k:libc::F_DUPFD_CLOEXEC as u32},
        libc::sock_filter{code:0x20,jt:0,jf:0,k:16},
        libc::sock_filter{code:0x15,jt:0,jf:1,k:fd as u32},
        libc::sock_filter{code:0x06,jt:0,jf:0,k:0x0005_0000|libc::EINTR as u32},
        libc::sock_filter{code:0x06,jt:0,jf:0,k:0x7fff_0000},
    ];
    let program=libc::sock_fprog{len:code.len() as u16,filter:code.as_ptr() as *mut libc::sock_filter};
    assert_eq!(unsafe{libc::prctl(libc::PR_SET_NO_NEW_PRIVS,1,0,0,0)},0);
    assert_eq!(unsafe{libc::prctl(libc::PR_SET_SECCOMP,2,&program)},0);
}

fn main() {
    let mut input=String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let command:Value=serde_json::from_str(&input).unwrap();
    let scenario=command["scenario"].as_str().unwrap();
    let manifest=command["manifest"].as_str();
    let pin=command["pin"].as_str().unwrap_or("");
    for name in PATHS.into_iter().chain(PINS) { assert!(env::var_os(name).is_none()); }
    if scenario!="late" {
        if let Some(path)=manifest { install(Path::new(path),pin).unwrap(); }
    }
    let mut rows=Vec::new();
    let mut held=Vec::new();
    if scenario=="normal" || scenario=="late" {
        for phase in 0..2 {
            if phase==1 && scenario=="late" { install(Path::new(manifest.unwrap()),pin).unwrap(); }
            for role in 0..5 { rows.push(describe(role,acquire_role(role),&mut held)); }
        }
    } else if scenario=="concurrent" {
        let role=command["role"].as_u64().unwrap() as usize;
        let barrier=Arc::new(Barrier::new(16));
        let handles:Vec<_>=(0..16).map(|_| { let start=barrier.clone(); thread::spawn(move|| {
            start.wait(); acquire_role(role)
        })}).collect();
        for thread in handles { rows.push(describe(role,thread.join().unwrap(),&mut held)); }
    } else if scenario=="bad-fd" || scenario=="eintr" {
        let role=command["role"].as_u64().unwrap() as usize;
        let fd=source_fd(role);
        if scenario=="bad-fd" {
            let saved=unsafe{libc::fcntl(fd,libc::F_DUPFD_CLOEXEC,3)};
            assert!(saved>=3);
            assert_eq!(unsafe{libc::close(fd)},0);
            rows.push(describe(role,acquire_role(role),&mut held));
            assert_eq!(unsafe{libc::dup3(saved,fd,libc::O_CLOEXEC)},fd);
            assert_eq!(unsafe{libc::close(saved)},0);
        } else {
            let first=thread::spawn(move|| { block_dup_eintr(fd); acquire_role(role) }).join().unwrap();
            rows.push(describe(role,first,&mut held));
        }
        rows.push(describe(role,acquire_role(role),&mut held));
        let other=if role==0 {2} else {0};
        rows.push(describe(other,acquire_role(other),&mut held));
    } else { panic!("unknown test scenario"); }
    let identities:Vec<_>=held.iter().map(|loan|identity(loan.file())).collect();
    let descriptors:Vec<_>=held.iter().map(|loan|loan.file().as_raw_fd()).collect();
    if scenario=="concurrent" {
        let unique:std::collections::BTreeSet<_>=descriptors.iter().collect();
        assert_eq!(unique.len(),if command["role"]==4 {16} else {1});
    }
    // Real shared open-file-description offset across independent role clones.
    let shared = if scenario=="normal" && manifest.is_some() {
        let source=source_fd(0);
        assert_eq!(unsafe{libc::lseek(source,7,libc::SEEK_SET)},7);
        let offsets:Vec<_>=(0..4).filter(|role|selected_role(*role)).map(|role| {
            let loan=acquire_role(role).unwrap();
            unsafe{libc::lseek(loan.file().as_raw_fd(),0,libc::SEEK_CUR)}
        }).collect();
        assert!(offsets.iter().all(|offset|*offset==7));
        assert_eq!(unsafe{libc::lseek(source,0,libc::SEEK_SET)},0);
        Some(offsets)
    } else {None};
    println!("{}",json!({"rows":rows,"identities_at_terminal":identities,
        "retained_descriptors":descriptors,"shared_offsets":shared,
        "original_installed_cell":manifest.is_some(),"environment_fallback_success_qualified":false}));
}
