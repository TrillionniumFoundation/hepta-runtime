#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Generate isolated test copies with exact production functions unchanged."""
from pathlib import Path
import argparse,hashlib
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);a=p.parse_args();d=a.root
s=(d/'sidecar.rs').read_bytes();o=(d/'durable.rs').read_bytes()
assert b'mod durable;' in s
(d/'sidecar-test-source.rs').open('xb').write(s.replace(b'mod durable;',b'#[path="durable-test-source.rs"] mod durable;',1))
tests=r'''
#[cfg(test)]
mod physical_tests{
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    fn make(name:&str)->(Store,Binding){
        let root=PathBuf::from(std::env::var("DURABLE_TEST_ROOT").unwrap()).join(name);
        let mut builder=std::fs::DirBuilder::new();builder.mode(0o700);builder.create(&root).unwrap();
        let store=Store::open(root,&"a".repeat(64),json!({"fixture":"physical owner projection"}),"initialize","none").unwrap();
        let catalog="b".repeat(64);
        let args=json!({"request_key":"same","catalog_sha256":catalog,"value":"bounded synthetic"});
        let b=Binding::new("hia_constant_plan_emit",args,&store,&catalog).unwrap();(store,b)
    }
    #[test]
    fn atomic_no_replace_and_tombstone(){
        let (store,b)=make("atomic");
        let lane=store.acquire(b.key()).unwrap();lane.assert_unbound(&b).unwrap();
        let bs=lane.publish_binding(&b).unwrap();
        let result=json!({"fixture":"first immutable terminal"});
        let (_,terminal_sha)=lane.publish_terminal(&b,&bs,result.clone()).unwrap();
        let path=store.root_path.join(OWNER_DIRECTORY).join(format!("{}.terminal.json",b.key()));
        let before=std::fs::read(&path).unwrap();assert_eq!(sha256(&before),terminal_sha);
        assert!(lane.publish_terminal(&b,&bs,json!({"fixture":"must not replace"})).is_err());
        assert_eq!(std::fs::read(&path).unwrap(),before);
        assert!(lane.terminal(&b,&bs).is_err()); // leftover pending is a refusal
        assert_eq!(lane.binding().unwrap().unwrap().1,bs);
    }
    #[test]
    fn interrupted_partial_staging_never_publishes(){
        let (store,b)=make("staging");let lane=store.acquire(b.key()).unwrap();
        let bs=lane.publish_binding(&b).unwrap();
        let temp=format!("{}.terminal.pending",b.key());
        let mut f=open_at(&lane.lock.directory,&temp,libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL,0o600).unwrap();
        f.write_all(b"{").unwrap();f.sync_all().unwrap();drop(f);lane.lock.directory.sync_all().unwrap();
        assert!(lane.terminal(&b,&bs).is_err());
        assert!(lane.publish_terminal(&b,&bs,json!({"fixture":"must not launch"})).is_err());
        assert!(!store.root_path.join(OWNER_DIRECTORY).join(format!("{}.terminal.json",b.key())).exists());
        assert_eq!(lane.binding().unwrap().unwrap().1,bs);
    }
    #[test]
    fn physical_partial_binding_and_fifo_refused(){
        let (store,b)=make("partial");let lane=store.acquire(b.key()).unwrap();
        let name=format!("{}.json",b.key());
        let mut f=open_at(&lane.lock.directory,&name,libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL,0o600).unwrap();
        f.write_all(b"{").unwrap();f.sync_all().unwrap();drop(f);lane.lock.directory.sync_all().unwrap();
        assert!(lane.binding().is_err());assert!(lane.publish_binding(&b).is_err());
        let fifo=store.root_path.join(OWNER_DIRECTORY).join("fifo");
        let path=std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe{libc::mkfifo(path.as_ptr(),0o600)},0);
        assert!(read_pinned(&lane.lock.directory,"fifo",MAX_OWNER_BYTES).is_err());
    }
}
'''
(d/'durable-test-source.rs').open('xb').write(o+tests.encode())
print('sidecar source sha256',hashlib.sha256(s).hexdigest(),'durable source sha256',hashlib.sha256(o).hexdigest())
