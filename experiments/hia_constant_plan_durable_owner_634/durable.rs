// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
//! Dedicated local owner projection. Not the original production release owner.
include!("owner_primitives.rs");
use std::{os::fd::AsRawFd,os::unix::fs::{OpenOptionsExt,MetadataExt}};
use serde::Deserialize;
use serde_json::json;
use anyhow::ensure;

const MARKER:&str="constant-plan-local-store.json";
const BINDING_SCHEMA:&str="hepta.hia.experimental.constant-plan-local-request-owner.v1";
const TERMINAL_SCHEMA:&str="hepta.hia.experimental.constant-plan-local-terminal.v1";
const STORE_SCHEMA:&str="hepta.hia.experimental.constant-plan-local-store.v1";
const RESPONSE_SCHEMA:&str="hepta.hia.experimental.constant-plan-local-replay-result.v1";
const CATALOG_SCHEMA:&str="hepta.hia.experimental.constant-plan-durable-tool-catalog.v1";

pub(super) fn jsonsha(value:&Value)->Result<String>{Ok(sha256(&canonical(value)?))}
fn private_root(path:&Path)->Result<File>{
    ensure!(path.is_absolute()&&path.canonicalize()?==path,"explicit ordinary local owner root");
    let f=std::fs::OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC|libc::O_DIRECTORY|libc::O_NOFOLLOW).open(path)?;
    private_kind(&f,true)?;Ok(f)
}
fn read_pinned(parent:&File,name:&str,limit:u64)->Result<Option<(Value,String)>>{
    let mut f=match open_at(parent,name,libc::O_RDONLY|libc::O_NONBLOCK,0){
        Ok(f)=>f,Err(e) if missing(&e)=>return Ok(None),Err(e)=>return Err(e),
    };
    private_kind(&f,false)?;let before=f.metadata()?;
    ensure!(before.len()>0&&before.len()<=limit,"partial or oversized private record");
    let mut raw=Vec::new();(&mut f).take(limit+1).read_to_end(&mut raw)?;
    let after=f.metadata()?;
    ensure!(raw.len() as u64==before.len()&&before.len()==after.len()&&before.mtime()==after.mtime()&&before.mtime_nsec()==after.mtime_nsec()
        &&before.ctime()==after.ctime()&&before.ctime_nsec()==after.ctime_nsec(),"private record changed while read");
    let pinned=open_at(parent,name,libc::O_RDONLY|libc::O_NONBLOCK,0)?;
    private_kind(&pinned,false)?;ensure!(same_file(&f,&pinned)?,"private record path replaced");
    let value=super::strict(&raw)?;ensure!(canonical(&value)?==raw,"noncanonical private record");
    Ok(Some((value,sha256(&raw))))
}
fn create_exclusive(parent:&File,name:&str,value:&Value)->Result<()>{
    let raw=canonical(value)?;ensure!(raw.len() as u64<=MAX_OWNER_BYTES,"private record bound");
    let mut f=open_at(parent,name,libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL,0o600)?;
    f.write_all(&raw)?;f.sync_all()?;drop(f);parent.sync_all()?;Ok(())
}
#[derive(Debug)]
pub(super) struct Store{
    root_path:PathBuf,root:File,marker:Value,pub(super) marker_sha:String,pub(super) profile_sha:String,
}
impl Store{
    pub(super) fn open(path:PathBuf,store_id:&str,profile:Value,mode:&str,expected:&str)->Result<Self>{
        ensure!(is_sha256(store_id),"explicit local store identifier");
        let root=private_root(&path)?;
        let meta=root.metadata()?;let profile_sha=jsonsha(&profile)?;
        let marker=json!({"schema":STORE_SCHEMA,"store_id":store_id,"profile":profile,"profile_sha256":profile_sha,
            "root_device":meta.dev().to_string(),"root_inode":meta.ino().to_string(),"owner_uid":meta.uid().to_string()});
        let marker_sha=jsonsha(&marker)?;
        if mode=="initialize"{
            ensure!(expected=="none","initialization is a separate explicit operation");
            ensure!(std::fs::read_dir(&path)?.next().is_none(),"local owner initialization requires empty private root");
            create_exclusive(&root,MARKER,&marker)?;
        }else{ensure!(mode=="serve"&&expected==marker_sha,"original local store identity changed");}
        let out=Self{root_path:path,root,marker,marker_sha,profile_sha};out.verify()?;Ok(out)
    }
    pub(super) fn verify(&self)->Result<()>{
        let root=private_root(&self.root_path)?;
        ensure!(same_file(&root,&self.root)?,"local root path changed");
        let (marker,sha)=read_pinned(&root,MARKER,MAX_OWNER_BYTES)?.context("original local owner marker absent")?;
        ensure!(marker==self.marker&&sha==self.marker_sha,"original local owner marker differs");Ok(())
    }
    pub(super) fn acquire(&self,key:&str)->Result<Lane>{
        self.verify()?;
        // Retained original lock loss must refuse, not create replacement lock.
        let lock=match acquire_at(&self.root_path,key,false)?{Some(lock)=>lock,None=>acquire_at(&self.root_path,key,true)?.context("local owner lock unavailable")?};
        self.verify()?;Ok(Lane{lock})
    }
}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding{
    schema:String,owner_key:String,tool:String,original_arguments:Value,profile_sha256:String,
    catalog_sha256:String,store_sha256:String,request_sha256:String,
}
fn valid_request_key(s:&str)->bool{
    !s.is_empty()&&s.len()<=192&&s.as_bytes()[0].is_ascii_alphanumeric()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"_.:/-".contains(&b))
}
impl Binding{
    pub(super) fn new(tool:&str,args:Value,store:&Store,catalog_sha:&str)->Result<Self>{
        let key=args["request_key"].as_str().context("explicit request_key")?;
        ensure!(valid_request_key(key),"invalid original HIA request key");
        let owner_key=format!("hia-agent-{}",jsonsha(&json!({"tool":tool,"key":key}))?);
        let mut b=Self{schema:BINDING_SCHEMA.into(),owner_key,tool:tool.into(),original_arguments:args,
            profile_sha256:store.profile_sha.clone(),catalog_sha256:catalog_sha.into(),store_sha256:store.marker_sha.clone(),request_sha256:String::new()};
        b.request_sha256=b.digest()?;b.validate_current()?;Ok(b)
    }
    fn digest(&self)->Result<String>{
        jsonsha(&json!({"schema":BINDING_SCHEMA,"tool":self.tool,"arguments":self.original_arguments,
            "profile_sha256":self.profile_sha256,"catalog_sha256":self.catalog_sha256,"store_sha256":self.store_sha256}))
    }
    pub(super) fn key(&self)->&str{&self.owner_key}
    pub(super) fn request(&self)->&str{&self.request_sha256}
    pub(super) fn args(&self)->&Value{&self.original_arguments}
}
impl LocalRecord for Binding{
    fn owner_key(&self)->&str{&self.owner_key}
    fn validate_original(&self)->Result<()>{
        let key=self.original_arguments["request_key"].as_str().context("retained original key absent")?;
        ensure!(self.schema==BINDING_SCHEMA&&valid_request_key(key)&&["hia_constant_plan_emit","hia_constant_plan_verify"].contains(&self.tool.as_str())&&
            self.owner_key==format!("hia-agent-{}",jsonsha(&json!({"tool":self.tool,"key":key}))?)&&
            is_sha256(&self.catalog_sha256)&&self.original_arguments["catalog_sha256"]==self.catalog_sha256&&is_sha256(&self.profile_sha256)&&is_sha256(&self.store_sha256)&&
            self.request_sha256==self.digest()?,"retained original request identity differs");Ok(())
    }
    fn validate_current(&self)->Result<()>{self.validate_original()}
}
pub(super) struct Lane{lock:OwnerLock}
impl Lane{
    pub(super) fn binding(&self)->Result<Option<(Binding,String)>>{self.lock.read_record_captured_with(||Ok(()))}
    fn no_pending(&self,b:&Binding)->Result<()>{
        let name=format!("{}.terminal.pending",b.key());
        match open_at(&self.lock.directory,&name,libc::O_RDONLY|libc::O_NONBLOCK,0){
            Err(e) if missing(&e)=>Ok(()),
            _=>bail!("original terminal pending; no replacement launch"),
        }
    }
    pub(super) fn assert_unbound(&self,b:&Binding)->Result<()>{
        self.lock.verify()?;self.no_pending(b)?;
        let name=format!("{}.terminal.json",b.key());
        match open_at(&self.lock.directory,&name,libc::O_RDONLY|libc::O_NONBLOCK,0){
            Err(e) if missing(&e)=>Ok(()),
            _=>bail!("orphan retained terminal; no replacement launch"),
        }
    }
    pub(super) fn publish_binding(&self,b:&Binding)->Result<String>{
        self.lock.publish(b)?;
        let (stored,digest)=self.binding()?.context("original binding missing after publication")?;
        ensure!(&stored==b,"original binding differs after publication");Ok(digest)
    }
    pub(super) fn terminal(&self,b:&Binding,owner_sha:&str)->Result<Option<(Value,String)>>{
        self.lock.verify()?;self.no_pending(b)?;
        let name=format!("{}.terminal.json",b.key());
        let out=read_pinned(&self.lock.directory,&name,MAX_OWNER_BYTES)?;
        if let Some((v,_))=&out{
            ensure!(super::closed(v,&["schema","owner_key","owner_sha256","request_sha256","store_sha256","worker_result_sha256","worker_result"],&[])&&
                v["schema"]==TERMINAL_SCHEMA&&v["owner_key"]==b.key()&&v["owner_sha256"]==owner_sha&&v["request_sha256"]==b.request()&&v["store_sha256"]==b.store_sha256&&
                v["worker_result_sha256"]==jsonsha(&v["worker_result"])?,"retained terminal binding changed");
        }
        self.lock.verify()?;Ok(out)
    }
    pub(super) fn publish_terminal(&self,b:&Binding,owner_sha:&str,result:Value)->Result<(Value,String)>{
        self.lock.verify()?;
        let (stored,digest)=self.binding()?.context("original owner missing")?;
        ensure!(&stored==b&&digest==owner_sha,"original owner changed before terminal publication");
        let v=json!({"schema":TERMINAL_SCHEMA,"owner_key":b.key(),"owner_sha256":owner_sha,"request_sha256":b.request(),
            "store_sha256":b.store_sha256,"worker_result_sha256":jsonsha(&result)?,"worker_result":result});
        let temp=format!("{}.terminal.pending",b.key());let name=format!("{}.terminal.json",b.key());
        // Create-only, synced complete staging bytes; Linux atomic no-replace
        // rename. A surviving partial/pending file is never replay permission.
        let raw=canonical(&v)?;ensure!(raw.len() as u64<=MAX_OWNER_BYTES,"terminal bound");
        let mut f=open_at(&self.lock.directory,&temp,libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL,0o600)?;
        f.write_all(&raw)?;f.sync_all()?;drop(f);
        self.lock.verify()?;
        let src=std::ffi::CString::new(temp)?;let dst=std::ffi::CString::new(name)?;
        let fd=self.lock.directory.as_raw_fd();
        let ret=unsafe{libc::syscall(libc::SYS_renameat2,fd,src.as_ptr(),fd,dst.as_ptr(),libc::RENAME_NOREPLACE)};
        ensure!(ret==0,"terminal atomic no-replace refused: {}",std::io::Error::last_os_error());
        self.lock.directory.sync_all()?;
        let (retained,sha)=self.terminal(b,owner_sha)?.context("terminal missing after publication")?;
        ensure!(retained==v,"terminal changed after publication");Ok((retained,sha))
    }
}

pub(super) fn catalog(original:&Value)->Result<(Value,String)>{
    let mut tools=original["tools"].as_array().context("original selected catalog")?.clone();
    let hash=json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    for tool in &mut tools{
        let name=tool["name"].as_str().context("tool name")?.to_owned();
        if name.ends_with("_describe"){
            tool["description"]=json!("Discover separately selected local durable owner, exact catalog and source identities. No ordinary Runtime route.");
            tool["outputSchema"]=json!({"type":"object","additionalProperties":false,
                "required":["schema","profile","catalog_sha256","worker_catalog_sha256","worker_sha256","backend_sha256","store_sha256","production_activated","execution_authorized"],
                "properties":{"schema":{"const":"hepta.hia.experimental.constant-plan-local-description.v1"},
                "profile":{"const":super::PROFILE},"catalog_sha256":hash,"worker_catalog_sha256":hash,"worker_sha256":hash,"backend_sha256":hash,"store_sha256":hash,
                "production_activated":{"const":false},"execution_authorized":{"const":false}}});
        }else{
            tool["inputSchema"]["properties"]["request_key"]=json!({"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"});
            tool["inputSchema"]["required"].as_array_mut().unwrap().push(json!("request_key"));
            let old=tool["outputSchema"].clone();
            tool["description"]=json!(format!("{} Requires an explicit stable request_key: identical completed requests observe durable retained bytes and independently verify them without re-emission; altered or incomplete keys refuse.",tool["description"].as_str().unwrap()));
            tool["outputSchema"]=json!({"type":"object","additionalProperties":false,
                "required":["schema","profile","catalog_sha256","owner_key","request_sha256","terminal_sha256","worker_result_sha256","replayed","worker_result"],
                "properties":{"schema":{"const":RESPONSE_SCHEMA},"profile":{"const":super::PROFILE},"catalog_sha256":hash,
                "owner_key":{"type":"string","pattern":"^hia-agent-[0-9a-f]{64}$"},"request_sha256":hash,"terminal_sha256":hash,"worker_result_sha256":hash,
                "replayed":{"type":"boolean"},"worker_result":old}});
        }
    }
    let v=json!({"schema":CATALOG_SCHEMA,"profile":super::PROFILE,"worker_catalog_sha256":super::CATALOG_SHA,"tools":tools});
    let sha=jsonsha(&v)?;Ok((v,sha))
}
pub(super) fn response(b:&Binding,t:&Value,terminal_sha:&str,replayed:bool)->Value{
    json!({"schema":RESPONSE_SCHEMA,"profile":super::PROFILE,"catalog_sha256":b.catalog_sha256,"owner_key":b.key(),"request_sha256":b.request(),
        "terminal_sha256":terminal_sha,"worker_result_sha256":t["worker_result_sha256"],"replayed":replayed,"worker_result":t["worker_result"]})
}
