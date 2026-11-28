# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare whole original redb with append-only private header observation."""
from pathlib import Path
import argparse,hashlib,io,json,tarfile
SHA=lambda v:hashlib.sha256(v).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument("--redb-source",type=Path,required=True);p.add_argument("--crate",type=Path,required=True);p.add_argument("--fullgraph-cas",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 crate=a.crate.read_bytes();assert SHA(crate)=="39178e0a867f9e3eaa6292a4ab1dd3613f2519c5b564341e1e7b29b270736cc4"
 originals={}
 with tarfile.open(fileobj=io.BytesIO(crate),mode="r:gz")as tf:
  for member in tf:
   if member.isdir():continue
   assert member.isfile()and member.name.startswith("redb-4.4.0/")
   name=member.name.removeprefix("redb-4.4.0/");assert not Path(name).is_absolute()and".."not in Path(name).parts
   v=tf.extractfile(member).read();assert(a.redb_source/name).read_bytes()==v;originals[name]=v
 assert len(originals)==92
 manifest_raw=(a.fullgraph_cas/"complete-manifest.json").read_bytes();assert SHA(manifest_raw)=="847d37664092538e721fecc87ed9b3a066c466ccabc1d21668f9c5c359aaebef"
 manifest=json.loads(manifest_raw)
 def get(n):
  row=manifest["entries"][n];v=b"".join((a.fullgraph_cas/"objects"/k).read_bytes()for k,_ in row["chunks"]);assert len(v)==row["bytes"]and SHA(v)==row["sha256"];return v
 artifacts_raw=get("watch-attempt-v5/compiler-artifacts.json");artifacts=json.loads(artifacts_raw)
 rows={name:[r for r in artifacts if r.get("reason")=="compiler-artifact"and r["target"]["name"]==name and r["target"]["kind"]==["lib"]and r["profile"]["opt_level"]=="3"]for name in("redb","libc")}
 assert all(len(v)==1 for v in rows.values());redb=rows["redb"][0];libc=rows["libc"][0]
 assert redb["features"]==["default","std"]and"#redb@4.4.0"in redb["package_id"]
 assert libc["features"]==["default","extra_traits","std"]and"#libc@0.2.189"in libc["package_id"]
 libs=[n for n in libc["filenames"]if n.endswith(".rlib")];assert len(libs)==1;name=Path(libs[0]).name;lib=get("full-original-target/release/deps/"+name)
 deps=a.output/"dependencies";deps.mkdir();(deps/name).write_bytes(lib)
 appends={
  "src/lib.rs":'\n#[doc(hidden)]\npub fn hia_qualification_header(raw: &[u8]) -> Vec<u8> { tree_store::hia_qualification_header(raw) }\n',
  "src/tree_store/mod.rs":'\npub(crate) fn hia_qualification_header(raw: &[u8]) -> Vec<u8> { page_store::hia_qualification_header(raw) }\n',
  "src/tree_store/page_store/mod.rs":'\npub(crate) fn hia_qualification_header(raw: &[u8]) -> Vec<u8> { header::hia_qualification_header(raw) }\n',
  "src/tree_store/page_store/header.rs":"\n"+HEADER,
 }
 changes=[];files={}
 for n,v in originals.items():
  out=v+appends.get(n,"").encode();p=a.output/"source"/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(out)
  assert out[:len(v)]==v
  files[n]=dict(original_bytes=len(v),original_sha256=SHA(v),actual_bytes=len(out),actual_sha256=SHA(out))
  if n in appends:changes.append(dict(path=n,original_prefix_exact=True,append_bytes=len(out)-len(v),append_sha256=SHA(out[len(v):])))
 (a.output/"original-crate.tar.gz").write_bytes(crate);(a.output/"oracle.rs").write_text(ORACLE)
 lock=get("original-project/Cargo.lock");assert SHA(lock)=="b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823";(a.output/"Cargo.lock.original").write_bytes(lock)
 (a.output/"compiler-artifacts.original.json").write_bytes(artifacts_raw)
 report=dict(schema="hepta.runtime.complete-redb-header-reference.v1",original_commit="abc9ecb95ee9538518ec3f36c47b881974107021",original_crate_bytes=len(crate),original_crate_sha256=SHA(crate),fullgraph_manifest_sha256=SHA(manifest_raw),original_lock_sha256=SHA(lock),all_original_file_prefixes_exact=True,original_files=files,append_only_qualification=changes,compiled_package=redb,libc_package=libc,libc=dict(name=name,bytes=len(lib),sha256=SHA(lib)),oracle_sha256=SHA(ORACLE.encode()),public_native_qualified=False)
 for n,v in originals.items():assert(a.redb_source/n).read_bytes()==v
 (a.output/"reference.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("original_files","compiled_package","libc_package")},sort_keys=True))
HEADER=r'''// Qualification only: original functions and fields above are unchanged.
pub(super) fn hia_qualification_header(frame: &[u8]) -> Vec<u8> {
    fn word(v:&[u8],n:usize)->u64{u64::from_le_bytes(v[n..n+8].try_into().unwrap())}
    fn put(v:&mut[u8],n:usize,x:u64){v[n..n+8].copy_from_slice(&x.to_le_bytes());}
    fn failure(code:u64,first:u64,second:u64)->Vec<u8>{let mut v=vec![0;32];v[..8].copy_from_slice(b"HRAHDR01");put(&mut v,8,code);put(&mut v,16,first);put(&mut v,24,second);v}
    assert!(frame.len()>=32);
    if &frame[..8]==b"HRAH3Q01" {
        assert_eq!(word(frame,8),1);assert_eq!(word(frame,16),0);assert_eq!(word(frame,24)as usize,frame.len()-32);
        let value=xxh3_checksum(&frame[32..]);let mut v=vec![0;32];v[..8].copy_from_slice(b"HRAH3R01");v[16..].copy_from_slice(&value.to_le_bytes());return v;
    }
    assert_eq!(frame.len(),352);assert_eq!(&frame[..8],b"HRAHDQ01");assert_eq!(word(frame,16),4096);
    let op=word(frame,8);assert!(op==1||op==2);let raw=&frame[32..];let file_size=word(frame,24);
    let page=get_u32(&raw[12..]);let header=get_u32(&raw[16..]);let max=get_u32(&raw[20..]);let full=get_u32(&raw[24..]);let trailing=get_u32(&raw[28..]);
    let unrepaired=match UnrepairedDatabaseHeader::from_bytes(raw,4096) {
        Ok(v)=>v,Err(e)=>{
            let text=e.to_string();
            if raw[..9]!=MAGICNUMBER{return failure(1,0,0)}
            if page!=4096{return failure(2,u64::from(page),4096)}
            if max==0||max>MAX_PAGE_INDEX+1{return failure(3,u64::from(max),0)}
            if header>MAX_PAGE_INDEX+1{return failure(4,u64::from(header),0)}
            if raw[9]&RECOVERY_REQUIRED==0 {
                if trailing>max{return failure(5,u64::from(trailing),u64::from(max))}
                let n=u64::from(full)+u64::from(trailing!=0);
                if n==0||n>u64::from(MAX_REGIONS){return failure(6,u64::from(full),u64::from(trailing))}
            }
            for i in 0..2 {
                let version=raw[64+128*i];
                if version==1||version==2 {assert!(matches!(e,DatabaseError::UpgradeRequired(_)));return failure(7,u64::from(version),i as u64)}
                if version!=3{return failure(8,u64::from(version),i as u64)}
            }
            panic!("unmapped original parse error: {text}");
        }
    };
    let pc=unrepaired.primary_corrupted;let sc=unrepaired.secondary_corrupted;let primary=unrepaired.inner.primary_slot;
    let corrupt=if primary==0{[pc,sc]}else{[sc,pc]};
    let ids=[unrepaired.inner.transaction_slots[0].transaction_id.raw_id(),unrepaired.inner.transaction_slots[1].transaction_id.raw_id()];
    let needs=unrepaired.recovery_required(file_size);
    let stored=if !unrepaired.inner.recovery_required{unrepaired.inner.layout().len()}else{0};
    let result=if op==1{unrepaired.finalize(file_size).map(|(h,c)|(h,u64::from(c)))}else{unrepaired.finalize_transaction_slots().map(|h|(h,2))};
    let (header_value,clean)=match result {
        Ok(v)=>v,Err(e)=>{
            let text=e.to_string();let region=(u64::from(header)+u64::from(max))*4096;let maximum=4096+u64::from(MAX_REGIONS)*region;let minimum=4096*(u64::from(header)+2);
            if text.contains("File truncated below stored layout"){return failure(12,file_size,stored)}
            if text.contains("File length requires more regions"){return failure(9,file_size,maximum)}
            if text.contains("File truncated below the minimum layout"){return failure(10,file_size,minimum)}
            if text.contains("File length does not correspond"){
                let calculated=DatabaseLayout::recalculate(file_size,header,max,4096);return failure(11,file_size,calculated.len())
            }
            if text.contains("Primary is corrupted despite 2-phase commit"){return failure(13,0,0)}
            if text.contains("Both commit slots are corrupted"){return failure(14,0,0)}
            if text.contains("Primary commit slot is corrupted"){return failure(15,0,0)}
            panic!("unmapped original finalize error: {text}");
        }
    };
    let mut out=vec![0;512];out[..8].copy_from_slice(b"HRAHDR01");
    for(i,value)in[
        header_value.primary_slot as u64,u64::from(header_value.recovery_required),u64::from(header_value.two_phase_commit),
        u64::from(header_value.page_size),u64::from(header_value.region_header_pages),u64::from(header_value.region_max_data_pages),
        u64::from(header_value.full_regions),u64::from(header_value.trailing_partial_region_pages),
        u64::from(needs),clean,u64::from(pc),u64::from(sc),u64::from(header_value.never_committed()),
        if op==1{header_value.layout().len()}else{0},ids[0],ids[1],u64::from(corrupt[0]),u64::from(corrupt[1]),320,3,0,0,
    ].iter().enumerate(){put(&mut out,16+i*8,*value);}
    out[192..].copy_from_slice(&header_value.to_bytes(true));out
}
'''
ORACLE=r'''use std::io::{Read,Write};
fn main()->std::io::Result<()>{
 let mut input=std::io::stdin().lock();let mut output=std::io::stdout().lock();
 loop{let mut head=[0;4];match input.read_exact(&mut head){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::UnexpectedEof=>break,Err(e)=>return Err(e)}
 let n=u32::from_le_bytes(head)as usize;let mut raw=vec![0;n];input.read_exact(&mut raw)?;
 let v=redb::hia_qualification_header(&raw);output.write_all(&(v.len()as u32).to_le_bytes())?;output.write_all(&v)?;
 }output.flush()
}
'''
if __name__=="__main__":main()
