# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare whole original redb with append-only private B-tree page observation."""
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
  "src/lib.rs":'\n#[doc(hidden)]\npub fn hia_qualification_page(raw: &[u8]) -> Vec<u8> { tree_store::hia_qualification_page(raw) }\n',
  "src/tree_store/mod.rs":'\npub(crate) fn hia_qualification_page(raw: &[u8]) -> Vec<u8> { btree_base::hia_qualification_page(raw) }\n',
  "src/tree_store/btree_base.rs":"\n"+PAGE,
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
 report=dict(schema="hepta.runtime.complete-redb-page-reference.v1",original_commit="abc9ecb95ee9538518ec3f36c47b881974107021",original_crate_bytes=len(crate),original_crate_sha256=SHA(crate),fullgraph_manifest_sha256=SHA(manifest_raw),original_lock_sha256=SHA(lock),all_original_file_prefixes_exact=True,original_files=files,append_only_qualification=changes,compiled_package=redb,libc_package=libc,libc=dict(name=name,bytes=len(lib),sha256=SHA(lib)),oracle_sha256=SHA(ORACLE.encode()),public_native_qualified=False)
 for n,v in originals.items():assert(a.redb_source/n).read_bytes()==v
 (a.output/"reference.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("original_files","compiled_package","libc_package")},sort_keys=True))
PAGE=r'''// Qualification only: all original btree_base code above is byte-for-byte intact.
pub(super) fn hia_qualification_page(frame: &[u8]) -> Vec<u8> {
    fn word(v:&[u8],n:usize)->u64{u64::from_le_bytes(v[n..n+8].try_into().unwrap())}
    fn put(v:&mut[u8],n:usize,x:u64){v[n..n+8].copy_from_slice(&x.to_le_bytes());}
    struct TestPage<'a>(&'a[u8]);
    impl Page for TestPage<'_>{
        fn memory(&self)->&[u8]{self.0}
        fn get_page_number(&self)->PageNumber{PageNumber::new(0,0,0)}
    }
    assert!(frame.len()>=64);assert_eq!(&frame[..8],b"HRRBPG01");
    let op=word(frame,8);let fixed=|v:u64|if v==u64::MAX{None}else{Some(usize::try_from(v).unwrap())};
    let fk=fixed(word(frame,16));let fv=fixed(word(frame,24));let qn=word(frame,32)as usize;let i=word(frame,40)as usize;let pn=word(frame,48)as usize;
    assert!(op>=1&&op<=3);assert_eq!(word(frame,56),0);assert!(pn>=4);assert_eq!(frame.len(),64+pn+qn);
    assert!(fk.is_none_or(|v|v<=u32::MAX as usize));assert!(fv.is_none_or(|v|v<=u32::MAX as usize));assert!(op==3||qn==0);
    let raw=&frame[64..64+pn];let query=&frame[64+pn..];let page=TestPage(raw);let kind=raw[0];let n=u16::from_le_bytes(raw[2..4].try_into().unwrap())as usize;
    let mut out=vec![0u8;128];out[..8].copy_from_slice(b"HRRBPR01");put(&mut out,16,kind.into());put(&mut out,24,n as u64);
    if kind!=LEAF&&kind!=BRANCH{put(&mut out,8,1);return out}
    if op==1{
        let result=if kind==LEAF{leaf_checksum(&page,fk,fv)}else{branch_checksum(&page,fk)};
        let end=if n==0{None}else if kind==LEAF{LeafAccessor::new(raw,fk,fv).value_end(n-1)}else{BranchAccessor::new(&page,fk).key_end(n-1)};
        match result {
            Ok(sum)=>{put(&mut out,32,end.unwrap()as u64);out[40..56].copy_from_slice(&sum.to_le_bytes());}
            Err(e)=>{
                let text=e.to_string();
                if n==0{put(&mut out,8,2)}
                else if end.is_none(){put(&mut out,8,3)}
                else{assert!(text.contains("beyond end of data"));put(&mut out,8,4);put(&mut out,32,end.unwrap()as u64)}
            }
        }
        return out
    }
    if op==3 {
        if kind==LEAF {
            let(index,found)=LeafAccessor::new(raw,fk,fv).position::<&[u8]>(query);
            put(&mut out,64,index as u64);put(&mut out,56,u64::from(found));
        } else {
            let a=BranchAccessor::new(&page,fk);let(index,number)=a.child_for_key::<&[u8]>(query);
            put(&mut out,64,index as u64);out[104..112].copy_from_slice(&number.to_le_bytes());
            out[112..128].copy_from_slice(&a.child_checksum(index).unwrap().to_le_bytes());
        }
        return out
    }
    put(&mut out,64,i as u64);
    if kind==LEAF {
        let a=LeafAccessor::new(raw,fk,fv);
        if let Some(pair)=a.entry(i){
            let ks=pair.key().as_ptr()as usize-raw.as_ptr()as usize;let vs=pair.value().as_ptr()as usize-raw.as_ptr()as usize;
            put(&mut out,56,1);put(&mut out,72,ks as u64);put(&mut out,80,pair.key().len()as u64);put(&mut out,88,vs as u64);put(&mut out,96,pair.value().len()as u64);
        }else{put(&mut out,8,5)}
        return out
    }
    let a=BranchAccessor::new(&page,fk);
    let Some(number)=a.child_page(i)else{put(&mut out,8,5);return out};
    out[104..112].copy_from_slice(&number.to_le_bytes());out[112..128].copy_from_slice(&a.child_checksum(i).unwrap().to_le_bytes());put(&mut out,56,1);
    if i<n{
        if let Some(key)=a.key(i){let at=key.as_ptr()as usize-raw.as_ptr()as usize;put(&mut out,72,at as u64);put(&mut out,80,key.len()as u64);}
        else{put(&mut out,8,5)}
    }
    out
}
'''
ORACLE=r'''use std::io::{Read,Write};
fn main()->std::io::Result<()>{
 let mut input=std::io::stdin().lock();let mut output=std::io::stdout().lock();
 loop{let mut head=[0;4];match input.read_exact(&mut head){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::UnexpectedEof=>break,Err(e)=>return Err(e)}
 let n=u32::from_le_bytes(head)as usize;let mut raw=vec![0;n];input.read_exact(&mut raw)?;
 let v=redb::hia_qualification_page(&raw);output.write_all(&(v.len()as u32).to_le_bytes())?;output.write_all(&v)?;
 }output.flush()
}
'''
if __name__=="__main__":main()
