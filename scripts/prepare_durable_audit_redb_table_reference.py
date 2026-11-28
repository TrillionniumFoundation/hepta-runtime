# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare whole original redb with append-only private table-definition observation."""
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
  "src/lib.rs":'\n#[doc(hidden)]\npub fn hia_qualification_table(raw: &[u8]) -> Vec<u8> { tree_store::hia_qualification_table(raw) }\n',
  "src/tree_store/mod.rs":'\npub(crate) fn hia_qualification_table(raw: &[u8]) -> Vec<u8> { table_tree_base::hia_qualification_table(raw) }\n',
  "src/tree_store/table_tree_base.rs":"\n"+TABLE,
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
 report=dict(schema="hepta.runtime.complete-redb-table-reference.v1",original_commit="abc9ecb95ee9538518ec3f36c47b881974107021",original_crate_bytes=len(crate),original_crate_sha256=SHA(crate),fullgraph_manifest_sha256=SHA(manifest_raw),original_lock_sha256=SHA(lock),all_original_file_prefixes_exact=True,original_files=files,append_only_qualification=changes,compiled_package=redb,libc_package=libc,libc=dict(name=name,bytes=len(lib),sha256=SHA(lib)),oracle_sha256=SHA(ORACLE.encode()),public_native_qualified=False)
 for n,v in originals.items():assert(a.redb_source/n).read_bytes()==v
 (a.output/"reference.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("original_files","compiled_package","libc_package")},sort_keys=True))
TABLE=r'''// Qualification only: all original table_tree_base code above is byte-for-byte intact.
pub(super) fn hia_qualification_table(frame:&[u8])->Vec<u8>{
 fn word(v:&[u8],at:usize)->u64{u64::from_le_bytes(v[at..at+8].try_into().unwrap())}
 fn put(v:&mut[u8],at:usize,x:u64){v[at..at+8].copy_from_slice(&x.to_le_bytes());}
 assert!(frame.len()>=32);assert_eq!(&frame[..8],b"HRTBDQ01");
 let op=word(frame,8);let role=word(frame,16);let n=word(frame,24)as usize;
 assert!(op==1||op==2);assert!((op==1&&role==0)||(op==2&&(1..=5).contains(&role)));assert_eq!(frame.len(),32+n);
 let d=InternalTableDefinition::from_bytes(&frame[32..]);
 let mut status=0u64;
 if op==2{
  let result=match role{
   1|3=>d.check_match::<&[u8],&[u8]>(TableType::Normal,"audit"),
   2=>d.check_match::<&[u8],u8>(TableType::Normal,"audit"),
   4=>d.check_match::<&[u8],u64>(TableType::Normal,"audit"),
   5=>d.check_match::<&str,&[u8]>(TableType::Normal,"audit"),
   _=>unreachable!(),
  };
  status=match result{
   Ok(())=>0,
   Err(TableError::TableIsMultimap(_))=>1,
   Err(TableError::TableTypeMismatch{..})=>4,
   Err(TableError::TypeDefinitionChanged{..})=>{
    if d.private_get_key_alignment()!=1{2}
    else if d.private_get_value_alignment()!=1{3}
    else if d.private_get_fixed_key_size().is_some(){5}
    else{6}
   }
   Err(e)=>panic!("unexpected table schema error {e}"),
  };
 }
 let canonical=InternalTableDefinition::as_bytes(&d);
 assert_eq!(canonical.len(),n);
 let mut out=vec![0u8;192+n];out[..8].copy_from_slice(b"HRTBDR01");put(&mut out,8,status);
 let kind:u8=d.get_type().into();put(&mut out,16,kind.into());put(&mut out,24,d.get_length());
 if let Some(header)=d.private_get_root(){put(&mut out,32,1);out[40..72].copy_from_slice(&header.to_le_bytes());}
 if let Some(fixed)=d.private_get_fixed_key_size(){put(&mut out,72,1);put(&mut out,80,fixed as u64);}
 if let Some(fixed)=d.private_get_fixed_value_size(){put(&mut out,88,1);put(&mut out,96,fixed as u64);}
 put(&mut out,104,d.private_get_key_alignment()as u64);put(&mut out,112,d.private_get_value_alignment()as u64);
 let kn=d.private_key_type().to_bytes().len();let vn=d.private_value_type().to_bytes().len();
 put(&mut out,120,64);put(&mut out,128,kn as u64);put(&mut out,136,(64+kn)as u64);put(&mut out,144,vn as u64);put(&mut out,152,n as u64);put(&mut out,160,role);
 out[192..].copy_from_slice(&canonical);out
}
'''
ORACLE=r'''unsafe extern "C" { fn prctl(option:i32, ...)->i32; }
use std::io::{Read,Write};
fn main()->std::io::Result<()>{
 assert_eq!(unsafe { prctl(4,0usize,0usize,0usize,0usize) },0);
 assert_eq!(unsafe { prctl(3,0usize,0usize,0usize,0usize) },0);
 let mut input=std::io::stdin().lock();let mut output=std::io::stdout().lock();
 loop{let mut head=[0;4];match input.read_exact(&mut head){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::UnexpectedEof=>break,Err(e)=>return Err(e)}
 let n=u32::from_le_bytes(head)as usize;let mut raw=vec![0;n];input.read_exact(&mut raw)?;
 let v=redb::hia_qualification_table(&raw);output.write_all(&(v.len()as u32).to_le_bytes())?;output.write_all(&v)?;
 }output.flush()
}
'''
if __name__=="__main__":main()
