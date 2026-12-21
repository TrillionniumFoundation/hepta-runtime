// Copyright 2026 Muvon Un Limited
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Fixed aligned-teacher seven-group factorial on previously exposed development rows.
//! Twelve pinned bodies reuse features; twenty new bodies use the unchanged full law.
#![forbid(unsafe_code)]
mod hcsn_qvi;
mod common;
use common::{Result,Calls,Journal,Stats,argmax,be32,le32,le64,need,quoted,write_new};
use hcsn_qvi::Model;
use std::fs::{self,File,OpenOptions};
use std::io::{BufWriter,Write};
use std::path::Path;
use std::time::Instant;
const N:usize=1495;
const GROUPS:[(usize,usize);7]=[(0,20),(20,28),(28,44),(44,68),(68,76),(76,156),(156,166)];
const FEATURE_MAP:[usize;8]=[0,1,3,2,4,5,7,6];
const CELL_MAP:[usize;8]=[0,1,2,3,4,5,7,6];
// body, target full mask, cache (old16/aligned10/aligned teacher), cache slot, gauge.
const REFS:[(usize,usize,usize,usize,bool);12]=[
 (0,0,0,0,false),(1,1,0,2,false),(2,2,1,0,false),(4,4,1,1,false),
 (8,8,1,2,false),(15,111,1,8,false),(16,16,1,3,false),(23,119,1,7,false),
 (27,123,1,6,false),(29,125,1,5,false),(30,126,0,9,true),(31,127,2,0,false)];
const NEW:[usize;20]=[3,5,6,7,9,10,11,12,13,14,17,18,19,20,21,22,24,25,26,28];
struct Cache {raw:Vec<u8>,arms:usize}
impl Cache {
 fn new(path:&Path,arms:usize,labels:&[u8],magic:&[u8;8])->Result<Self>{
  let raw=fs::read(path)?;need(raw.len()==24+N+N*arms*18*8,"cache exact extent")?;
  need(&raw[..8]==magic&&(be32(&raw,8),be32(&raw,12),be32(&raw,16),be32(&raw,20))==(N,arms,8,10),"cache header")?;
  need(&raw[24..24+N]==labels,"cache labels and order")?;Ok(Self{raw,arms})
 }
 fn h(&self,row:usize,arm:usize)->[f64;8]{std::array::from_fn(|j|le64(&self.raw,24+N+((row*self.arms+arm)*18+j)*8))}
 fn q(&self,row:usize,arm:usize)->[f64;10]{std::array::from_fn(|j|le64(&self.raw,24+N+((row*self.arms+arm)*18+8+j)*8))}
}
fn parameter_map()->[usize;166]{
 let mut p=std::array::from_fn(|j|j);
 for i in 0..8 {for start in [20,44,68]{p[start+i]=start+CELL_MAP[i];}for c in 0..2{p[28+2*i+c]=28+2*CELL_MAP[i]+c;}}
 for i in 0..4{let q=FEATURE_MAP[i];for j in 0..4{p[52+4*i+j]=52+4*q+j;}
  for c in 0..10{p[76+10*i+c]=76+10*q+c;p[76+10*(4+i)+c]=76+10*(4+q)+c;}}
 p
}
fn head(model:&Model,h:&[f64;8])->Result<[f64;10]>{
 let w=model.parameters();let mut logits=[0.0;10];
 // This is the unchanged original Model::forward readout accumulation order.
 for (out,value) in logits.iter_mut().enumerate(){*value=w[156+out];for(feature,x)in h.iter().enumerate(){*value+=*x*w[76+feature*10+out];}
  need(value.is_finite(),"finite original-order readout")?;}
 Ok(logits)
}
fn rows(path:&Path,magic:&[u8;8],arms:usize,features:usize,classes:usize,labels:&[u8])->Result<BufWriter<File>>{
 let mut w=BufWriter::new(OpenOptions::new().write(true).create_new(true).open(path)?);w.write_all(magic)?;
 for value in [N,arms,features,classes]{w.write_all(&(value as u32).to_be_bytes())?;}w.write_all(labels)?;Ok(w)
}
fn finish(w:&mut BufWriter<File>)->Result<()>{w.flush()?;w.get_ref().sync_all()?;Ok(())}
fn inputs(data:&[u8],i:usize)->Vec<[f64;5]>{(0..80).map(|t|std::array::from_fn(|j|le32(data,20+((i*8+t/10)*5+j)*4))).collect()}
#[derive(Default)]
struct Progress{
 calls:Calls,cache_rows:usize,cache_words:usize,cache_exact_words:usize,gauge_words:usize,
 cache_gate:bool,cache_gauge_prediction_changes:usize,cache_max_error:f64,cache_max_ratio:f64,
 completed_bodies:usize,feature_rows:usize,helper_head_attempts:usize,helper_head_returned:usize,
 quality_rows:usize,quality_completed_samples:usize,new_raw_parity_words:usize,
 physical:Vec<(usize,f64,f64)>,
}
fn cache_gate(input:&Path,models:&[Model],model_bytes:&[Vec<u8>],caches:&[Cache],features:&mut[[f64;8]],p:&mut Progress)->Result<()>{
 let map=parameter_map();let mut sorted=map;sorted.sort();need(sorted==std::array::from_fn(|j|j),"full parameter permutation")?;
 let old_teacher=fs::read(input.join("unpermuted_teacher.hcsnq"))?;
 let aligned=fs::read(input.join("aligned_teacher.hcsnq"))?;
 need(old_teacher.len()==1526&&aligned.len()==1526&&old_teacher[..198]==aligned[..198],"teacher headers")?;
 for j in 0..166{need(aligned[198+8*j..206+8*j]==old_teacher[198+8*map[j]..206+8*map[j]],"full trained teacher gauge relation")?;}
 for (body,mask,cache_id,slot,gauge) in REFS{
  let source=fs::read(input.join(format!("cache_models/body_{body:02}.hcsnq")))?;
  need(source.len()==1526&&source[..198]==model_bytes[mask][..198]&&mask&31==body,"cached body source header/mask")?;
  for j in 0..166{let k=if gauge{map[j]}else{j};need(model_bytes[mask][198+8*j..206+8*j]==source[198+8*k..206+8*k],"all 166 source-model words mapped to fixed arm")?;}
  for i in 0..N{
   let old_h=caches[cache_id].h(i,slot);let old_q=caches[cache_id].q(i,slot);
   need(old_h.iter().chain(old_q.iter()).all(|v|v.is_finite()),"finite pinned cached words")?;
   let h=if gauge{std::array::from_fn(|j|old_h[FEATURE_MAP[j]])}else{old_h};
   features[body*N+i]=h;p.helper_head_attempts+=1;let q=head(&models[mask],&h)?;p.helper_head_returned+=1;
   for c in 0..10{
    p.cache_words+=1;
    if gauge{
     let mut scale=le64(&source,198+8*(156+c)).abs();
     for j in 0..8{scale+=(old_h[j]*le64(&source,198+8*(76+10*j+c))).abs();}
     let bound=64.0*f64::EPSILON*(1.0+scale);let error=(q[c]-old_q[c]).abs();
     need(bound.is_finite()&&error.is_finite()&&bound>0.0,"finite gauge comparison")?;
     p.cache_max_error=p.cache_max_error.max(error);p.cache_max_ratio=p.cache_max_ratio.max(error/bound);p.gauge_words+=1;
     need(error<=bound,"gauge logit empirical 64eps bound")?;
    }else{p.cache_exact_words+=1;need(q[c].to_bits()==old_q[c].to_bits(),"direct cached readout exact words")?;}
   }
   if gauge{p.cache_gauge_prediction_changes+=usize::from(argmax(&q)!=argmax(&old_q));}
   p.cache_rows+=1;
  }
 }
 need(p.cache_rows==12*N&&p.cache_exact_words==11*N*10&&p.gauge_words==N*10,"cached gate accounting")?;
 p.cache_gate=true;Ok(())
}
fn run(input:&Path,out:&Path,p:&mut Progress)->Result<()>{
 let start=Instant::now();let raw=fs::read(input.join("raw.hcsnq"))?;let teacher=fs::read(input.join("aligned_teacher.hcsnq"))?;
 need(raw.len()==1526&&teacher.len()==1526&&raw[..198]==teacher[..198],"fixed endpoint header")?;
 let mut models=Vec::with_capacity(128);let mut model_bytes=Vec::with_capacity(128);fs::create_dir(out.join("models"))?;
 for mask in 0..128{
  let b=fs::read(input.join(format!("models/mask_{mask:03}.hcsnq")))?;need(b.len()==1526&&b[..198]==raw[..198],"fixed candidate extent/header")?;
  for(g,(lo,hi))in GROUPS.iter().copied().enumerate(){let from=if mask&(1<<g)!=0{&teacher}else{&raw};need(b[198+8*lo..198+8*hi]==from[198+8*lo..198+8*hi],"unchanged source words for every fixed group")?;}
  let model=common::load_model(&b,&mut p.calls)?;write_new(&out.join(format!("models/mask_{mask:03}.hcsnq")),&b)?;
  models.push(model);model_bytes.push(b);
 }
 let data=fs::read(input.join("development_inputs.bin"))?;
 need(data.len()==20+N*8*5*4+N&&&data[..8]==b"HCSNI01\0"&&(be32(&data,8),be32(&data,12),be32(&data,16))==(N,8,10),"original dev input extent/header")?;
 let labels=&data[20+N*8*5*4..];need(labels.iter().all(|y|*y<10),"old labels in range")?;
 let caches=[Cache::new(&input.join("caches/old16.bin"),16,labels,b"HCSNG01\0")?,
  Cache::new(&input.join("caches/aligned10.bin"),10,labels,b"HCSNA01\0")?,
  Cache::new(&input.join("caches/aligned_teacher.bin"),1,labels,b"HCSNA01\0")?];
 let mut features=vec![[0.0;8];32*N];
 let gate=cache_gate(input,&models,&model_bytes,&caches,&mut features,p);
 let gate_error=gate.as_ref().err().map_or("null".to_owned(),|e|quoted(&e.to_string()));
 write_new(&out.join("CACHE_GATE_RESULT.json"),format!("{{\"passed\":{},\"error\":{},\"cached_rows\":{},\"exact_logit_words\":{},\"gauge_logit_words\":{},\"gauge_logit_maximum_error\":{},\"gauge_logit_maximum_bound_ratio\":{},\"gauge_argmax_changes_diagnostic_only\":{},\"new_forward_calls\":0,\"gauge_features_source_induction_not_new_trajectory_measurement\":true}}\n",p.cache_gate,gate_error,p.cache_rows,p.cache_exact_words,p.gauge_words,p.cache_max_error,p.cache_max_ratio,p.cache_gauge_prediction_changes).as_bytes())?;
 gate?;
 let mut journal=Journal::new(&out.join("CALL_JOURNAL.private.bin"))?;
 let mut new_raw_logits=vec![[0.0;10];20*N];
 let mut body_writer=rows(&out.join("BODY_FEATURES.private.bin"),b"HCSNB01\0",32,8,0,labels)?;
 for body in 0..32{
  if let Some(position)=NEW.iter().position(|b|*b==body){
   let mut mass=0.0_f64;let mut min_probability=1.0_f64;
   for i in 0..N{
    let value=common::call(&models[body],&inputs(&data,i),1,i,body,&mut p.calls,&mut journal)?;
    features[body*N+i]=value.features;new_raw_logits[position*N+i]=value.logits;
    mass=mass.max(value.maximum_mass_error);min_probability=min_probability.min(value.minimum_probability);
   }
   p.physical.push((body,mass,min_probability));journal.sync()?;
  }
  for i in 0..N{for x in features[body*N+i]{body_writer.write_all(&x.to_le_bytes())?;}p.feature_rows+=1;}
  finish(&mut body_writer)?;p.completed_bodies+=1;println!("complete_body={body}");
 }
 need(p.calls.attempted==29900&&p.calls.returned==29900&&p.feature_rows==32*N,"body forward counts")?;
 let mut logits_writer=rows(&out.join("ALL128_LOGITS.private.bin"),b"HCSNF01\0",128,0,10,labels)?;
 let mut predictions_writer=rows(&out.join("ALL128_PREDICTIONS.private.bin"),b"HCSNP01\0",128,0,0,labels)?;
 let mut stats=vec![Stats::new();128];let mut counts=[0;10];
 let mut wins=[[0_usize;2];128];let mut losses=[[0_usize;2];128];let mut changes=[[0_usize;2];128];
 for i in 0..N{
  let label=usize::from(labels[i]);counts[label]+=1;let mut predictions=[0_usize;128];
  for mask in 0..128{
   let body=mask&31;p.helper_head_attempts+=1;let q=head(&models[mask],&features[body*N+i])?;p.helper_head_returned+=1;
   if mask==body{if let Some(position)=NEW.iter().position(|b|*b==body){
    for c in 0..10{p.new_raw_parity_words+=1;need(q[c].to_bits()==new_raw_logits[position*N+i][c].to_bits(),"new-body original forward versus independent original-order readout")?;}
   }}
   for x in q{logits_writer.write_all(&x.to_le_bytes())?;}
   predictions[mask]=stats[mask].add(&q,label)?;predictions_writer.write_all(&[predictions[mask] as u8])?;p.quality_rows+=1;
  }
  for mask in 0..128{for (j,reference)in [predictions[0],predictions[127]].iter().copied().enumerate(){
   wins[mask][j]+=usize::from(predictions[mask]==label&&reference!=label);
   losses[mask][j]+=usize::from(predictions[mask]!=label&&reference==label);
   changes[mask][j]+=usize::from(predictions[mask]!=reference);
  }}p.quality_completed_samples+=1;
 }
 finish(&mut logits_writer)?;finish(&mut predictions_writer)?;journal.sync()?;
 need(p.new_raw_parity_words==299000&&p.quality_rows==191360&&p.helper_head_returned==209300&&p.helper_head_attempts==209300&&p.physical.len()==20,"fixed head and original-forward parity accounting")?;
 let mut report=String::from("{\"schema\":\"hcsn.aligned128.factorial.v1\",\"qualified\":true,\"samples\":1495,\"arms\":128,\"cached_bodies\":12,\"new_bodies\":20,\"new_forward_calls\":29900,\"law_steps\":2392000,\"cell_updates\":19136000,\"cached_reference_readout_rows\":17940,\"quality_readout_rows\":191360,\"helper_readout_rows\":209300,\"nested_forward_readout_rows\":29900,\"total_readout_calculations\":239200,\"new_raw_readout_parity_words\":299000,\"model_decode_calls\":128,\"model_encode_calls\":128,\"training_steps\":0,\"RNG_calls\":0,\"official_test_reads\":0,\"new_holdout\":false,\"quality_admission\":false,\"upstream_teacher_was_trained\":true,\"body_feature_order\":\"body-major then original1495 row,8 F64\",\"logit_order\":\"sample-major then mask0..127,10 F64\",\"prediction_order\":\"sample-major then mask0..127,u8\",\"argmax\":\"first class index\",\"results\":[\n");
 for mask in 0..128{report.push_str(&stats[mask].json(&format!("mask_{mask:03}"),!NEW.contains(&(mask&31)),&counts));report.push_str(if mask==127{"\n"}else{",\n"});}
 report.push_str(&format!("],\"paired_reference_masks\":[0,127],\"paired_wins\":{:?},\"paired_losses\":{:?},\"paired_prediction_changes\":{:?},\"label_counts\":{:?},\"physical_new_body_records\":[",wins,losses,changes,counts));
 for(i,(body,mass,minimum))in p.physical.iter().enumerate(){report.push_str(&format!("{{\"body\":{},\"maximum_mass_error\":{},\"minimum_probability\":{}}}{}",body,mass,minimum,if i+1==20{""}else{","}));}
 report.push_str(&format!("],\"main_wall_seconds\":{}}}\n",start.elapsed().as_secs_f64()));
 write_new(&out.join("RESULT.json"),report.as_bytes())?;Ok(())
}
fn main()->Result<()>{
 let args:Vec<String>=std::env::args().collect();need(args.len()==3,"input directory and fresh output directory")?;
 let out=Path::new(&args[2]);fs::create_dir(out)?;let mut p=Progress::default();let start=Instant::now();
 let value=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||run(Path::new(&args[1]),out,&mut p)));
 let error=match value{Ok(Ok(()))=>None,Ok(Err(e))=>Some(e.to_string()),Err(_)=>Some("panic; retain partial files; no retry".to_owned())};
 let terminal=format!("{{\"status\":{},\"error\":{},\"decode_attempts\":{},\"encode_calls\":{},\"cache_gate_passed\":{},\"cached_reference_rows\":{},\"forward_attempted\":{},\"forward_returned\":{},\"law_steps_completed_forward_lower_bound\":{},\"law_steps_attempted_forward_upper_bound\":{},\"partial_forward_step_count_observed\":false,\"completed_bodies\":{},\"feature_rows_written\":{},\"helper_head_attempted\":{},\"helper_head_returned\":{},\"quality_rows\":{},\"quality_completed_samples\":{},\"new_raw_parity_words\":{},\"training_steps\":0,\"RNG_calls\":0,\"official_test_reads\":0,\"wall_seconds\":{}}}\n",
 quoted(if error.is_none(){"COMPLETE"}else{"FAILED"}),error.as_ref().map_or("null".to_owned(),|e|quoted(e)),p.calls.decoded,p.calls.encoded,p.cache_gate,p.cache_rows,p.calls.attempted,p.calls.returned,p.calls.returned*80,p.calls.attempted*80,p.completed_bodies,p.feature_rows,p.helper_head_attempts,p.helper_head_returned,p.quality_rows,p.quality_completed_samples,p.new_raw_parity_words,start.elapsed().as_secs_f64());
 write_new(&out.join("WORKER_TERMINAL.json"),terminal.as_bytes())?;if let Some(e)=error{return Err(e.into());}Ok(())
}
