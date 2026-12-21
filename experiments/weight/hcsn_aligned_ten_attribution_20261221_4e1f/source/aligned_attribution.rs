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

//! Fixed HCSN upper-channel alignment qualification and ten development interventions.
//! No fitting, gauge search, test evaluation, hyperparameter choice, or deployment.
#![forbid(unsafe_code)]
mod hcsn_qvi;

use hcsn_qvi::{Model, Output, TraceMode};
use std::error::Error;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

const N: usize = 1495;
const TICKS: usize = 80;
const CLASSES: usize = 10;
const ARMS: usize = 11;
const CACHED: usize = 12;
const FEATURE_MAP: [usize; 8] = [0,1,3,2,4,5,7,6];
const CELL_MAP: [usize; 8] = [0,1,2,3,4,5,7,6];
const GROUPS: [(usize,usize);7] = [(0,20),(20,28),(28,44),(44,68),(68,76),(76,156),(156,166)];
const SELECTED: [usize;5] = [1,2,3,4,5];
const GROUP_NAMES: [&str;5] = ["cell_bias","gain_logits","links","initial","readout"];
const NAMES: [&str;ARMS] = ["aligned_anchor","add_cell_bias","add_gain_logits","add_links","add_initial","add_readout",
    "leave_cell_bias","leave_gain_logits","leave_links","leave_initial","leave_readout"];
const MASKS: [u8;ARMS] = [127,2,4,8,16,32,125,123,119,111,95];
const OLD_ARMS: [usize;CACHED] = [0,1,3,4,5,6,7,10,11,12,13,14];
const OLD_NAMES: [&str;CACHED] = ["raw","anchor","add_cell_bias","add_gain_logits","add_links","add_initial","add_readout",
    "leave_cell_bias","leave_gain_logits","leave_links","leave_initial","leave_readout"];
const OLD_CORRECT: [usize;CACHED] = [1135,1357,897,1104,461,295,239,143,738,206,443,156];

#[derive(Default)]
struct Calls { decoded:usize, encoded:usize, attempted:usize, returned:usize,
    teacher_rows:usize, hybrid_rows:usize, cached_rows:usize, teacher_passed:bool }

fn write_new(path:&Path, bytes:&[u8])->Result<(),Box<dyn Error>> {
    let mut f=File::options().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?; f.sync_all()?; Ok(())
}
fn quoted(s:&str)->String {
    let mut v=String::from("\"");
    for c in s.chars() {match c {'"'=>v.push_str("\\\""),'\\'=>v.push_str("\\\\"),'\n'=>v.push_str("\\n"),
        '\r'=>v.push_str("\\r"),'\t'=>v.push_str("\\t"),c if c<' '=>v.push_str(&format!("\\u{:04x}",c as u32)),c=>v.push(c)}}
    v.push('"');v
}
fn u32be(b:&[u8],p:usize)->usize {u32::from_be_bytes([b[p],b[p+1],b[p+2],b[p+3]]) as usize}
fn u64le(b:&[u8],p:usize)->u64 {u64::from_le_bytes([b[p],b[p+1],b[p+2],b[p+3],b[p+4],b[p+5],b[p+6],b[p+7]])}
fn f64le(b:&[u8],p:usize)->f64 {f64::from_bits(u64le(b,p))}
fn f32le(b:&[u8],p:usize)->f64 {f32::from_le_bytes([b[p],b[p+1],b[p+2],b[p+3]]) as f64}
fn argmax(v:&[f64;CLASSES])->usize {let mut k=0;for j in 1..CLASSES {if v[j]>v[k] {k=j}}k}
fn old_features(b:&[u8],i:usize,arm:usize)->[f64;8] {
    std::array::from_fn(|j|f64le(b,24+N+((i*16+arm)*18+j)*8))
}
fn old_logits(b:&[u8],i:usize,arm:usize)->[f64;CLASSES] {
    std::array::from_fn(|j|f64le(b,24+N+((i*16+arm)*18+8+j)*8))
}
fn inputs(data:&[u8],sample:usize)->Vec<[f64;5]> {
    (0..TICKS).map(|tick|std::array::from_fn(|j|f32le(data,20+((sample*8+tick/10)*5+j)*4))).collect()
}
fn emit_row(w:&mut BufWriter<File>,features:&[f64;8],logits:&[f64;CLASSES])->Result<(),Box<dyn Error>> {
    for x in features.iter().chain(logits.iter()) {w.write_all(&x.to_le_bytes())?;} Ok(())
}
fn open_rows(path:&Path,magic:&[u8;8],arms:usize,labels:&[u8])->Result<BufWriter<File>,Box<dyn Error>> {
    let mut w=BufWriter::new(File::options().write(true).create_new(true).open(path)?);
    w.write_all(magic)?;
    for v in [N,arms,8,CLASSES] {w.write_all(&(v as u32).to_be_bytes())?;}
    w.write_all(labels)?;Ok(w)
}
fn finite(o:&Output)->bool {o.features.iter().chain(o.logits.iter()).all(|x|x.is_finite())
    && o.maximum_mass_error.is_finite() && o.minimum_probability.is_finite()
    && o.event_count.iter().all(|x|x.is_finite())}
fn feature_equal(a:&[f64;8],b:&[f64;8])->usize {a.iter().zip(b).filter(|(x,y)|x.to_bits()!=y.to_bits()).count()}

#[derive(Clone)]
struct Stats {correct:usize,ce:f64,brier:f64,pred:[usize;CLASSES],confusion:[[usize;CLASSES];CLASSES],
    mass:f64,minprob:f64,events:f64}
impl Stats {
    fn new()->Self {Self {correct:0,ce:0.0,brier:0.0,pred:[0;CLASSES],confusion:[[0;CLASSES];CLASSES],
        mass:0.0,minprob:1.0,events:0.0}}
    fn score(&mut self,v:&[f64;CLASSES],label:usize)->usize {
        let k=argmax(v);self.correct+=usize::from(k==label);self.pred[k]+=1;self.confusion[label][k]+=1;
        let ex=v.map(|x|(x-v[k]).exp());let z:f64=ex.iter().sum();
        self.ce+=v[k]-v[label]+z.ln();
        for (j,x) in ex.iter().enumerate() {let r=x/z-if j==label {1.0}else{0.0};self.brier+=r*r;}k
    }
    fn physical(&mut self,o:&Output) {self.mass=self.mass.max(o.maximum_mass_error);
        self.minprob=self.minprob.min(o.minimum_probability);self.events+=o.event_count.iter().sum::<f64>();}
    fn valid(&self)->bool {self.ce.is_finite()&&self.brier.is_finite()&&self.events.is_finite()
        &&self.mass.is_finite()&&self.minprob.is_finite()}
    fn json(&self,name:&str,labels:&[usize;CLASSES],forward:bool)->String {
        let present=labels.iter().filter(|x|**x>0).count();
        let recall=(0..CLASSES).filter(|j|labels[*j]>0)
            .map(|j|self.confusion[j][j] as f64/labels[j] as f64).sum::<f64>()/present as f64;
        let physical=if forward {format!("{{\"max_mass_error\":{},\"minimum_probability\":{},\"total_expected_events\":{}}}",
            self.mass,self.minprob,self.events)}else{"null".to_owned()};
        format!("{{\"name\":{},\"correct\":{},\"cross_entropy\":{},\"brier_sum\":{},\"macro_recall_present_classes\":{},\"prediction_counts\":{:?},\"confusion\":{:?},\"new_forward\":{},\"physical\":{}}}",
            quoted(name),self.correct,self.ce/N as f64,self.brier/N as f64,recall,self.pred,self.confusion,forward,physical)
    }
}
fn parameter_mapping()->[usize;166] {
    let mut map=std::array::from_fn(|j|j);
    for i in 0..8 {
        for start in [20,44,68] {map[start+i]=start+CELL_MAP[i];}
        for c in 0..2 {map[28+2*i+c]=28+2*CELL_MAP[i]+c;}
    }
    for i in 0..4 {
        let q=FEATURE_MAP[i];
        for j in 0..4 {map[52+4*i+j]=52+4*q+j;}
        for c in 0..CLASSES {map[76+10*i+c]=76+10*q+c;map[76+10*(4+i)+c]=76+10*(4+q)+c;}
    }
    map
}
fn teacher_qualification(o:&Output,previous:&[u8],sample:usize,teacher:&[f64;166])
    ->(usize,usize,f64,f64) {
    let old_h=old_features(previous,sample,1);
    let expected=std::array::from_fn(|j|old_h[FEATURE_MAP[j]]);
    let mismatches=feature_equal(&o.features,&expected);
    let old_q=old_logits(previous,sample,1);
    let mut violations=0;let mut max_error=0.0_f64;let mut max_ratio=0.0_f64;
    for c in 0..CLASSES {
        let mut scale=teacher[156+c].abs();
        for j in 0..8 {scale+=(old_h[j]*teacher[76+10*j+c]).abs();}
        let bound=64.0*f64::EPSILON*(1.0+scale);
        let error=(o.logits[c]-old_q[c]).abs();
        violations+=usize::from(!bound.is_finite()||!error.is_finite()||error>bound);
        max_error=max_error.max(error);max_ratio=max_ratio.max(error/bound);
    }
    (mismatches,violations,max_error,max_ratio)
}
fn run(input:&Path,out:&Path,calls:&mut Calls)->Result<(),Box<dyn Error>> {
    let start=Instant::now();
    let raw=fs::read(input.join("trained_raw.hcsnq"))?;
    let old_teacher=fs::read(input.join("trained_anchored_folded.hcsnq"))?;
    let aligned=fs::read(input.join("anchor_permuted.hcsnq"))?;
    for b in [&raw,&old_teacher,&aligned] {assert_eq!(b.len(),1526);assert_eq!(&b[..8],b"HCSNQ001");}
    assert_eq!(&raw[..198],&old_teacher[..198]);assert_eq!(&old_teacher[..198],&aligned[..198]);
    let map=parameter_mapping();let mut sorted=map;sorted.sort();assert_eq!(sorted,std::array::from_fn(|j|j));
    for j in 0..166 {assert_eq!(&aligned[198+8*j..206+8*j],&old_teacher[198+8*map[j]..206+8*map[j]]);}
    for (a,b) in [GROUPS[0],GROUPS[6]] {assert_eq!(&aligned[198+8*a..198+8*b],&old_teacher[198+8*a..198+8*b]);}
    let teacher:[f64;166]=std::array::from_fn(|j|f64le(&old_teacher,198+8*j));
    assert!(teacher.iter().all(|x|x.is_finite()));
    let mut models=Vec::with_capacity(ARMS);
    let mut composition=String::from("{\"schema\":\"hcsn.aligned-ten.byte-composition.v1\",\"header_bytes\":198,\"parameters\":166,\"arms\":[");
    for (arm,mask) in MASKS.iter().copied().enumerate() {
        let mut b=raw.clone();
        for (g,(first,end)) in GROUPS.iter().copied().enumerate() {
            let origin=if mask&(1<<g)!=0 {&aligned}else{&raw};
            b[198+8*first..198+8*end].copy_from_slice(&origin[198+8*first..198+8*end]);
        }
        if arm==0 {assert_eq!(b,aligned);}
        calls.decoded+=1;let model=Model::decode(&b)?;
        calls.encoded+=1;assert_eq!(model.encode(),b);
        write_new(&out.join(format!("{}.hcsnq",NAMES[arm])),&b)?;
        composition.push_str(&format!("{{\"name\":{},\"aligned_anchor_mask\":{}}}{}",quoted(NAMES[arm]),mask,if arm+1==ARMS {""}else{","}));
        models.push(model);
    }
    composition.push_str("]}\n");write_new(&out.join("MODEL_COMPOSITION.json"),composition.as_bytes())?;
    let data=fs::read(input.join("development_inputs.bin"))?;
    assert_eq!(data.len(),20+N*8*5*4+N);assert_eq!(&data[..8],b"HCSNI01\0");
    assert_eq!((u32be(&data,8),u32be(&data,12),u32be(&data,16)),(N,8,10));
    let labels=&data[20+N*8*5*4..];assert!(labels.iter().all(|x|usize::from(*x)<CLASSES));
    let previous=fs::read(input.join("PRIOR_GROUP16_FEATURES_LOGITS.private.bin"))?;
    assert_eq!(previous.len(),24+N+N*16*18*8);assert_eq!(&previous[..8],b"HCSNG01\0");
    assert_eq!((u32be(&previous,8),u32be(&previous,12),u32be(&previous,16),u32be(&previous,20)),(N,16,8,10));
    assert_eq!(&previous[24..24+N],labels);
    let mut label_counts=[0;CLASSES];
    let mut cached=vec![Stats::new();CACHED];let mut cached_preds=vec![[0;CACHED];N];
    for (i,y) in labels.iter().copied().enumerate() {
        label_counts[usize::from(y)]+=1;
        for (j,arm) in OLD_ARMS.iter().copied().enumerate() {
            let q=old_logits(&previous,i,arm);assert!(q.iter().all(|x|x.is_finite()));
            cached_preds[i][j]=cached[j].score(&q,usize::from(y));calls.cached_rows+=1;
        }
        let h=old_features(&previous,i,1);assert!(h.iter().all(|x|x.is_finite()));
    }
    for j in 0..CACHED {assert_eq!(cached[j].correct,OLD_CORRECT[j]);assert!(cached[j].valid());}
    let mut stats=vec![Stats::new();ARMS];let mut predictions=vec![[0;ARMS];N];
    let mut teacher_saved=Vec::with_capacity(N);
    let mut output=open_rows(&out.join("ALIGNED_TEACHER_FEATURES_LOGITS.private.bin"),b"HCSNA01\0",1,labels)?;
    let mut mismatches=0;let mut violations=0;let mut argmax_changes=0;
    let mut max_error=0.0_f64;let mut max_ratio=0.0_f64;
    for (i,y) in labels.iter().copied().enumerate() {
        calls.attempted+=1;let o=models[0].forward(&inputs(&data,i),TraceMode::Omit)?;calls.returned+=1;
        if !finite(&o) {return Err("nonfinite aligned teacher output".into());}
        emit_row(&mut output,&o.features,&o.logits)?;
        predictions[i][0]=stats[0].score(&o.logits,usize::from(y));stats[0].physical(&o);
        let (m,v,e,r)=teacher_qualification(&o,&previous,i,&teacher);
        mismatches+=m;violations+=v;max_error=max_error.max(e);max_ratio=max_ratio.max(r);
        argmax_changes+=usize::from(predictions[i][0]!=cached_preds[i][1]);
        teacher_saved.push((o.features,o.logits));calls.teacher_rows+=1;
    }
    output.flush()?;output.get_ref().sync_all()?;
    calls.teacher_passed=mismatches==0&&violations==0&&argmax_changes==0
        &&stats[0].correct==1357&&stats[0].mass<1e-11&&stats[0].minprob>=-2e-14&&stats[0].valid();
    let qual=format!("{{\"passed\":{},\"rows\":{},\"new_forwards\":{},\"feature_map\":{:?},\"feature_words_checked\":{},\"feature_word_mismatches\":{},\"logit_bound_multiplier\":64,\"logits_checked\":{},\"logit_bound_violations\":{},\"maximum_logit_error\":{},\"maximum_bound_ratio\":{},\"argmax_changes\":{},\"cached_full_cell_states_available\":false,\"scope\":\"actual feature word mapping plus fixed logit tolerance; full-state equivariance is a source induction, not replay of unavailable cached states\"}}\n",
        calls.teacher_passed,calls.teacher_rows,calls.returned,FEATURE_MAP,N*8,mismatches,N*10,violations,max_error,max_ratio,argmax_changes);
    write_new(&out.join("TEACHER_QUALIFICATION.json"),qual.as_bytes())?;
    if !calls.teacher_passed {return Err("aligned teacher gate failed; zero hybrid forwards, no tolerance relaxation".into());}
    let mut hybrid_output=open_rows(&out.join("TEN_HYBRID_FEATURES_LOGITS.private.bin"),b"HCSNA01\0",10,labels)?;
    let mut head_only_checks=0;let mut head_only_mismatches=0;
    for (i,y) in labels.iter().copied().enumerate() {
        let x=inputs(&data,i);
        for arm in 1..ARMS {
            calls.attempted+=1;let o=models[arm].forward(&x,TraceMode::Omit)?;calls.returned+=1;
            if !finite(&o) {return Err("nonfinite hybrid output".into());}
            emit_row(&mut hybrid_output,&o.features,&o.logits)?;
            predictions[i][arm]=stats[arm].score(&o.logits,usize::from(y));stats[arm].physical(&o);
            if arm==5 {head_only_checks+=8;head_only_mismatches+=feature_equal(&o.features,&old_features(&previous,i,0));}
            if arm==10 {head_only_checks+=8;head_only_mismatches+=feature_equal(&o.features,&teacher_saved[i].0);}
        }
        calls.hybrid_rows+=1;
        if matches!(i+1,100|500|1000|N) {println!("hybrid_rows={}",i+1);}
    }
    hybrid_output.flush()?;hybrid_output.get_ref().sync_all()?;
    let mut pair_wins=[[0_usize;3];ARMS];let mut pair_losses=[[0_usize;3];ARMS];let mut pair_changes=[[0_usize;3];ARMS];
    for i in 0..N {
        let y=usize::from(labels[i]);
        for arm in 0..ARMS {
            let counterpart=if arm==0 {1}else{arm+1};
            for (slot,j) in [0,1,counterpart].iter().copied().enumerate() {
                let a=predictions[i][arm];let b=cached_preds[i][j];
                pair_wins[arm][slot]+=usize::from(a==y&&b!=y);
                pair_losses[arm][slot]+=usize::from(a!=y&&b==y);
                pair_changes[arm][slot]+=usize::from(a!=b);
            }
        }
    }
    let passed=calls.teacher_passed&&calls.attempted==N*ARMS&&calls.returned==N*ARMS
        &&calls.teacher_rows==N&&calls.hybrid_rows==N&&calls.cached_rows==N*CACHED
        &&head_only_checks==N*16&&head_only_mismatches==0
        &&stats.iter().all(|s|s.valid()&&s.mass<1e-11&&s.minprob>=-2e-14);
    let mut report=BufWriter::new(File::options().write(true).create_new(true).open(out.join("RESULT.json"))?);
    writeln!(report,"{{\"schema\":\"hcsn.aligned-ten.attribution.v1\",\"qualified\":{},\"samples\":{},\"new_arms\":{},\"new_hybrid_candidates\":10,\"forward_calls\":{},\"law_steps\":{},\"cell_updates\":{},\"cached_score_rows\":{},\"cached_model_forwards\":0,\"training_steps\":0,\"optimizer_calls\":0,\"RNG_calls\":0,\"gauge_search_calls\":0,\"official_test_reads\":0,\"official_test_candidate_list_changed\":false,\"new_holdout\":false,\"quality_admission\":false,\"label_counts\":{:?},\"teacher_feature_word_checks\":{},\"teacher_logit_checks\":{},\"head_only_feature_word_checks\":{},\"head_only_feature_word_mismatches\":{},\"comparison_pair_rows\":{},\"pair_columns\":[\"raw\",\"original_anchor\",\"same_unpermuted_intervention\"],\"pair_wins\":{:?},\"pair_losses\":{:?},\"pair_prediction_changes\":{:?},\"cached_results\":[",
        passed,N,ARMS,N*ARMS,N*ARMS*TICKS,N*ARMS*TICKS*8,N*CACHED,label_counts,N*8,N*10,head_only_checks,head_only_mismatches,N*ARMS*3,pair_wins,pair_losses,pair_changes)?;
    for j in 0..CACHED {writeln!(report,"{}{}",cached[j].json(OLD_NAMES[j],&label_counts,false),if j+1==CACHED {""}else{","})?;}
    writeln!(report,"],\"results\":[")?;
    for j in 0..ARMS {writeln!(report,"{}{}",stats[j].json(NAMES[j],&label_counts,true),if j+1==ARMS {""}else{","})?;}
    writeln!(report,"],\"group_endpoint_contrasts\":[")?;
    for g in 0..5 {
        let add=&stats[1+g];let leave=&stats[6+g];
        let a=add.correct as i64-cached[0].correct as i64;let l=stats[0].correct as i64-leave.correct as i64;
        let ac=(cached[0].ce-add.ce)/N as f64;let lc=(leave.ce-stats[0].ce)/N as f64;
        writeln!(report,"{{\"group\":{},\"original_group_index\":{},\"add_one_delta_correct\":{},\"leave_one_cost_correct\":{},\"context_gap_correct\":{},\"add_one_ce_reduction\":{},\"leave_one_ce_increase\":{},\"context_gap_ce\":{}}}{}",
            quoted(GROUP_NAMES[g]),SELECTED[g],a,l,l-a,ac,lc,lc-ac,if g==4 {""}else{","})?;
    }
    writeln!(report,"],\"model_decode_calls\":{},\"model_encode_calls\":{},\"main_wall_seconds\":{}}}",calls.decoded,calls.encoded,start.elapsed().as_secs_f64())?;
    report.flush()?;report.get_ref().sync_all()?;
    if !passed {return Err("complete fixed aligned diagnostic gate failed; all outputs retained".into());}Ok(())
}
fn main()->Result<(),Box<dyn Error>> {
    let args:Vec<String>=std::env::args().collect();
    if args.len()!=3 {return Err("input directory and fresh output directory required".into());}
    let out=Path::new(&args[2]);fs::create_dir(out)?;
    let mut calls=Calls::default();let start=Instant::now();
    let value=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||run(Path::new(&args[1]),out,&mut calls)));
    let error=match value {Ok(Ok(()))=>None,Ok(Err(e))=>Some(e.to_string()),Err(_)=>Some("panic; retain prefix and do not retry".to_owned())};
    let terminal=format!("{{\"status\":{},\"error\":{},\"decode_attempts\":{},\"encode_calls\":{},\"forward_attempted\":{},\"forward_returned\":{},\"teacher_rows\":{},\"teacher_gate_passed\":{},\"hybrid_rows\":{},\"cached_score_rows\":{},\"law_steps_completed_forward_lower_bound\":{},\"law_steps_attempted_forward_upper_bound\":{},\"partial_forward_step_count_observed\":false,\"training_steps\":0,\"RNG_calls\":0,\"official_test_reads\":0,\"wall_seconds\":{}}}\n",
        quoted(if error.is_none(){"COMPLETE"}else{"FAILED"}),error.as_ref().map_or("null".to_owned(),|s|quoted(s)),
        calls.decoded,calls.encoded,calls.attempted,calls.returned,calls.teacher_rows,calls.teacher_passed,calls.hybrid_rows,
        calls.cached_rows,calls.returned*TICKS,calls.attempted*TICKS,start.elapsed().as_secs_f64());
    write_new(&out.join("WORKER_TERMINAL.json"),terminal.as_bytes())?;
    if let Some(e)=error {return Err(e.into());}Ok(())
}

