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

//! Two predeclared anchor compensations, no labels used to construct weights.
#![forbid(unsafe_code)]
mod hcsn_qvi;
mod common;
use common::*;
use hcsn_qvi::{Model, Output, State};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

const N:usize=1495;
const TICKS:usize=80;
const NAMES:[&str;6]=["raw_raw","raw_teacher","teacher_raw","teacher_teacher","raw_teacher_anchorcomp","teacher_raw_anchorcomp"];

fn state_bytes(state:&State,data:&mut Vec<u8>) {
    for i in 0..8 {
        for x in [state.boundary[i],state.escape[i]] {data.extend_from_slice(&x.to_le_bytes());}
        for x in state.active[i].iter().chain(state.age[i].iter()) {data.extend_from_slice(&x.to_le_bytes());}
    }
}
fn retain_canonical(initial:&[State],outputs:&[Output],path:&Path)->Result<()> {
    let mut data=b"HCACT01\0".to_vec();
    for x in [4_u32,80,400,448,428] {data.extend_from_slice(&x.to_be_bytes());}
    for (first,output) in initial.iter().zip(outputs) {
        state_bytes(first,&mut data);
        for step in &output.trace {
            state_bytes(&step.state,&mut data);
            for i in 0..8 {
                for x in [step.observations[i][0],step.observations[i][1],step.drive[i],step.target[i],step.velocity[i],step.events[i]] {data.extend_from_slice(&x.to_le_bytes());}
            }
        }
        state_bytes(&output.state,&mut data);
        for x in output.features.iter().chain(output.logits.iter()).chain(output.event_count.iter()) {data.extend_from_slice(&x.to_le_bytes());}
        for x in [output.maximum_mass_error,output.minimum_probability] {data.extend_from_slice(&x.to_le_bytes());}
    }
    need(data.len()==1_173_404,"canonical full-trace byte accounting")?;write_new(path,&data)
}

fn evaluate(input:&Path,out:&Path,calls:&mut Calls)->Result<()> {
    let started=Instant::now();
    let raw=fs::read(input.join("trained_raw.hcsnq"))?;
    let teacher=fs::read(input.join("trained_anchored_folded.hcsnq"))?;
    need(raw.len()==1526&&teacher.len()==1526&&raw[..198]==teacher[..198],"original model headers")?;
    let mut models=vec![load_model(&raw,calls)?,load_model(&teacher,calls)?];
    let a=fs::read(input.join("ANCHOR_INPUT_F32.private.bin"))?;
    need(a.len()==176&&&a[..8]==b"HCSNA01\0"&&be32(&a,8)==8&&be32(&a,12)==10,"original anchor format")?;
    for point in 0..8 {need(a[16+20*point..32+20*point]==[0_u8;16],"anchor spatial/difference positive zeros")?;}
    let anchor:Vec<[f64;5]>=(0..TICKS).map(|t|std::array::from_fn(|c|le32(&a,16+4*((t/10)*5+c)))).collect();
    let mut journal=Journal::new(&out.join("CALL_JOURNAL.private.bin"))?;
    let mut canonical=vec![call(&models[0],&anchor,0,0,0,calls,&mut journal)?,call(&models[1],&anchor,0,0,1,calls,&mut journal)?];
    let mut offset_changes=[[0.0;10];2];
    for (which,(receiver,donor)) in [(0_usize,1_usize),(1,0)].iter().copied().enumerate() {
        let original=if receiver==0 {&raw}else{&teacher};
        let donor_bytes=if donor==0 {&raw}else{&teacher};
        let p=models[donor].parameters();let mut bytes=original.clone();
        bytes[806..1446].copy_from_slice(&donor_bytes[806..1446]);
        for c in 0..10 {
            let mut value=p[156+c];
            for k in 0..8 {value+=(canonical[donor].features[k]-canonical[receiver].features[k])*p[76+10*k+c];}
            need(value.is_finite(),"finite compensated offset")?;
            offset_changes[which][c]=value-p[156+c];
            bytes[1446+8*c..1454+8*c].copy_from_slice(&value.to_le_bytes());
        }
        need(bytes[..806]==original[..806]&&bytes[806..1446]==donor_bytes[806..1446],"receiver dynamics and donor readout words")?;
        let path=out.join(format!("{}.hcsnq",NAMES[4+which]));write_new(&path,&bytes)?;
        let reloaded=fs::read(path)?;need(reloaded==bytes,"actual reloaded candidate file")?;
        models.push(load_model(&reloaded,calls)?);
    }
    // The worker has not opened any development data or labels at this point.
    let initial:Vec<State>=models.iter().map(|m|{calls.initial+=1;m.initial_state()}).collect::<std::result::Result<_,_>>()?;
    same_state(&initial[0],&initial[2],&mut calls.initial_words)?;
    same_state(&initial[1],&initial[3],&mut calls.initial_words)?;
    let mut canonical_error=0.0_f64;let mut canonical_ratio=0.0_f64;
    for (arm,receiver,donor) in [(2,0,1),(3,1,0)] {
        let actual=call(&models[arm],&anchor,0,0,arm,calls,&mut journal)?;
        same_dynamics(&canonical[receiver],&actual,&mut calls.canonical_dynamics_words)?;
        let p=models[donor].parameters();
        for c in 0..10 {
            let mut scale=1.0+p[156+c].abs();
            for k in 0..8 {let w=p[76+10*k+c];let hd=canonical[donor].features[k];let hr=canonical[receiver].features[k];scale+=(hd*w).abs()+(hr*w).abs()+((hd-hr)*w).abs();}
            let bound=128.0*f64::EPSILON*scale;let error=(actual.logits[c]-canonical[donor].logits[c]).abs();
            need(error<=bound,"canonical donor logits finite-arithmetic gate")?;
            canonical_error=canonical_error.max(error);canonical_ratio=canonical_ratio.max(error/bound);
        }
        need(argmax(&actual.logits)==argmax(&canonical[donor].logits),"canonical donor first-index prediction")?;
        canonical.push(actual);
    }
    journal.sync()?;
    retain_canonical(&initial,&canonical,&out.join("CANONICAL_FULL_TRACES.private.bin"))?;
    let info=format!("{{\"schema\":\"hcsn.anchor-compensation.canonical.v1\",\"candidates_fixed_before_dev_read\":true,\"offset_changes\":{:?},\"features\":{:?},\"logits\":{:?},\"maximum_target_logit_error\":{},\"maximum_error_over_bound\":{},\"qualification_only\":true}}\n",
        offset_changes,canonical.iter().map(|x|x.features).collect::<Vec<_>>(),canonical.iter().map(|x|x.logits).collect::<Vec<_>>(),canonical_error,canonical_ratio);
    write_new(&out.join("CANONICAL_ANCHOR.private.json"),info.as_bytes())?;

    // Fixed old development data are used only after both candidates are saved.
    let data=fs::read(input.join("development_inputs.bin"))?;
    need(data.len()==20+N*8*5*4+N&&&data[..8]==b"HCSNI01\0"&&(be32(&data,8),be32(&data,12),be32(&data,16))==(N,8,10),"original development format")?;
    let labels=&data[20+N*8*5*4..];need(labels.iter().all(|v|*v<10),"original labels")?;
    let old=fs::read(input.join("PRIOR_FOUR_ARM_FEATURES_LOGITS.private.bin"))?;
    need(old.len()==24+N+N*4*18*8&&&old[..8]==b"HCSNC01\0"&&(be32(&old,8),be32(&old,12),be32(&old,16),be32(&old,20))==(N,4,8,10)&&&old[24..24+N]==labels,"fixed original four-arm output")?;
    let mut saved=BufWriter::new(OpenOptions::new().write(true).create_new(true).open(out.join("NEW_FEATURES_LOGITS.private.bin"))?);
    saved.write_all(b"HCACF01\0")?;for x in [N,2,8,10] {saved.write_all(&(x as u32).to_be_bytes())?;}saved.write_all(labels)?;
    let mut stats=vec![Stats::new();6];let mut wins=[[0_usize;6];6];let mut changes=[[0_usize;6];6];let mut label_counts=[0_usize;10];
    let mut cross_ratio=0.0_f64;let mut identity_ratio=0.0_f64;
    let mut maximum_mass=0.0_f64;let mut minimum_probability=1.0_f64;
    for row in 0..N {
        let label=labels[row] as usize;label_counts[label]+=1;
        for point in 0..8 {need(data[20+4*((row*8+point)*5+4)..24+4*((row*8+point)*5+4)]==a[16+4*(point*5+4)..20+4*(point*5+4)],"original position words")?;}
        let x:Vec<[f64;5]>=(0..TICKS).map(|t|std::array::from_fn(|c|le32(&data,20+4*((row*8+t/10)*5+c)))).collect();
        let old_features:[[f64;8];4]=std::array::from_fn(|arm|std::array::from_fn(|k|le64(&old,24+N+8*((row*4+arm)*18+k))));
        let old_logits:[[f64;10];4]=std::array::from_fn(|arm|std::array::from_fn(|c|le64(&old,24+N+8*((row*4+arm)*18+8+c))));
        let mut predictions=[0_usize;6];
        for arm in 0..4 {predictions[arm]=stats[arm].add(&old_logits[arm],label)?;}
        for (model_index,receiver,donor,cross_old,receiver_old,donor_old) in [(2,0,1,1,0,3),(3,1,0,2,3,0)] {
            let actual=call(&models[model_index],&x,1,row,model_index,calls,&mut journal)?;
            let arm=model_index+2;predictions[arm]=stats[arm].add(&actual.logits,label)?;
            for k in 0..8 {
                calls.feature_words+=1;
                need(actual.features[k].to_bits()==old_features[receiver_old][k].to_bits(),"original receiving-body feature word")?;
                need(old_features[cross_old][k].to_bits()==old_features[receiver_old][k].to_bits(),"old cross-body consistency")?;
            }
            let p=models[donor].parameters();
            for c in 0..10 {
                let shift=offset_changes[model_index-2][c];
                let expected=old_logits[cross_old][c]+shift;
                let mut scale=1.0+old_logits[cross_old][c].abs()+shift.abs()+p[156+c].abs();
                let mut centered=0.0_f64;
                for k in 0..8 {
                    let w=p[76+10*k+c];let hr=actual.features[k];let hd=old_features[donor_old][k];
                    let ar=canonical[receiver].features[k];let ad=canonical[donor].features[k];
                    scale+=(hr*w).abs()+(hd*w).abs()+(ar*w).abs()+(ad*w).abs();
                    centered+=((hr-ar)-(hd-ad))*w;
                }
                let cross_bound=128.0*f64::EPSILON*scale;
                let cross_error=(actual.logits[c]-expected).abs();
                let identity_bound=256.0*f64::EPSILON*scale;
                let identity_error=((actual.logits[c]-old_logits[donor_old][c])-centered).abs();
                need(cross_error<=cross_bound&&identity_error<=identity_bound,"fixed cross-head shift and centered-residual finite gates")?;
                cross_ratio=cross_ratio.max(cross_error/cross_bound);identity_ratio=identity_ratio.max(identity_error/identity_bound);
                calls.cross_logit_checks+=1;
            }
            maximum_mass=maximum_mass.max(actual.maximum_mass_error);minimum_probability=minimum_probability.min(actual.minimum_probability);
            for v in actual.features.iter().chain(actual.logits.iter()) {saved.write_all(&v.to_le_bytes())?;}
        }
        for first in 0..6 {for second in 0..6 {wins[first][second]+=usize::from(predictions[first]==label&&predictions[second]!=label);changes[first][second]+=usize::from(predictions[first]!=predictions[second]);}}
        calls.rows+=1;journal.event(3,1,row,0)?;
        if matches!(row+1,100|500|1000|N) {journal.sync()?;println!("rows_complete={}",row+1);}
    }
    saved.flush()?;saved.get_ref().sync_all()?;journal.sync()?;
    need(calls.canonical==4&&calls.dev==2990&&calls.attempted==2994&&calls.returned==2994&&calls.rows==N
        &&calls.decoded==4&&calls.encoded==4&&calls.initial==4&&calls.initial_words==800
        &&calls.canonical_dynamics_words==72516&&calls.feature_words==23920&&calls.cross_logit_checks==29900
        &&stats[..4].iter().map(|x|x.correct).collect::<Vec<_>>()==[1135,295,394,1357],"complete fixed counts and cached endpoint predictions")?;
    need(fs::metadata(out.join("NEW_FEATURES_LOGITS.private.bin"))?.len()==432079
        &&fs::metadata(out.join("CALL_JOURNAL.private.bin"))?.len()==179608,"fixed binary output lengths")?;
    let results=stats.iter().enumerate().map(|(i,s)|s.json(NAMES[i],i<4,&label_counts)).collect::<Vec<_>>().join(",\n");
    let report=format!(concat!("{{\"schema\":\"hcsn.canonical-anchor-compensation.v1\",\"qualified\":true,\"new_arms\":2,\"cached_original_arms\":4,\"samples\":1495,",
        "\"forward_calls\":2994,\"canonical_forward_calls\":4,\"development_forward_calls\":2990,\"law_steps\":239520,",
        "\"training_steps\":0,\"label_fit_steps\":0,\"new_holdout\":false,\"new_candidate_models\":2,\"copied_readout_words\":160,\"assigned_offset_words\":20,",
        "\"canonical_dynamics_words\":72516,\"initial_state_words\":800,\"saved_development_feature_words\":23920,\"cross_logit_checks\":29900,",
        "\"canonical_max_error_over_bound\":{},\"cross_shift_max_error_over_bound\":{},\"centered_identity_max_error_over_bound\":{},",
        "\"maximum_mass_error\":{},\"minimum_probability\":{},\"label_counts\":{:?},\"pair_wins\":{:?},\"pair_prediction_changes\":{:?},\"results\":[{}],\"quality_admission\":false,\"main_wall_seconds\":{}}}\n"),
        canonical_ratio,cross_ratio,identity_ratio,maximum_mass,minimum_probability,label_counts,wins,changes,results,started.elapsed().as_secs_f64());
    write_new(&out.join("RESULT.json"),report.as_bytes())?;
    Ok(())
}

fn main()->Result<()> {
    let args:Vec<String>=std::env::args().collect();need(args.len()==3,"input and fresh output directories")?;
    let out=Path::new(&args[2]);fs::create_dir(out)?;let mut calls=Calls::default();let start=Instant::now();
    let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||evaluate(Path::new(&args[1]),out,&mut calls)));
    let error=match outcome {Ok(Ok(()))=>None,Ok(Err(e))=>Some(e.to_string()),Err(_)=>Some("panic; original prefix retained; no automatic retry".to_owned())};
    let terminal=format!(concat!("{{\"status\":{},\"error\":{},\"decode_attempts\":{},\"encode_calls\":{},\"explicit_initial_state_calls\":{},",
        "\"forward_attempted\":{},\"forward_returned\":{},\"canonical_completed\":{},\"development_completed\":{},\"fully_completed_rows\":{},",
        "\"completed_forward_law_steps_lower_bound\":{},\"attempted_forward_law_steps_upper_bound\":{},\"partial_forward_steps_observed\":false,",
        "\"training_steps\":0,\"RNG\":0,\"official_test_reads\":0,\"native_HIA_calls\":0,\"wall_seconds\":{}}}\n"),
        quoted(if error.is_none(){"COMPLETE"}else{"FAILED"}),error.as_ref().map_or("null".to_owned(),|s|quoted(s)),calls.decoded,calls.encoded,calls.initial,
        calls.attempted,calls.returned,calls.canonical,calls.dev,calls.rows,calls.returned*TICKS,calls.attempted*TICKS,start.elapsed().as_secs_f64());
    write_new(&out.join("WORKER_TERMINAL.json"),terminal.as_bytes())?;
    if let Some(e)=error{return Err(e.into());}Ok(())
}
