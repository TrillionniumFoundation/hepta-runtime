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

//! Fixed byte readers, accounting, and comparisons for the anchor intervention.
use crate::hcsn_qvi::{Model, Output, State, TraceMode};
use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;
pub fn need(ok: bool, reason: &str) -> Result<()> { if ok { Ok(()) } else { Err(reason.into()) } }
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f=OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?; f.sync_all()?; Ok(())
}
pub fn quoted(s: &str) -> String {
    let mut out=String::from("\"");
    for c in s.chars() { match c {
        '"'=>out.push_str("\\\""), '\\'=>out.push_str("\\\\"),
        '\n'=>out.push_str("\\n"), '\r'=>out.push_str("\\r"), '\t'=>out.push_str("\\t"),
        c if c<' '=>out.push_str(&format!("\\u{:04x}",c as u32)), c=>out.push(c)
    }} out.push('"'); out
}
pub fn be32(data: &[u8], offset: usize) -> usize { u32::from_be_bytes([data[offset],data[offset+1],data[offset+2],data[offset+3]]) as usize }
pub fn le32(data: &[u8], offset: usize) -> f64 { f32::from_le_bytes([data[offset],data[offset+1],data[offset+2],data[offset+3]]) as f64 }
pub fn le64(data: &[u8], offset: usize) -> f64 { f64::from_le_bytes([data[offset],data[offset+1],data[offset+2],data[offset+3],data[offset+4],data[offset+5],data[offset+6],data[offset+7]]) }
pub fn argmax(x: &[f64; 10]) -> usize { let mut k=0;for i in 1..10 {if x[i]>x[k] {k=i;}}k }

#[derive(Default)]
pub struct Calls {
    pub decoded:usize,pub encoded:usize,pub initial:usize,pub initial_words:u64,
    pub attempted:usize,pub returned:usize,pub canonical:usize,pub dev:usize,pub rows:usize,
    pub canonical_dynamics_words:u64,pub feature_words:usize,pub cross_logit_checks:usize,
}
pub struct Journal { file:File,sequence:u64 }
impl Journal {
    pub fn new(path:&Path)->Result<Self> {
        let mut file=OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(b"HCACJ01\0")?;file.write_all(&24_u32.to_be_bytes())?;file.write_all(&0_u32.to_be_bytes())?;
        file.sync_all()?;Ok(Self{file,sequence:0})
    }
    pub fn event(&mut self,kind:u64,phase:u64,row:usize,arm:usize)->Result<()> {
        self.sequence+=1;
        for word in [self.sequence,kind,(phase<<48)|((row as u64)<<16)|arm as u64] {self.file.write_all(&word.to_le_bytes())?;}
        Ok(())
    }
    pub fn sync(&mut self)->Result<()> {self.file.sync_all()?;Ok(())}
}
pub fn call(model:&Model,input:&[[f64;5]],phase:u64,row:usize,arm:usize,calls:&mut Calls,journal:&mut Journal)->Result<Output> {
    journal.event(1,phase,row,arm)?;calls.attempted+=1;
    let mode=if phase==0 {TraceMode::Retain}else{TraceMode::Omit};
    let result=model.forward(input,mode)?;
    calls.returned+=1;if phase==0 {calls.canonical+=1;}else{calls.dev+=1;}
    journal.event(2,phase,row,arm)?;
    need(result.logits.iter().chain(result.features.iter()).chain(result.event_count.iter()).all(|x|x.is_finite())
        &&result.maximum_mass_error.is_finite()&&result.maximum_mass_error<1e-11
        &&result.minimum_probability.is_finite()&&result.minimum_probability>=-2e-14,"original mass/finite probability gate")?;
    Ok(result)
}
pub fn load_model(bytes:&[u8],calls:&mut Calls)->Result<Model> {
    calls.decoded+=1;let model=Model::decode(bytes)?;calls.encoded+=1;
    need(model.encode()==bytes,"actual model decode/encode identity")?;Ok(model)
}
fn word(a:f64,b:f64,count:&mut u64)->Result<()> {*count+=1;need(a.is_finite()&&b.is_finite()&&a.to_bits()==b.to_bits(),"exact dynamics word")}
pub fn same_state(a:&State,b:&State,count:&mut u64)->Result<()> {
    for i in 0..8 {
        word(a.boundary[i],b.boundary[i],count)?;word(a.escape[i],b.escape[i],count)?;
        for j in 0..40 {word(a.active[i][j],b.active[i][j],count)?;}
        for j in 0..8 {word(a.age[i][j],b.age[i][j],count)?;}
    }Ok(())
}
pub fn same_dynamics(a:&Output,b:&Output,count:&mut u64)->Result<()> {
    need(a.trace.len()==80&&b.trace.len()==80,"complete canonical traces")?;let before=*count;
    for (x,y) in a.trace.iter().zip(&b.trace) {
        same_state(&x.state,&y.state,count)?;
        for i in 0..8 {
            for j in 0..2 {word(x.observations[i][j],y.observations[i][j],count)?;}
            for (v,w) in [(x.drive[i],y.drive[i]),(x.target[i],y.target[i]),(x.velocity[i],y.velocity[i]),(x.events[i],y.events[i])] {word(v,w,count)?;}
        }
    }
    same_state(&a.state,&b.state,count)?;
    for i in 0..8 {word(a.features[i],b.features[i],count)?;word(a.event_count[i],b.event_count[i],count)?;}
    word(a.maximum_mass_error,b.maximum_mass_error,count)?;word(a.minimum_probability,b.minimum_probability,count)?;
    need(*count-before==36258,"canonical dynamics word accounting")
}

#[derive(Clone)]
pub struct Stats {pub correct:usize,pub rows:usize,ce:f64,brier:f64,predictions:[usize;10],confusion:[[usize;10];10]}
impl Stats {
    pub fn new()->Self {Self{correct:0,rows:0,ce:0.0,brier:0.0,predictions:[0;10],confusion:[[0;10];10]}}
    pub fn add(&mut self,logits:&[f64;10],label:usize)->Result<usize> {
        need(label<10&&logits.iter().all(|x|x.is_finite()),"finite logits and original label")?;
        let k=argmax(logits);self.rows+=1;self.correct+=usize::from(k==label);self.predictions[k]+=1;self.confusion[label][k]+=1;
        let maximum=logits[k];let exp=logits.map(|x|(x-maximum).exp());let z:f64=exp.iter().sum();
        self.ce+=maximum-logits[label]+z.ln();
        for (j,x) in exp.iter().enumerate() {self.brier+=(x/z-if j==label{1.0}else{0.0}).powi(2);}
        need(self.ce.is_finite()&&self.brier.is_finite(),"finite metrics")?;Ok(k)
    }
    pub fn json(&self,name:&str,cached:bool,counts:&[usize;10])->String {
        let present=counts.iter().filter(|x|**x>0).count();
        let recall=(0..10).filter(|i|counts[*i]>0).map(|i|self.confusion[i][i] as f64/counts[i] as f64).sum::<f64>()/present as f64;
        format!("{{\"name\":{},\"cached_original_forward\":{},\"rows\":{},\"correct\":{},\"accuracy\":{},\"cross_entropy\":{},\"brier\":{},\"macro_recall_present_classes\":{},\"prediction_counts\":{:?},\"confusion\":{:?}}}",
            quoted(name),cached,self.rows,self.correct,self.correct as f64/self.rows as f64,self.ce/self.rows as f64,self.brier/self.rows as f64,recall,self.predictions,self.confusion)
    }
}
