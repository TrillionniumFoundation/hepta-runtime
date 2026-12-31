// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Fixture adapters for the unchanged production transition body below.
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

#[derive(Debug)]
struct Error(u64);
type Result<T> = std::result::Result<T, Error>;
macro_rules! bail { ($message:literal) => { return Err(Error(1)) }; }
macro_rules! anyhow { ($message:literal) => { Error(4) }; }
enum OriginalRecordConflict { Identity, Terminal }
impl From<OriginalRecordConflict> for Error {
    fn from(value: OriginalRecordConflict) -> Self {
        Error(match value { OriginalRecordConflict::Identity => 2, OriginalRecordConflict::Terminal => 3 })
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum DurableState { Unknown, Completed, Failed }
#[derive(Clone, PartialEq, Eq)]
struct Record { request_id: String, owner: String, tool_name: String,
    state: DurableState, accepted_unix_ms: u128, elapsed_ms: Option<u64> }
#[derive(Clone)]
struct Entry { record: Record, stamp: [u64; 10] }
fn word(raw: &[u8], at: usize) -> u64 { u64::from_le_bytes(raw[at..at+8].try_into().unwrap()) }
fn hexadecimal(raw: &[u8]) -> String { raw.iter().map(|value| format!("{value:02x}")).collect() }
fn id(value: &str) -> Result<[u8; 32]> {
    let mut out = [0u8;32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index*2..index*2+2],16).unwrap();
    }
    Ok(out)
}
fn valid_tool(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}
/* ORIGINAL_KEY_FUNCTIONS */
mod codec {
    use super::*;
    pub(super) fn decode(raw: &[u8]) -> Result<Entry> {
        let size = word(raw, 64) as usize;
        let mut stamp = [0; 10];
        for (index, value) in stamp.iter_mut().enumerate() { *value = word(raw,176+index*8); }
        Ok(Entry { record: Record {
            request_id: hexadecimal(&raw[..32]), owner: hexadecimal(&raw[32..64]),
            tool_name: std::str::from_utf8(&raw[72..72+size]).unwrap().to_string(),
            state: match word(raw,136) {0=>DurableState::Unknown,1=>DurableState::Completed,2=>DurableState::Failed,_=>panic!("state")},
            accepted_unix_ms: u128::from(word(raw,144)) | (u128::from(word(raw,152))<<64),
            elapsed_ms: (word(raw,160) != 0).then(||word(raw,168)) }, stamp })
    }
}
struct Row<'a>(&'a [u8]);
impl Row<'_> { fn value(&self) -> &[u8] { self.0 } }
struct Rows<'a>(Option<&'a [u8]>);
impl Rows<'_> { fn get(&self,_key:&[u8]) -> Result<Option<Row<'_>>> { Ok(self.0.map(Row)) } }
#[derive(Default)]
struct PendingView { entries:BTreeMap<[u8;32],Entry>, delta:BTreeMap<Vec<u8>,i64> }
impl PendingView {
/* ORIGINAL_CHANGED_COUNT */
}
fn reply(status:u64,action:u64,delta:[i64;4],value:u64)->[u8;64] {
    let mut output=[0;64]; output[..8].copy_from_slice(b"HAPDR001");
    for (index,word) in [status,action,delta[0] as u64,delta[1] as u64,delta[2] as u64,delta[3] as u64,value].iter().enumerate() {
        output[8+index*8..16+index*8].copy_from_slice(&word.to_le_bytes());
    }
    output
}
fn transition(raw:&[u8]) -> Result<[u8;64]> {
    let old_present=word(raw,16) != 0;
    let entry=codec::decode(&raw[64..320])?;
    let old=if old_present {Some(codec::decode(&raw[320..576])?)} else {None};
    let rows=Rows(old_present.then(||&raw[320..576]));
    let key:[u8;32]=raw[32..64].try_into().unwrap();
    let pending=BTreeMap::from([(key,entry.clone())]);
    let mut view=PendingView::default();
    for (key, entry) in &pending {
/* ORIGINAL_TRANSITION */
    }
    let action=if view.entries.is_empty() {
        let old=old.as_ref().unwrap();
        if old.record==entry.record && old.stamp==entry.stamp {0} else {1}
    } else if old_present {3} else {2};
    let owner=id(&entry.record.owner)?;
    let mut delta=[0;4];
    for (state, value) in delta[..3].iter_mut().enumerate() {
        let mut key=owner.to_vec();key.extend_from_slice(&[b's',state as u8]);
        *value=*view.delta.get(&key).unwrap_or(&0);
    }
    delta[3]=*view.delta.get(&tool_key(&entry.record)?).unwrap_or(&0);
    Ok(reply(0,action,delta,0))
}
fn execute(raw:&[u8])->[u8;64] {
    let result=if &raw[..8]==b"HAPC0001" {
        PendingView::changed_count(word(raw,16),word(raw,24) as i64).map(|value|reply(0,4,[0;4],value))
    } else { transition(raw) };
    result.unwrap_or_else(|error|reply(error.0,0,[0;4],0))
}
fn main() {
    let mut input=Vec::new();io::stdin().read_to_end(&mut input).unwrap();
    let mut output=io::stdout().lock();let mut at=0;
    while at<input.len() {
        let size=u32::from_le_bytes(input[at..at+4].try_into().unwrap()) as usize;at+=4;
        output.write_all(&execute(&input[at..at+size])).unwrap();at+=size;
    }
    output.flush().unwrap();
}
