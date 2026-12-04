// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Observer only: executes the complete unchanged original arithmetic module.
use std::io::{self, BufRead};
use serde_json::{json, Value};
#[path = "__ORIGINAL__"]
mod exact;
fn run(q: &Value) -> anyhow::Result<Value> {
    let center = q["center"].as_array().unwrap().iter().map(|v|v.as_u64().unwrap()).collect::<Vec<_>>();
    let mut state = exact::Arithmetic::new(&center)?;
    for row in q["rows"].as_array().unwrap() {
        let h=row["hidden"].as_array().unwrap().iter().map(|v|v.as_u64().unwrap()).collect::<Vec<_>>();
        state.add(row["target"].as_u64().unwrap() as usize,
            row["competitor"].as_u64().unwrap() as usize,&h,row["multiplier"].as_u64().unwrap())?;
    }
    Ok(state.finish())
}
fn main() {
    for line in io::stdin().lock().lines() {
        let q: Value=serde_json::from_str(&line.unwrap()).unwrap();
        let result=match run(&q){Ok(v)=>json!({"ok":v}),Err(e)=>json!({"error":e.to_string()})};
        println!("{}",serde_json::to_string(&result).unwrap());
    }
}
