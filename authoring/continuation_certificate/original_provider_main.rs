// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Observer only: the complete unchanged source prefix owns every decision.
use std::io::{self,BufRead};
use serde_json::Value;
mod original;
fn main() {
    let runtime=tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    for line in io::stdin().lock().lines() {
        let input:Value=serde_json::from_str(&line.unwrap()).unwrap();
        let output=if input["mode"].as_str().unwrap()=="public_busy_handler" { runtime.block_on(original::oracle_public_busy_handler(input["text"].as_str().unwrap(),input["modern"].as_bool().unwrap_or(false))) } else if input["mode"].as_str().unwrap()=="public_handler" { runtime.block_on(original::oracle_public_handler(input["text"].as_str().unwrap(),input["modern"].as_bool().unwrap_or(false))) } else if input["mode"].as_str().unwrap()=="public_params" { original::oracle_public_params(input["text"].as_str().unwrap()) } else if input["mode"].as_str().unwrap()=="trace" { original::oracle_write_trace(input["text"].as_str().unwrap()) } else { original::oracle_view(input["text"].as_str().unwrap(),input["mode"].as_str().unwrap()) };
        println!("{}",serde_json::to_string(&output).unwrap());
    }
}
