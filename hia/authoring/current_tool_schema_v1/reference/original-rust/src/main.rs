// Original predicates are compiled unchanged in mcp/hia_contract.rs.
use serde_json::{json,Value};
use std::io::{self,BufRead};
mod utils { pub mod truncation { pub const MAX_RESULT_BYTES:usize=8*1024*1024; } }
mod mcp {
    mod hia_contract;
    pub fn observe(q:&serde_json::Value)->serde_json::Value {
        use serde_json::json;
        let tool=q["tool"].as_str().unwrap_or("");
        let direction=q["direction"].as_str().unwrap_or("");
        let raw=q["json"].as_str().unwrap_or("");
        let value:serde_json::Value=match serde_json::from_str(raw) {
            Ok(v)=>v,Err(e)=>return json!({"phase":"deserialize","accepted":false,"error":e.to_string()})
        };
        let outcome=if direction=="input"{hia_contract::validate_input(tool,&value)}
            else if direction=="output"{hia_contract::validate_output(tool,&value)}
            else {return json!({"phase":"adapter","accepted":false,"error":"unknown direction"})};
        match outcome {
            Ok(())=>json!({"phase":"schema","accepted":true,"canonical":serde_json::to_string(&value).unwrap()}),
            Err(e)=>json!({"phase":"schema","accepted":false,"error":format!("{e:#}"),"canonical":serde_json::to_string(&value).unwrap()})
        }
    }
}
fn main(){
    for line in io::stdin().lock().lines(){
        let line=line.expect("input read");
        let q:Value=serde_json::from_str(&line).expect("harness request JSON");
        let r=mcp::observe(&q);
        println!("{}",json!({"label":q["label"],"result":r}));
    }
}
