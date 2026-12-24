// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Independent exact original rmcp codec readback of actual selected durable
// sidecar raw JSON-RPC traffic. Does not publish or consume owner authority.
use base64::{Engine,engine::general_purpose::STANDARD};
use rmcp::model::{CallToolResult,ClientJsonRpcMessage,ClientRequest,InitializeResult,ServerJsonRpcMessage};
use serde_json::{Value,json};
fn main(){
    let p=std::env::args().nth(1).expect("transcript");
    let rows:Value=serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let mut init=0;let mut calls=0;let mut errors=0;
    for row in rows.as_array().unwrap(){
        let qr=STANDARD.decode(row["request_base64"].as_str().unwrap()).unwrap();
        let rr=STANDARD.decode(row["response_base64"].as_str().unwrap()).unwrap();
        let q:Value=serde_json::from_slice(&qr).unwrap();let r:Value=serde_json::from_slice(&rr).unwrap();
        let typed_q:ClientJsonRpcMessage=serde_json::from_slice(&qr).unwrap();
        let typed_r:ServerJsonRpcMessage=serde_json::from_slice(&rr).unwrap();
        let tq=serde_json::to_value(typed_q.clone()).unwrap();let tr=serde_json::to_value(typed_r).unwrap();
        assert_eq!(q["id"],tq["id"]);assert_eq!(q["id"],r["id"]);assert_eq!(r["id"],tr["id"]);
        let (req,_)=typed_q.into_request().unwrap();
        if r.get("error").is_some(){
            assert_eq!(r["error"]["code"],tr["error"]["code"]);assert_eq!(r["error"]["message"],tr["error"]["message"]);errors+=1;continue
        }
        match req{
            ClientRequest::InitializeRequest(_)=>{
                let typed:InitializeResult=serde_json::from_value(r["result"].clone()).unwrap();
                let v=serde_json::to_value(typed).unwrap();
                assert_eq!(v["protocolVersion"],r["result"]["protocolVersion"]);assert_eq!(v["serverInfo"],r["result"]["serverInfo"]);init+=1;
            }
            ClientRequest::CallToolRequest(_)=>{
                assert_eq!(tq["params"]["arguments"],q["params"]["arguments"]);
                let v:CallToolResult=serde_json::from_value(r["result"].clone()).unwrap();
                assert_eq!(v.structured_content.as_ref().unwrap(),&r["result"]["structuredContent"]);
                assert_eq!(v.is_error.unwrap(),r["result"]["isError"].as_bool().unwrap());
                assert_eq!(tr["result"]["structuredContent"],r["result"]["structuredContent"]);calls+=1;
            }
            _=>panic!("unexpected admitted selected request"),
        }
    }
    assert_eq!((init,calls,errors),(22,29,13));
    println!("{}",json!({"locked_rmcp":"3.9.0","initialize":init,"structured_calls":calls,"explicit_errors":errors,"total":init+calls+errors}));
}
