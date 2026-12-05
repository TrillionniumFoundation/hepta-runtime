// Qualification-only adapter. All type declarations and SDK implementations are retained.
use rmcp::handler::server::tool::{parse_json_object,IntoCallToolResult};
fn sdk_result(result:Result<String,String>,modern:bool)->serde_json::Value{
 match result.into_call_tool_result(){
  Ok(rmcp::model::CallToolResponse::Complete(result))=>{
   let mut result=rmcp::model::ServerResult::CallToolResult(result);
   if modern{result.fill_missing_cache_hints()}else{result.strip_result_type_for_legacy_peer()}
   serde_json::json!({"kind":0,"payload":serde_json::to_value(result).unwrap()})
  },
  Ok(_)=>panic!("Result<String,String> returned non-complete response"),
  Err(error)=>serde_json::json!({"kind":1,"payload":serde_json::to_value(error).unwrap()})
 }
}
fn typed_public<T:serde::de::DeserializeOwned+serde::Serialize>(object:serde_json::Map<String,serde_json::Value>)->serde_json::Value{
 match parse_json_object::<T>(object){
  Ok(params)=>serde_json::json!({"typed_ok":true,"typed_value":serde_json::to_value(params).unwrap()}),
  Err(error)=>serde_json::json!({"kind":1,"payload":serde_json::to_value(error).unwrap()})
 }
}
fn main(){
 use std::io::{self,BufRead};
 for line in io::stdin().lock().lines(){
  let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();
  let modern=input["modern"].as_bool().unwrap_or(false);
  let output=match input["mode"].as_str().unwrap(){
   "result"=>{let s=input["text"].as_str().unwrap().to_owned();sdk_result(if input["ok"].as_bool().unwrap(){Ok(s)}else{Err(s)},modern)},
   "value_result"=>{let s=serde_json::to_string_pretty(&input["value"]).unwrap();sdk_result(Ok(s),modern)},
   "typed"=>match serde_json::from_str::<serde_json::Value>(input["text"].as_str().unwrap()){
    Err(e)=>serde_json::json!({"value_error":e.to_string()}),
    Ok(value)=>{
     let canonical=serde_json::to_string(&value).unwrap();
     let mut result=match value{
      serde_json::Value::Object(object)=>match input["method"].as_u64().unwrap(){
METHODS
       _=>panic!("unknown original method")
      },
      _=>serde_json::json!({"upstream_object_domain":true})
     };
     result.as_object_mut().unwrap().insert("canonical_value".to_owned(),serde_json::Value::String(canonical));result
    }
   },
   _=>panic!("unknown qualification mode")
  };
  println!("{}",serde_json::to_string(&output).unwrap());
 }
}
