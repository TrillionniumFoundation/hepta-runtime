
fn typed_public<T:serde::de::DeserializeOwned>(object:serde_json::Map<String,serde_json::Value>)->Result<(),rmcp::ErrorData>{
    rmcp::handler::server::tool::parse_json_object::<T>(object).map(|_|())
}
fn public_observer(input:&serde_json::Value)->serde_json::Value{
    use rmcp::handler::server::tool::IntoCallToolResult;
    let value:serde_json::Value=match serde_json::from_str(input["text"].as_str().unwrap()){
        Ok(value)=>value,Err(error)=>return serde_json::json!({"value_error":error.to_string()})
    };
    let canonical=serde_json::to_string(&value).unwrap();
    let object=match value{
        serde_json::Value::Object(object)=>object,
        _=>return serde_json::json!({"canonical_value":canonical,"upstream_object_domain":true})
    };
    let parsed=match input["method"].as_u64().unwrap(){
        1=>typed_public::<HostParams>(object),
        2=>typed_public::<ServiceStatusParams>(object),
        3=>typed_public::<PrivilegedActionParams>(object),
        4=>typed_public::<HostProcessesParams>(object),
        5=>typed_public::<HostSignalParams>(object),
        _=>panic!("outside original five parameter types")
    };
    if let Err(error)=parsed{
        return serde_json::json!({"canonical_value":canonical,"kind":1,"payload":serde_json::to_value(error).unwrap()})
    }
    let text=input["fixture_text"].as_str().unwrap().to_owned();
    let result:Result<String,String>=if input["fixture_error"].as_bool().unwrap_or(false){Err(text)}else{Ok(text)};
    match result.into_call_tool_result(){
        Ok(rmcp::model::CallToolResponse::Complete(result))=>{
            let mut result=rmcp::model::ServerResult::CallToolResult(result);
            if input["modern"].as_bool().unwrap_or(false){result.fill_missing_cache_hints();}else{result.strip_result_type_for_legacy_peer();}
            serde_json::json!({"canonical_value":canonical,"kind":0,"payload":serde_json::to_value(result).unwrap(),"fixture_business":true})
        },
        Ok(_)=>panic!("ordinary String handler returned non-complete"),
        Err(error)=>serde_json::json!({"canonical_value":canonical,"kind":1,"payload":serde_json::to_value(error).unwrap()})
    }
}
fn main(){
    use std::io::{self,BufRead};
    for line in io::stdin().lock().lines(){
        let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}",serde_json::to_string(&public_observer(&input)).unwrap());
    }
}
