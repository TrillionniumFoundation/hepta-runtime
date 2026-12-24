// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
//! Dedicated, operator-selected local Rust rmcp transport for the #1446 Worker.
//! No ordinary Runtime tool registration, default, installed release or execution.
mod durable;
use base64::{Engine,engine::general_purpose::STANDARD};
use std::{borrow::Cow, collections::{BTreeMap, HashSet}, io, path::{Path,PathBuf}, process::Stdio, sync::{Arc,atomic::{AtomicBool,Ordering}}, time::Duration};
use anyhow::{Context, Result, ensure};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt,
    model::{CallToolRequestParams,CallToolResponse,CallToolResult,ClientJsonRpcMessage,ContentBlock,
    Implementation,InitializeRequestParams,InitializeResult,ListToolsResult,PaginatedRequestParams,ProtocolVersion,
    ServerCapabilities,ServerJsonRpcMessage,Tool},
    service::RequestContext, transport::Transport};
use serde::{Deserialize, Deserializer, de::{self, MapAccess, SeqAccess, Visitor}};
use serde_json::{Value,Map,json};
use sha2::{Digest,Sha256};
use tokio::{io::{AsyncBufReadExt,AsyncReadExt,AsyncWriteExt,BufReader,Stdin,Stdout},sync::{Mutex,Notify},process::Command};

const PROFILE:&str="hepta.hia.experimental.agent.constant-divide-rust-mcp-durable-stdio.v1";
const WORKER_PROFILE:&str="hepta.hia.experimental.agent.x86_64-constant-divide-object.v1";
const WORKER_SHA:&str="5a55af8e91a0ff7736303dd7822b509e1cffae38356f9486ad5c3257aac01dd3";
const CATALOG_SHA:&str="6f405d833a52f97d80b5ac75f58051b71e5d38bd15c9e8e5979596bbafe97a3d";
const BACKEND_SHA:&str="ea98b2ac2bf2c7219a479a38a4dc8dced07de688a833fc9aa7f2e8abfb25565b";
const NAMES:[&str;3]=["hia_constant_plan_describe","hia_constant_plan_emit","hia_constant_plan_verify"];
const MAX_FRAME:usize=1048576;
const MAX_OUT:usize=65536;
const MAX_CHILD:usize=1048576;
const MAX_IDS:usize=256;

// JSON decoded strictly before rmcp deserialization: serde_json's usual Value
// map accepts duplicate names; that is unsafe for an exact supplied plan.
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D:Deserializer<'de>>(d:D)->std::result::Result<Self,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value=Strict;
            fn expecting(&self,f:&mut std::fmt::Formatter)->std::fmt::Result{write!(f,"bounded exact JSON")}
            fn visit_bool<E:de::Error>(self,v:bool)->std::result::Result<Strict,E>{Ok(Strict(json!(v)))}
            fn visit_i64<E:de::Error>(self,v:i64)->std::result::Result<Strict,E>{Ok(Strict(json!(v)))}
            fn visit_u64<E:de::Error>(self,v:u64)->std::result::Result<Strict,E>{Ok(Strict(json!(v)))}
            fn visit_f64<E:de::Error>(self,_:f64)->std::result::Result<Strict,E>{Err(E::custom("noninteger number"))}
            fn visit_str<E:de::Error>(self,v:&str)->std::result::Result<Strict,E>{Ok(Strict(json!(v)))}
            fn visit_unit<E:de::Error>(self)->std::result::Result<Strict,E>{Ok(Strict(Value::Null))}
            fn visit_none<E:de::Error>(self)->std::result::Result<Strict,E>{Ok(Strict(Value::Null))}
            fn visit_seq<A:SeqAccess<'de>>(self,mut a:A)->std::result::Result<Strict,A::Error>{
                let mut v=Vec::new();while let Some(Strict(x))=a.next_element()?{v.push(x);}Ok(Strict(Value::Array(v)))
            }
            fn visit_map<A:MapAccess<'de>>(self,mut a:A)->std::result::Result<Strict,A::Error>{
                let mut m=Map::new();while let Some((k,Strict(v)))=a.next_entry::<String,Strict>()? {
                    if m.insert(k,v).is_some(){return Err(de::Error::custom("duplicate JSON member"))}
                }Ok(Strict(Value::Object(m)))
            }
        }
        d.deserialize_any(V)
    }
}
fn strict(raw:&[u8])->Result<Value>{Ok(serde_json::from_slice::<Strict>(raw)?.0)}
fn sha(raw:&[u8])->String{Sha256::digest(raw).iter().map(|b|format!("{b:02x}")).collect()}
fn file(path:&Path,limit:u64)->Result<Vec<u8>>{
    ensure!(path.is_absolute()&&path.canonicalize()?==path,"ordinary absolute input file required");
    let meta=path.metadata()?;ensure!(meta.is_file()&&meta.len()<=limit,"bounded regular file required");
    let raw=std::fs::read(path)?;ensure!(raw.len() as u64<=limit,"file extent changed");Ok(raw)
}
fn closed(v:&Value,required:&[&str],optional:&[&str])->bool{
    v.as_object().is_some_and(|m|required.iter().all(|k|m.contains_key(*k))&&m.keys().all(|k|required.contains(&k.as_str())||optional.contains(&k.as_str())))
}
fn exact_pin(v:&Value)->bool{
    v["profile"]==WORKER_PROFILE&&v["worker_sha256"]==WORKER_SHA&&v["catalog_sha256"]==CATALOG_SHA&&v["backend_sha256"]==BACKEND_SHA
}

struct ChildGroup(Option<u32>);
impl Drop for ChildGroup{
    fn drop(&mut self){if let Some(pid)=self.0{unsafe{libc::kill(-(pid as i32),libc::SIGKILL);}}}
}
async fn child(cmd:&[String],raw:&[u8],max:usize)->Result<Value>{
    ensure!(raw.len()<=MAX_FRAME,"child request bound");
    let mut p=Command::new(&cmd[0]);p.args(&cmd[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).process_group(0);
    let mut proc=p.spawn()?;let mut group=ChildGroup(proc.id());
    let mut stdin=proc.stdin.take().context("stdin")?;
    let mut stdout=proc.stdout.take().context("stdout")?.take((max+2) as u64);
    let mut stderr=proc.stderr.take().context("stderr")?.take(8193);
    let mut out=Vec::new();let mut err=Vec::new();
    let (status,_,_,_)=tokio::time::timeout(Duration::from_secs(40),async {
        tokio::try_join!(proc.wait(),async{stdin.write_all(raw).await?;stdin.shutdown().await?;drop(stdin);Ok(())},
            stdout.read_to_end(&mut out),stderr.read_to_end(&mut err))
    }).await??;
    // All pipes closed and the parent has been reaped. No PID-group
    // signal after reap, avoiding a reused identifier. Timeout/cancellation
    // before reap uses the owned child-group drop guard.
    group.0=None;
    ensure!(status.success()&&err.is_empty()&&out.len()<=max+1&&out.last()==Some(&b'\n')&&out.iter().filter(|x|**x==b'\n').count()==1,"bounded selected Worker failed");
    let value=strict(&out[..out.len()-1])?;Ok(value)
}

// Full output-schema validation by the same pinned jsonschema version used
// by #1454, in an isolated bounded subprocess. The schema itself is from the
// exact catalog, not a caller-supplied schema or executable.
const VALIDATE:&str=r#"import importlib.metadata as m,json,sys,jsonschema
assert sys.flags.isolated and sys.dont_write_bytecode and __debug__ and m.version('jsonschema')=='4.26.0'
x=json.load(sys.stdin);jsonschema.Draft202012Validator(x['schema']).validate(x['value']);print('true')"#;
#[derive(Clone)]
struct Owner{
    python:String,worker:PathBuf,catalog_path:PathBuf,catalog:Value,manifest:Value,
    command:Vec<String>,tools:Vec<Tool>,lock:Arc<Mutex<()>>,
    durable_catalog:Value,durable_sha:String,store:Arc<durable::Store>,
}
impl Owner{
    async fn open(args:&BTreeMap<String,String>)->Result<Self>{
        let py=PathBuf::from(&args["python"]);
        ensure!(py.is_absolute()&&py.canonicalize()?==py&&py.is_file(),"explicit Python executable");
        let worker=PathBuf::from(&args["worker"]);let catalog_path=PathBuf::from(&args["catalog"]);
        ensure!(sha(&file(&worker,MAX_CHILD as u64)?)==WORKER_SHA,"Worker pin");
        let cat_bytes=file(&catalog_path,MAX_CHILD as u64)?;ensure!(sha(&cat_bytes)==CATALOG_SHA,"catalog pin");
        let catalog=strict(&cat_bytes)?;
        ensure!(catalog["profile"]==WORKER_PROFILE,"catalog profile");
        let entries=catalog["tools"].as_array().context("catalog")?;
        ensure!(entries.iter().map(|x|x["name"].as_str()).eq(NAMES.iter().map(|x|Some(*x))),"exact catalog roster");
        let original_tools=entries.iter().map(|v|serde_json::from_value::<Tool>(v.clone())).collect::<std::result::Result<Vec<_>,_>>()?;
        for (tool,value) in original_tools.iter().zip(entries){ensure!(serde_json::to_value(tool)?==*value,"typed catalog differs");}
        let (durable_catalog,durable_sha)=durable::catalog(&catalog)?;
        let new_entries=durable_catalog["tools"].as_array().context("durable catalog")?;
        let tools=new_entries.iter().map(|v|serde_json::from_value::<Tool>(v.clone())).collect::<std::result::Result<Vec<_>,_>>()?;
        for (tool,value) in tools.iter().zip(new_entries){ensure!(serde_json::to_value(tool)?==*value,"typed durable catalog differs");}
        let python=args["python"].clone();
        let mut command=vec![python.clone(),"-I".into(),"-B".into(),args["worker"].clone(),"--profile".into(),WORKER_PROFILE.into()];
        for k in ["source-root","solver-root","scratch-root"]{command.push(format!("--{k}"));command.push(args[k].clone());}
        let state=PathBuf::from(&args["state-root"]);let scratch=PathBuf::from(&args["scratch-root"]);let source=PathBuf::from(&args["source-root"]);
        ensure!(state!=scratch&&state!=source&&!state.starts_with(&source)&&!source.starts_with(&state)&&!scratch.starts_with(&state)&&!state.starts_with(&scratch),"separate private durable state root required");
        let profile=json!({"profile":PROFILE,"sidecar_sha256":args["expected-sidecar-sha256"],"worker_sha256":WORKER_SHA,"worker_catalog_sha256":CATALOG_SHA,
            "backend_sha256":BACKEND_SHA,"durable_catalog_sha256":durable_sha,"python":python,"worker":args["worker"],"catalog":args["catalog"],
            "source_root":args["source-root"],"solver_root":args["solver-root"],"scratch_root":args["scratch-root"]});
        ensure!(["initialize","serve"].contains(&args["store-mode"].as_str()),"explicit local store mode");
        let original_store=if args["store-mode"]=="serve"{
            Some(durable::Store::open(state.clone(),&args["store-id"],profile.clone(),"serve",&args["expected-store-sha256"])?)
        }else{None};
        let mut probe=command.clone();probe.push("--installation-manifest".into());
        let manifest=child(&probe,b"",MAX_CHILD).await?;
        ensure!(exact_pin(&manifest)&&manifest["catalog"]==catalog&&manifest["authority"].as_object().is_some_and(|a|a.values().all(|x|x==false)),"live worker manifest pin");
        command.push("--request-json-stdin".into());
        for (key,pin) in [("worker",WORKER_SHA),("catalog",CATALOG_SHA),("backend",BACKEND_SHA)]{
            command.push(format!("--expected-{key}-sha256"));command.push(pin.into());
        }
        let store=Arc::new(match original_store{
            Some(store)=>store,
            None=>durable::Store::open(state,&args["store-id"],profile,&args["store-mode"],&args["expected-store-sha256"])?,
        });
        Ok(Self{python,worker,catalog_path,catalog,manifest,command,tools,lock:Arc::new(Mutex::new(())),durable_catalog,durable_sha,store})
    }
    async fn validate_worker(&self,name:&str,value:&Value)->Result<()>{
        let i=NAMES.iter().position(|x|*x==name).context("unknown tool")?;
        ensure!(exact_pin(value)&&value["tool"]==name&&value["schema"]=="hepta.hia.experimental.agent.constant-divide-tool-result.v1"&&value["authority"]==self.manifest["authority"],"Worker result pin");
        let validation=json!({"schema":self.catalog["tools"][i]["outputSchema"],"value":value});
        ensure!(child(&[self.python.clone(),"-I".into(),"-B".into(),"-c".into(),VALIDATE.into()],&serde_json::to_vec(&validation)?,16).await?==true,"exact result validation");
        ensure!(value["status"]=="rejected"||value["status"]=="completed","Worker status");Ok(())
    }
    async fn worker_call(&self,name:&str,args:Map<String,Value>)->Result<Value>{
        ensure!(sha(&file(&self.worker,MAX_CHILD as u64)?)==WORKER_SHA&&sha(&file(&self.catalog_path,MAX_CHILD as u64)?)==CATALOG_SHA,"selected source changed");
        let req=json!({"schema":"hepta.hia.experimental.agent.constant-divide-tool-request.v1","tool":name,"arguments":args});
        let value=child(&self.command,&serde_json::to_vec(&req)?,MAX_CHILD).await?;
        self.validate_worker(name,&value).await?;Ok(value)
    }
    fn old_arguments(&self,args:&Value)->Result<Map<String,Value>>{
        let mut old=args.as_object().context("closed arguments")?.clone();
        ensure!(old.remove("request_key").is_some()&&old.insert("catalog_sha256".into(),json!(CATALOG_SHA)).is_some(),"explicit durable arguments required");
        Ok(old)
    }
    async fn proof_bytes(&self,name:&str,original:&Value,value:&Value,replay:bool)->Result<()>{
        let r=&value["result"];
        if r.is_null(){
            ensure!(value["status"]=="rejected","missing proof result");
            if replay&&name.ends_with("_verify"){
                let checked=self.worker_call("hia_constant_plan_verify",self.old_arguments(original)?).await?;
                ensure!(checked==*value,"retained verifier refusal differs");
            }
            return Ok(())
        }
        let proof=decode(r,"proof_json_base64")?;
        ensure!(sha(&proof)==r["proof_sha256"],"retained proof hash differs");
        let proof_value=strict(&proof)?;
        let source=original["core_asm"].as_str().context("original Core source missing")?;
        ensure!(source.is_ascii()&&sha(source.as_bytes())==r["source_sha256"]&&
            proof_value["artifact_sha256"]==r["artifact_sha256"]&&proof_value["object_binding"]["object_sha256"]==r["artifact_sha256"]&&
            proof_value["core_sha256"]==r["core_sha256"]&&proof_value["profile"]==r["proof_profile"]&&proof_value["ok"]==r["ok"]&&
            proof_value["obligations"]==r["obligations"],"retained proof/source/object identity differs");
        ensure!(proof_value["divisor"].as_u64().map(|n|n.to_string()).as_deref()==r["divisor_decimal"].as_str()&&
            proof_value["decoded_magic"].as_u64().map(|n|n.to_string()).as_deref()==r["decoded_magic_decimal"].as_str()&&
            proof_value["decoded_shift"]==r["decoded_shift"]&&
            proof_value["decoded_variant"].as_str().unwrap_or("mulhi_shift")==r["decoded_variant"].as_str().unwrap_or(""),
            "retained decoded proof projection differs");
        let object=if name.ends_with("_emit"){
            let plan=decode(r,"exact_machine_plan_json_base64")?;
            let original_plan=original_plan_bytes(&original["machine_plan"])?;
            ensure!(plan==original_plan&&sha(&plan)==r["machine_plan_sha256"]&&
                original["machine_plan"]["schema"]==r["plan_schema"]&&original["machine_plan"]["core_sha256"]==r["core_sha256"]&&
                original["machine_plan"]["divisor"]==r["divisor_decimal"]&&original["machine_plan"]["magic"]==r["decoded_magic_decimal"]&&
                original["machine_plan"]["shift"]==r["decoded_shift"]&&
                original["machine_plan"]["variant"].as_str().unwrap_or("mulhi_shift")==r["decoded_variant"].as_str().unwrap_or(""),
                "retained canonical plan or decoded plan binding differs");
            decode(r,"object_base64")?
        }else{decode(original,"object_base64")?};
        ensure!(sha(&object)==r["artifact_sha256"]&&json!(object.len())==r["artifact_bytes"],"retained object digest differs");
        if replay{
            // Observation of retained exact bytes is not re-emission. The
            // independent original checker runs again on those bytes.
            let mut verify=self.old_arguments(original)?;
            if name.ends_with("_emit"){verify.remove("machine_plan");verify.insert("plan_schema".into(),r["plan_schema"].clone());verify.insert("object_base64".into(),json!(STANDARD.encode(&object)));}
            let checked=self.worker_call("hia_constant_plan_verify",verify).await?;
            ensure!(checked["result"]["proof_sha256"]==r["proof_sha256"]&&checked["result"]["proof_json_base64"]==r["proof_json_base64"]&&checked["result"]["artifact_sha256"]==r["artifact_sha256"],
                "independent current retained-object proof differs");
            if name.ends_with("_emit"){
                ensure!(checked["status"]=="completed"&&checked["result"]["ok"]==true,"retained object proof not admitted");
                for field in ["ok","target","plan_schema","proof_profile","source_sha256","core_sha256","canonical_core_bytes","artifact_sha256","artifact_bytes","proof_sha256","proof_json_base64",
                    "divisor_decimal","decoded_magic_decimal","decoded_shift","decoded_variant","obligations","execution_authorized","production_activated","linker_used","adopted"]{
                    ensure!(checked["result"][field]==r[field],"fresh supplied-byte proof projection differs");
                }
            }
            else{ensure!(checked==*value,"retained verification observation differs")}
        }
        Ok(())
    }
    async fn selected_call(&self,name:&str,args:Map<String,Value>)->Result<CallToolResult>{
        let _guard=self.lock.lock().await;
        let i=NAMES.iter().position(|x|*x==name).context("unknown tool")?;
        let value=if name.ends_with("_describe"){
            ensure!(args.is_empty(),"closed describe arguments");
            json!({"schema":"hepta.hia.experimental.constant-plan-local-description.v1","profile":PROFILE,"catalog_sha256":self.durable_sha,
                "worker_catalog_sha256":CATALOG_SHA,"worker_sha256":WORKER_SHA,"backend_sha256":BACKEND_SHA,"store_sha256":self.store.marker_sha,
                "production_activated":false,"execution_authorized":false})
        }else{
            let original=Value::Object(args);ensure!(original["catalog_sha256"]==self.durable_sha,"explicit durable catalog identity");
            let binding=durable::Binding::new(name,original.clone(),&self.store,&self.durable_sha)?;
            let lane=self.store.acquire(binding.key())?;
            let (terminal,digest,replayed)=match lane.binding()?{
                Some((existing,owner_sha))=>{
                    ensure!(existing==binding,"original HIA key is already bound to a different request");
                    let (terminal,digest)=lane.terminal(&binding,&owner_sha)?.context("original binding is incomplete; no replacement launch")?;
                    self.validate_worker(name,&terminal["worker_result"]).await?;
                    self.proof_bytes(name,binding.args(),&terminal["worker_result"],true).await?;
                    self.store.verify()?;let (again,again_sha)=lane.terminal(&binding,&owner_sha)?.context("retained terminal disappeared")?;
                    ensure!(again==terminal&&again_sha==digest,"retained terminal changed during proof observation");
                    (terminal,digest,true)
                }
                None=>{
                    // Durable admission must be written and synced before any Worker request.
                    lane.assert_unbound(&binding)?;let owner_sha=lane.publish_binding(&binding)?;
                    let value=self.worker_call(name,self.old_arguments(binding.args())?).await?;
                    self.proof_bytes(name,binding.args(),&value,false).await?;
                    self.store.verify()?;
                    let (terminal,digest)=lane.publish_terminal(&binding,&owner_sha,value)?;
                    self.store.verify()?;
                    (terminal,digest,false)
                }
            };
            durable::response(&binding,&terminal,&digest,replayed)
        };
        let validation=json!({"schema":self.durable_catalog["tools"][i]["outputSchema"],"value":value});
        ensure!(child(&[self.python.clone(),"-I".into(),"-B".into(),"-c".into(),VALIDATE.into()],&serde_json::to_vec(&validation)?,16).await?==true,"durable result schema differs");
        let rejected=value["worker_result"]["status"]=="rejected";
        let mut result=CallToolResult::success(vec![ContentBlock::text("Selected durable local result; exact retained Worker proof and bytes are in structuredContent.")]);
        result.structured_content=Some(value);result.is_error=Some(rejected);result.result_type=None;
        Ok(result)
    }
}
fn original_plan_bytes(value:&Value)->Result<Vec<u8>>{
    let mut plan=value.as_object().context("original exact machine plan is not an object")?.clone();
    ensure!(plan.remove("transport")==Some(json!("hepta.hia.experimental.explicit-plan-exact-wire.v1")),"original exact decimal wire marker differs");
    for (key,min) in [("divisor",2u64),("magic",1u64)]{
        if let Some(field)=plan.get_mut(key){
            let text=field.as_str().context("original decimal plan value missing")?;
            let n=text.parse::<u64>()?;
            ensure!(n>=min&&n.to_string()==text,"noncanonical original unsigned decimal");
            *field=json!(n);
        }else{ensure!(key=="magic","original divisor missing");}
    }
    durable::canonical(&Value::Object(plan))
}
fn decode(value:&Value,key:&str)->Result<Vec<u8>>{
    let text=value[key].as_str().context("retained byte field missing")?;
    ensure!(!text.is_empty()&&text.len()<=MAX_CHILD,"bounded retained base64");
    let bytes=STANDARD.decode(text)?;ensure!(STANDARD.encode(&bytes)==text,"noncanonical retained base64");Ok(bytes)
}
impl ServerHandler for Owner{
    fn supported_protocol_versions(&self)->Cow<'static,[ProtocolVersion]>{
        Cow::Borrowed(&[ProtocolVersion::V_2025_11_25])
    }
    fn get_info(&self)->InitializeResult{
        // Deserialize exact narrow capability object (non-exhaustive SDK type).
        let caps:ServerCapabilities=serde_json::from_value(json!({"tools":{"listChanged":false}})).unwrap();
        InitializeResult::new(caps).with_protocol_version(ProtocolVersion::V_2025_11_25)
            .with_server_info(Implementation::new(PROFILE,"1.0.0"))
            .with_instructions("Separate durable object-only local owner; no ordinary installation, execution or adoption.")
    }
    async fn initialize(&self,request:InitializeRequestParams,ctx:RequestContext<RoleServer>)->std::result::Result<InitializeResult,ErrorData>{
        // Only exact selected version proceeds (transport also rejects invalid input).
        if request.protocol_version!=ProtocolVersion::V_2025_11_25{return Err(ErrorData::invalid_params("Unsupported selected protocol version",None));}
        ctx.peer.set_peer_info(request);Ok(self.get_info())
    }
    async fn list_tools(&self,_:Option<PaginatedRequestParams>,_:RequestContext<RoleServer>)->std::result::Result<ListToolsResult,ErrorData>{
        let value=json!({"tools":self.tools});
        serde_json::from_value(value).map_err(|_|ErrorData::internal_error("Selected catalog refused",None))
    }
    async fn call_tool(&self,r:CallToolRequestParams,_:RequestContext<RoleServer>)->std::result::Result<CallToolResponse,ErrorData>{
        if !NAMES.contains(&r.name.as_ref())||r.meta.is_some()||r.input_responses.is_some()||r.request_state.is_some()||r.arguments.is_none(){
            return Err(ErrorData::invalid_params("Closed selected call refused",None));
        }
        let result=self.selected_call(&r.name,r.arguments.unwrap()).await.map_err(|e|{
            let message=e.to_string();
            if message=="original HIA key is already bound to a different request"{ErrorData::invalid_params("Original HIA key conflict; retain original request",None)}
            else if message=="original binding is incomplete; no replacement launch"{ErrorData::internal_error("Original binding incomplete; no replacement launch",None)}
            else{ErrorData::internal_error("Selected durable owner or Worker refused; no replacement launch",None)}
        })?;
        Ok(result.into())
    }
}

#[derive(Default)]
struct Gate {inflight:Option<Value>}
struct Wire{
    input:BufReader<Stdin>,output:Arc<Mutex<Stdout>>,buf:Vec<u8>,
    gate:Arc<Mutex<Gate>>,wake:Arc<Notify>,ids:HashSet<String>,state:u8,closed:bool,fatal_frame:Arc<AtomicBool>,
}
fn ioerr(m:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,m)}
fn encoded(v:&Value)->io::Result<Vec<u8>>{
    let mut bytes=serde_json::to_vec(v)?;if bytes.len()>=MAX_OUT{return Err(ioerr("64 KiB response bound"))}bytes.push(b'\n');Ok(bytes)
}
async fn write_wire(stdout:&Arc<Mutex<Stdout>>,v:&Value)->io::Result<()>{
    let bytes=encoded(v)?;let mut w=stdout.lock().await;w.write_all(&bytes).await?;w.flush().await
}
fn error_value(id:Value,code:i32,msg:&str)->Value{json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":msg}})}
fn valid_id(v:&Value)->bool{
    v.as_str().is_some_and(|s|!s.is_empty()&&s.len()<=128&&s.is_ascii())||v.as_i64().is_some_and(|i|(-9007199254740991..=9007199254740991).contains(&i))
}
impl Wire{
    fn new(fatal_frame:Arc<AtomicBool>)->Self{Self{input:BufReader::new(tokio::io::stdin()),output:Arc::new(Mutex::new(tokio::io::stdout())),buf:Vec::new(),
        gate:Arc::new(Mutex::new(Gate::default())),wake:Arc::new(Notify::new()),ids:HashSet::new(),state:0,closed:false,fatal_frame}}
    async fn frame(&mut self)->io::Result<Option<Vec<u8>>>{
        loop{
            let data=self.input.fill_buf().await?;
            if data.is_empty(){return if self.buf.is_empty(){Ok(None)}else{Err(ioerr("unterminated frame"))}}
            let newline=data.iter().position(|b|*b==b'\n');let n=newline.map_or(data.len(),|i|i+1);
            if self.buf.len()+n>MAX_FRAME{return Err(ioerr("oversized frame"))}
            self.buf.extend_from_slice(&data[..n]);self.input.consume(n);
            if newline.is_some(){return Ok(Some(std::mem::take(&mut self.buf)))}
        }
    }
    async fn refuse(&mut self,id:Value,code:i32,msg:&str)->bool{
        write_wire(&self.output,&error_value(id,code,msg)).await.is_ok()
    }
}
impl Transport<RoleServer> for Wire{
    type Error=io::Error;
    fn send(&mut self,item:ServerJsonRpcMessage)->impl Future<Output=io::Result<()>>+Send+'static{
        let output=self.output.clone();let gate=self.gate.clone();let wake=self.wake.clone();
        async move{
            let v=serde_json::to_value(item)?;
            let result=match encoded(&v){
                Ok(_)=>write_wire(&output,&v).await,
                Err(_)=>write_wire(&output,&error_value(v["id"].clone(),-32603,"Selected response exceeds 64 KiB wire bound")).await,
            };
            let mut g=gate.lock().await;if g.inflight.as_ref()==v.get("id"){g.inflight=None;wake.notify_one();}
            result
        }
    }
    async fn receive(&mut self)->Option<ClientJsonRpcMessage>{
        loop{
            if self.closed{return None}
            // Serialize request/response pairs. No concurrent effect or hidden
            // replay; buffered bytes survive receive-future cancellation.
            let wake=self.wake.clone();let notified=wake.notified();
            if self.gate.lock().await.inflight.is_some(){notified.await;continue}
            let raw=match self.frame().await{Ok(Some(x))=>x,Ok(None)=>return None,Err(_)=>{
                self.closed=true;self.fatal_frame.store(true,Ordering::SeqCst);self.refuse(Value::Null,-32700,"Oversized or unterminated local frame").await;return None
            }};
            let v=match strict(&raw){Ok(x)=>x,Err(_)=>{if !self.refuse(Value::Null,-32700,"Invalid or duplicate exact JSON").await{return None}continue}};
            let id=if valid_id(&v["id"]){v["id"].clone()}else{Value::Null};
            if !closed(&v,&["jsonrpc","method"],&["id","params"])||v["jsonrpc"]!="2.0"||!v["method"].is_string(){
                if !self.refuse(id,-32600,"Invalid JSON-RPC request").await{return None}continue
            }
            let method=v["method"].as_str().unwrap();let empty=json!({});let params=v.get("params").unwrap_or(&empty);
            if v.get("id").is_none(){
                if method=="notifications/initialized"&&self.state==1&&params==&empty{
                    self.state=2;if let Ok(msg)=serde_json::from_value(v){return Some(msg)}
                }continue
            }
            if id.is_null()||self.ids.len()>=MAX_IDS||!self.ids.insert(serde_json::to_string(&id).unwrap()){
                if !self.refuse(id,-32600,"Invalid, duplicate or exhausted request id").await{return None}continue
            }
            let mut refusal=None;
            if method=="initialize"{
                if self.state!=0||!closed(params,&["protocolVersion","capabilities","clientInfo"],&["_meta"])||params["protocolVersion"]!="2025-11-25"||
                    !params["capabilities"].is_object()||!closed(&params["clientInfo"],&["name","version"],&["title","websiteUrl","icons","description"])||
                    !["name","version"].iter().all(|k|params["clientInfo"][*k].as_str().is_some_and(|s|s.len()<=256)){
                    refusal=Some((-32602,"Only explicit selected initialization accepted"));
                }
            }else if self.state!=2{refusal=Some((-32600,"Initialization handshake required"));}
            else{match method{
                "ping"|"tools/list"=>if params!=&empty{refusal=Some((-32602,"Closed parameters or unselected pagination"))},
                "tools/call"=>if !closed(params,&["name","arguments"],&[])||!params["name"].as_str().is_some_and(|s|NAMES.contains(&s))||!params["arguments"].is_object(){
                    refusal=Some((-32602,"Closed selected call refused"))
                },
                _=>refusal=Some((-32601,"Method unavailable in dedicated object-only profile")),
            }}
            if let Some((code,msg))=refusal{if !self.refuse(id,code,msg).await{return None}continue}
            let init=method=="initialize";let typed=match serde_json::from_value::<ClientJsonRpcMessage>(v){Ok(x)=>x,Err(_)=>{
                if !self.refuse(id,-32602,"Invalid typed selected request").await{return None}continue
            }};
            if init{self.state=1;}
            self.gate.lock().await.inflight=Some(id);return Some(typed)
        }
    }
    async fn close(&mut self)->io::Result<()>{self.closed=true;self.output.lock().await.flush().await}
}

fn args()->Result<BTreeMap<String,String>>{
    let words=std::env::args().skip(1).collect::<Vec<_>>();
    let keys=["profile","python","worker","catalog","source-root","solver-root","scratch-root","expected-sidecar-sha256","expected-worker-sha256","expected-catalog-sha256","expected-backend-sha256","state-root","store-id","store-mode","expected-store-sha256"];
    ensure!(words.len()==keys.len()*2,"explicit local profile options required");
    let mut m=BTreeMap::new();for pair in words.chunks_exact(2){
        let k=pair[0].strip_prefix("--").context("option")?;ensure!(keys.contains(&k)&&m.insert(k.to_string(),pair[1].clone()).is_none(),"closed explicit options");
    }
    ensure!(m["profile"]==PROFILE&&m["expected-worker-sha256"]==WORKER_SHA&&m["expected-catalog-sha256"]==CATALOG_SHA&&m["expected-backend-sha256"]==BACKEND_SHA,
        "explicit profile and Worker pins");
    ensure!(!std::env::vars_os().any(|(k,_)|k.to_str().is_some_and(|k|k.starts_with("HEPTA_HIA_")||k.starts_with("HIA_"))),"ambient owner refused");
    ensure!(sha(&file(&std::env::current_exe()?.canonicalize()?,100*1024*1024)?)==m["expected-sidecar-sha256"],"exact executable pin");
    Ok(m)
}
#[tokio::main(flavor="current_thread")]
async fn main(){
    let result=async{
        let args=args()?;let owner=Owner::open(&args).await?;
        if args["store-mode"]=="initialize"{
            println!("{}",json!({"store_sha256":owner.store.marker_sha,"catalog_sha256":owner.durable_sha}));return Ok(());
        }
        let fatal=Arc::new(AtomicBool::new(false));
        let server=owner.serve(Wire::new(fatal.clone())).await?;
        let _=server.waiting().await?;
        ensure!(!fatal.load(Ordering::SeqCst),"fatal local frame");
        Ok::<_,anyhow::Error>(())
    }.await;
    if result.is_err(){eprintln!("Selected Rust auxiliary MCP startup or transport refused");std::process::exit(2);}
}
