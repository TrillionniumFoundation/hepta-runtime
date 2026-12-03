use anyhow::{ensure,Result};
use hepta_weight_program_native::json;
fn main()->Result<()> {
 let args:Vec<_>=std::env::args().collect();ensure!(args.len()==3,"request and retained-report paths required");
 let input=std::fs::read(&args[1])?;let raw=std::fs::read(&args[2])?;
 ensure!(raw.len()<=hepta_weight_program_native::MAX_OUTPUT_BYTES,"complete retained report bound");
 let result=owner_strict_qualification::review(&input,&json::parse(&raw)?)?;
 println!("{}",serde_json::to_string(&result)?);Ok(())
}
