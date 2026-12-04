
fn main() {
    use std::io::{self, BufRead};
    use std::os::unix::process::ExitStatusExt;
    for line in io::stdin().lock().lines() {
        let input: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let params: HostSignalParams = serde_json::from_value(input["params"].clone()).unwrap();
        let remote_bytes: Vec<u8> = match input.get("remote_bytes") {
            Some(value) => serde_json::from_value(value.clone()).unwrap(),
            None => input["remote_text"].as_str().unwrap_or("null").as_bytes().to_vec(),
        };
        let remote_value: Value = serde_json::from_slice(&remote_bytes).unwrap_or(Value::Null);
        let canonical = serde_json::to_string(&json!({"params":input["params"],"remote":remote_value})).unwrap();
        let observed: Result<String> = match validate_signal(&params) {
            Err(error) => Err(error),
            Ok(number) => {
                if input["operation"].as_u64().unwrap_or(0) == 1 {
                    Ok(String::new())
                } else {
                    let remote: Result<std::process::Output> = if input["transport_ok"].as_bool().unwrap_or(true) {
                        Ok(std::process::Output {
                            status: std::process::ExitStatus::from_raw(if input["exit_success"].as_bool().unwrap_or(true) { 0 } else { 256 }),
                            stdout: remote_bytes,
                            stderr: b"retained opaque stderr; never used as acknowledgement".to_vec(),
                        })
                    } else {
                        Err(anyhow::anyhow!("fixed original transport failure observer"))
                    };
                    retain_signal_outcome(&params, number, remote).map(|value| {
                        let audit: Result<()> = if input["audit_ok"].as_bool().unwrap_or(true) {
                            Ok(())
                        } else {
                            Err(anyhow::anyhow!("fixed original completion audit failure observer"))
                        };
                        serde_json::to_string_pretty(&retain_signal_after_audit(value, audit)).unwrap()
                    })
                }
            }
        };
        let output = match observed {
            Ok(text) => json!({"canonical":canonical,"status":0,"text":text}),
            Err(error) => json!({"canonical":canonical,"status":1,"text":error.to_string()}),
        };
        println!("{}", serde_json::to_string(&output).unwrap());
    }
}
