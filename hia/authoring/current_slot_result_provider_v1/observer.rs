// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
// Qualification-only appendage. The complete production module precedes this
// text unchanged. It never dispatches a job or supplies a replacement report.
pub fn current_slot_provider_observer(config_path: &Path, workdir: &Path) -> Result<()> {
	use std::io::{BufRead, Write};
	#[derive(Deserialize)]
	#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
	enum Command {
		Prepare { label: String, tool: String, arguments: Value },
		Validate { label: String, stdout: String, exit_code: i32 },
		Exit,
	}
	let config = RuntimeConfig::load(config_path)?;
	let mut requests: BTreeMap<String, (PreparedRequest, String, Value)> = BTreeMap::new();
	let stdin = std::io::stdin();
	let mut input = stdin.lock();
	let stdout = std::io::stdout();
	let mut output = stdout.lock();
	loop {
		let mut raw = Vec::new();
		loop {
			let available = input.fill_buf()?;
			if available.is_empty() { break; }
			let count = available.iter().position(|byte| *byte == b'\n').map_or(available.len(), |index| index + 1);
			if raw.len() + count > MAX_WORKER_BYTES * 2 + 262144 { bail!("bounded qualification input exceeded"); }
			raw.extend_from_slice(&available[..count]);
			input.consume(count);
			if raw.last() == Some(&b'\n') { break; }
		}
		if raw.is_empty() { break; }
		if raw.last() != Some(&b'\n') { bail!("incomplete qualification input"); }
		let command: Command = serde_json::from_slice(&raw)?;
		if matches!(command, Command::Exit) { break; }
		let result = (|| -> Result<Value> {
			match command {
				Command::Prepare { label, tool, arguments } => {
					if !valid_name(&label) || requests.contains_key(&label) { bail!("fresh bound observer label required"); }
					let prepared = prepare_request(&config, &tool, arguments.clone(), workdir)?;
					prepared.validate_frozen(&tool, &arguments)?;
					let response = json!({"params": prepared.params, "worker_request": prepared.worker});
					requests.insert(label, (prepared, tool, arguments));
					Ok(response)
				}
				Command::Validate { label, stdout, exit_code } => {
					let (prepared, tool, original) = requests.get(&label).context("unknown original observer request")?;
					prepared.validate_frozen(tool, original)?;
					let response = validate_report_with_contract(ContractView::current(), prepared, stdout.as_bytes(), exit_code)?;
					let wire = hia_contract::wire(response)?;
					Ok(json!({"wire_json": serde_json::to_string(&wire)?}))
				}
				Command::Exit => unreachable!(),
			}
		})();
		let response = match result {
			Ok(value) => json!({"ok": true, "result": value}),
			Err(error) => json!({"ok": false, "error": format!("{error:#}")}),
		};
		serde_json::to_writer(&mut output, &response)?;
		output.write_all(b"\n")?;
		output.flush()?;
	}
	Ok(())
}
