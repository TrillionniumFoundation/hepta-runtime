// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit offline provider probe. No server, native job owner, or transport.

use super::*;
use rmcp::model::CallToolRequestParams;
use std::io::Read;

/// The paired test driver runs this libtest by exact name with captured pipes.
/// Nothing in this test launches an executable or registers runtime state.
#[test]
#[ignore = "stdin supplied by the offline HIA provider driver"]
fn offline_provider_frame() {
	let mut body = Vec::new();
	let limit = 8 * MAX_WORKER_BYTES;
	std::io::stdin()
		.lock()
		.take((limit + 1) as u64)
		.read_to_end(&mut body)
		.unwrap();
	assert!(body.len() <= limit);
	let frame: Value = serde_json::from_slice(&body).unwrap();
	let config: RuntimeConfig = serde_json::from_value(frame["config"].clone()).unwrap();
	let typed: CallToolRequestParams = serde_json::from_value(frame["call"].clone()).unwrap();
	let tool = typed.name.as_ref();
	assert!(hia_contract::TOOLS.contains(&tool));
	let args = serde_json::to_value(&typed).unwrap()["arguments"].clone();
	assert_eq!(args, frame["call"]["arguments"]);
	let workspace = Path::new(frame["workspace"].as_str().unwrap());
	let prepared = prepare_request(&config, tool, args.clone(), workspace).unwrap();
	prepared.validate_frozen(tool, &args).unwrap();
	let output = match frame["op"].as_str().unwrap() {
		"prepare" => json!({"params": prepared.params}),
		"observe" => {
			let raw = frame["report"].as_str().unwrap().as_bytes();
			assert_eq!(frame["exit_code"], 0);
			assert_eq!(
				frame["params"],
				serde_json::to_value(&prepared.params).unwrap()
			);
			let response = validate_report(&prepared, raw, 0).unwrap();
			assert!(validate_report(&prepared, raw, 1).is_err());
			assert!(validate_report(&prepared, &raw[..raw.len() / 2], 0).is_err());
			let report: Value = serde_json::from_slice(raw).unwrap();
			let mut changed = report.clone();
			changed["complete"] = json!(false);
			assert!(validate_report(&prepared, &canonical(&changed).unwrap(), 0).is_err());
			let fields = [
				"request_sha256",
				"profile_sha256",
				"worker_sha256",
				"backend_sha256",
				"catalog_sha256",
			];
			for field in fields {
				let mut changed = report.clone();
				let old = changed[field].as_str().unwrap();
				let first = if old.starts_with('0') { '1' } else { '0' };
				changed[field] = json!(format!("{first}{}", &old[1..]));
				assert!(validate_report(&prepared, &canonical(&changed).unwrap(), 0).is_err());
			}
			let wire = hia_contract::wire(response).unwrap();
			json!({"wire": wire, "refused_controls": fields.len() + 3})
		}
		_ => panic!("unknown offline provider operation"),
	};
	println!(
		"\nHIA_OFFLINE_PROVIDER_FRAME {}",
		serde_json::to_string(&output).unwrap()
	);
}
