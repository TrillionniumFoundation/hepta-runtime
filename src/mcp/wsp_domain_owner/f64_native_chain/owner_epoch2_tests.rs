// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Epoch2 transport-profile boundary only. No host, native, model or old test replay.
use super::*;

const EPOCH2: &str = "wsp-f64-native-chain-axis1-mcp-5177-v2";

fn fixed_call() -> Result<(Call, Spec)> {
	let root = "/home/qq/wsp_f64_mcp_owner_20261215_5177_epoch2/actual_axis1_v2/native";
	let pin = "1".repeat(64);
	let request = serde_json::from_value(serde_json::json!({
		"host":"ai395", "executable":"/usr/bin/python3.14",
		"args":["-I","-B","-u",format!("{root}/worker.py"),format!("{root}/call_01.json"),pin],
		"cwd":root, "env":{"OPENBLAS_NUM_THREADS":"1","OMP_NUM_THREADS":"1","MKL_NUM_THREADS":"1"},
		"stdin":null, "timeout_seconds":12, "idempotency_key":format!("{EPOCH2}-1"),
		"nice":null, "cpu_quota_percent":100, "memory_max_bytes":268435456
	}))?;
	let spec = Spec {
		schema: "wsp-f64-single-native-call.v1".into(),
		ordinal: "1".into(),
		kind: "patch".into(),
		claim_directory: format!("{root}/claim_01"),
		python_image_sha256: "52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"
			.into(),
		worker_sha256: "2".repeat(64),
		image_path: format!("{root}/word_patch.so"),
		image_pin: Pin {
			bytes: 27632,
			sha256: packet::PATCH_SHA.into(),
		},
		input0_hex: String::new(),
		input1_hex: String::new(),
		output_bytes: "1568".into(),
		context_path: None,
	};
	Ok((
		Call {
			request,
			spec: File {
				path: PathBuf::from("/private/local-spec"),
				pin: Pin {
					bytes: 1,
					sha256: pin,
				},
			},
			context: None,
		},
		spec,
	))
}

#[test]
fn fixed_ai_epoch2_request_cannot_mix_old_runtime_or_key() -> Result<()> {
	let (call, spec) = fixed_call()?;
	validate_request(&call, &spec, 0, EPOCH2)?;
	for role in ["host", "executable", "python", "key"] {
		let (mut altered, mut other) = fixed_call()?;
		match role {
			"host" => altered.request.host="rog".into(),
			"executable" => altered.request.executable="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12".into(),
			"python" => other.python_image_sha256="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff".into(),
			"key" => altered.request.idempotency_key=Some("wsp-f64-native-chain-axis1-mcp-5177-v1-1".into()),
			_ => bail!("closed fixture role"),
		}
		assert!(
			validate_request(&altered, &other, 0, EPOCH2).is_err(),
			"{role}"
		);
	}
	assert!(validate_request(&call, &spec, 0, "wsp-f64-native-chain-axis1-mcp-5177-v1").is_err());
	Ok(())
}
