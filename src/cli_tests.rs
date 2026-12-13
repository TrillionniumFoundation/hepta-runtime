// Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn file_pool_is_an_independent_default_off_startup_option() {
	for arguments in [
		vec!["hepta-runtime", "mcp"],
		vec![
			"hepta-runtime",
			"mcp",
			"--runtime-config",
			"runtime.json",
			"--runtime-observation-pool-profile",
			"profile.json",
		],
	] {
		let Cli {
			command: Commands::Mcp {
				runtime_file_observation_pool,
				..
			},
		} = Cli::try_parse_from(arguments).unwrap()
		else {
			panic!("MCP arguments selected an internal helper");
		};
		assert!(!runtime_file_observation_pool);
	}
}

#[test]
fn file_pool_cli_requires_both_config_and_explicit_profile() {
	for options in [
		vec![],
		vec!["--runtime-config", "runtime.json"],
		vec!["--runtime-observation-pool-profile", "profile.json"],
	] {
		let mut arguments = vec!["hepta-runtime", "mcp", "--runtime-file-observation-pool"];
		arguments.extend(options);
		let error = Cli::try_parse_from(arguments).unwrap_err();
		assert_eq!(
			error.kind(),
			clap::error::ErrorKind::MissingRequiredArgument
		);
	}
	let Cli {
		command:
			Commands::Mcp {
				runtime_file_observation_pool,
				runtime_config,
				runtime_observation_pool_profile,
				..
			},
	} = Cli::try_parse_from([
		"hepta-runtime",
		"mcp",
		"--runtime-file-observation-pool",
		"--runtime-config",
		"runtime.json",
		"--runtime-observation-pool-profile",
		"profile.json",
	])
	.unwrap()
	else {
		panic!("MCP arguments selected an internal helper");
	};
	assert!(runtime_file_observation_pool);
	assert_eq!(runtime_config, Some(PathBuf::from("runtime.json")));
	assert_eq!(
		runtime_observation_pool_profile,
		Some(PathBuf::from("profile.json"))
	);
}

#[test]
fn hia_controller_cli_requires_both_manifest_pin_and_runtime_configuration() {
	for options in [
		vec!["--hia-controller-manifest", "/owned/controller.json"],
		vec![
			"--hia-controller-sha256",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		],
		vec![
			"--hia-controller-manifest",
			"/owned/controller.json",
			"--hia-controller-sha256",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		],
		vec![
			"--runtime-config",
			"/owned/runtime.json",
			"--hia-controller-manifest",
			"/owned/controller.json",
		],
		vec![
			"--runtime-config",
			"/owned/runtime.json",
			"--hia-controller-sha256",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		],
	] {
		let mut arguments = vec!["hepta-runtime", "mcp"];
		arguments.extend(options);
		assert_eq!(
			Cli::try_parse_from(arguments).unwrap_err().kind(),
			clap::error::ErrorKind::MissingRequiredArgument
		);
	}
	let Cli {
		command:
			Commands::Mcp {
				hia_controller_manifest,
				hia_controller_sha256,
				runtime_config,
				..
			},
	} = Cli::try_parse_from([
		"hepta-runtime",
		"mcp",
		"--runtime-config",
		"/owned/runtime.json",
		"--hia-controller-manifest",
		"/owned/controller.json",
		"--hia-controller-sha256",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	])
	.unwrap()
	else {
		panic!("MCP arguments selected an internal helper")
	};
	assert_eq!(runtime_config, Some(PathBuf::from("/owned/runtime.json")));
	assert_eq!(
		hia_controller_manifest,
		Some(PathBuf::from("/owned/controller.json"))
	);
	assert_eq!(hia_controller_sha256, Some("a".repeat(64)));
}
