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
fn phase_timing_cli_is_separately_default_off() {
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
				runtime_observation_phase_timing,
				..
			},
		} = Cli::try_parse_from(arguments).unwrap()
		else {
			panic!("expected MCP");
		};
		assert!(runtime_observation_phase_timing.is_none());
	}
}

#[test]
fn phase_timing_cli_requires_original_config_and_explicit_pool() {
	for options in [
		vec![],
		vec!["--runtime-config", "runtime.json"],
		vec!["--runtime-observation-pool-profile", "profile.json"],
	] {
		let mut arguments = vec![
			"hepta-runtime",
			"mcp",
			"--runtime-observation-phase-timing",
			"fresh.jsonl",
		];
		arguments.extend(options);
		assert_eq!(
			Cli::try_parse_from(arguments).unwrap_err().kind(),
			clap::error::ErrorKind::MissingRequiredArgument
		);
	}
	let Cli {
		command:
			Commands::Mcp {
				runtime_observation_phase_timing,
				runtime_config,
				runtime_observation_pool_profile,
				runtime_file_observation_pool,
				..
			},
	} = Cli::try_parse_from([
		"hepta-runtime",
		"mcp",
		"--runtime-config",
		"runtime.json",
		"--runtime-observation-pool-profile",
		"profile.json",
		"--runtime-observation-phase-timing",
		"fresh.jsonl",
	])
	.unwrap()
	else {
		panic!("expected MCP");
	};
	assert_eq!(
		runtime_observation_phase_timing,
		Some(PathBuf::from("fresh.jsonl"))
	);
	assert_eq!(runtime_config, Some(PathBuf::from("runtime.json")));
	assert_eq!(
		runtime_observation_pool_profile,
		Some(PathBuf::from("profile.json"))
	);
	assert!(!runtime_file_observation_pool);
}
