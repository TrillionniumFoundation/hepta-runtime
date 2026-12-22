// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Private SSH admission refuses dynamic policy and mutable credential inputs.
use super::*;
use crate::mcp::runtime::config::HostConfig;
use std::os::unix::fs::{symlink, PermissionsExt};

const TARGET: &str = "ssh://fixture@127.0.0.1:2222";

fn source(root: &Path) -> String {
	format!(
		"Host *\nHostName 127.0.0.1\nUser fixture\nPort 2222\n\
IdentityFile {}/identity\nUserKnownHostsFile {}/known_hosts\n\
IdentitiesOnly yes\nIdentityAgent none\nBatchMode yes\nStrictHostKeyChecking yes\n\
GlobalKnownHostsFile /dev/null\nUpdateHostKeys no\nCheckHostIP no\n\
ControlMaster no\nControlPath none\nCanonicalizeHostname no\nPermitLocalCommand no\n\
RemoteCommand none\nForwardAgent no\nForwardX11 no\nAddKeysToAgent no\nTunnel no\n\
PasswordAuthentication no\nKbdInteractiveAuthentication no\nConnectTimeout 8\n\
RequestTTY no\nClearAllForwardings yes\n",
		root.display(),
		root.display()
	)
}

fn write(path: &Path, bytes: &[u8]) {
	std::fs::write(path, bytes).unwrap();
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn fixture() -> (tempfile::TempDir, HostConfig) {
	let directory = crate::mcp::runtime::test_support::physical_tempdir().unwrap();
	std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	let path = directory.path().join("ssh_config");
	write(&path, source(directory.path()).as_bytes());
	write(
		&directory.path().join("identity"),
		b"not-a-real-key-unit-test-input",
	);
	write(
		&directory.path().join("known_hosts"),
		b"[127.0.0.1]:2222 ssh-ed25519 AAAATEST\n",
	);
	let host = serde_json::from_value(serde_json::json!({
		"ssh_target": TARGET, "remote_state_dir": "/private/jobs", "ssh_config_file": path
	}))
	.unwrap();
	(directory, host)
}

#[test]
fn private_configuration_selects_only_the_fixed_system_client_and_explicit_file() {
	let (directory, host) = fixture();
	let command = crate::mcp::runtime::ssh::ssh_base(&host).unwrap();
	let original = command.as_std();
	assert_eq!(original.get_program(), "/usr/bin/ssh");
	let args: Vec<_> = original
		.get_args()
		.map(|value| value.to_str().unwrap())
		.collect();
	assert_eq!(
		&args[..2],
		&["-F", directory.path().join("ssh_config").to_str().unwrap()]
	);
	assert_eq!(args.last(), Some(&TARGET));
	for option in [
		"BatchMode=yes",
		"StrictHostKeyChecking=yes",
		"ForwardAgent=no",
		"UpdateHostKeys=no",
	] {
		assert!(args.contains(&option));
	}
	let encoded = serde_json::to_value(&host).unwrap();
	assert_eq!(
		encoded["ssh_config_file"],
		directory.path().join("ssh_config").to_str().unwrap()
	);
	assert!(!encoded.to_string().contains("not-a-real-key"));
}

#[test]
fn dynamic_duplicate_and_weakened_policy_is_rejected_before_ssh() {
	let (directory, _) = fixture();
	let path = directory.path().join("ssh_config");
	let original = source(directory.path());
	for extra in [
		"Include /tmp/other",
		"Match exec /usr/bin/true",
		"ProxyCommand /usr/bin/true",
		"ProxyJump other",
		"LocalCommand /usr/bin/true",
		"KnownHostsCommand /usr/bin/true",
		"RemoteCommand /usr/bin/true",
		"IdentityFile /tmp/other",
		"LocalForward 9000:localhost:9000",
		"Host other",
		"SetEnv EVIL=yes",
	] {
		assert!(
			validate_directives(format!("{original}{extra}\n").as_bytes(), &path, TARGET).is_err(),
			"{extra}"
		);
	}
	for (from, to) in [
		("StrictHostKeyChecking yes", "StrictHostKeyChecking no"),
		("IdentityAgent none", "IdentityAgent /tmp/agent.sock"),
		("User fixture", "User root"),
		("Port 2222", "Port 02222"),
		("HostName 127.0.0.1", "HostName example.invalid"),
		("ControlMaster no", "ControlMaster auto"),
		("UserKnownHostsFile", "GlobalKnownHostsFile"),
	] {
		assert!(validate_directives(original.replace(from, to).as_bytes(), &path, TARGET).is_err());
	}
	assert!(validate_directives(original.as_bytes(), &path, "fixture").is_err());
}

#[test]
fn each_original_private_input_is_rechecked_and_clones_cannot_repin_mutations() {
	for name in ["ssh_config", "identity", "known_hosts"] {
		let (directory, host) = fixture();
		let clone = host.clone();
		crate::mcp::runtime::ssh::ssh_base(&host).unwrap();
		let path = directory.path().join(name);
		let raw = std::fs::read(&path).unwrap();
		let mut changed = raw.clone();
		changed.extend_from_slice(b"\n");
		write(&path, &changed);
		assert!(crate::mcp::runtime::ssh::ssh_base(&host).is_err(), "{name}");
		assert!(
			crate::mcp::runtime::ssh::ssh_base(&clone).is_err(),
			"{name}"
		);
		write(&path, &raw);
		assert!(
			crate::mcp::runtime::ssh::ssh_base(&host).is_err(),
			"inode times changed: {name}"
		);
	}
}

#[test]
fn admission_rejects_symlinks_hardlinks_other_readers_and_oversized_files() {
	for mode in ["symlink", "hardlink", "public", "oversized"] {
		let (directory, host) = fixture();
		let path = directory.path().join("identity");
		match mode {
			"symlink" => {
				let original = directory.path().join("original-key");
				std::fs::rename(&path, &original).unwrap();
				symlink(&original, &path).unwrap();
			}
			"hardlink" => std::fs::hard_link(&path, directory.path().join("alias")).unwrap(),
			"public" => {
				std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap()
			}
			"oversized" => write(&path, &vec![b'x'; MAX_PRIVATE_INPUT + 1]),
			_ => unreachable!(),
		}
		assert!(crate::mcp::runtime::ssh::ssh_base(&host).is_err(), "{mode}");
	}
}

#[test]
fn private_directory_and_known_host_binding_are_required() {
	let (directory, host) = fixture();
	std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
	assert!(crate::mcp::runtime::ssh::ssh_base(&host).is_err());
	for hosts in [
		b"[127.0.0.1]:2223 ssh-ed25519 AAAA\n".as_slice(),
		b"[127.0.0.1]:2222 ssh-rsa AAAA\n".as_slice(),
		b"[127.0.0.1]:2222 ssh-ed25519 AAAA\nanother ssh-ed25519 BBBB\n".as_slice(),
	] {
		let (directory, host) = fixture();
		write(&directory.path().join("known_hosts"), hosts);
		assert!(crate::mcp::runtime::ssh::ssh_base(&host).is_err());
	}
}

#[test]
fn absent_private_profile_preserves_original_serialized_policy() {
	let host: HostConfig = serde_json::from_value(serde_json::json!({
		"ssh_target": "existing-alias", "remote_state_dir": "/private/jobs"
	}))
	.unwrap();
	assert!(host.ssh_config_file.is_none());
	assert!(serde_json::to_value(host)
		.unwrap()
		.get("ssh_config_file")
		.is_none());
}
