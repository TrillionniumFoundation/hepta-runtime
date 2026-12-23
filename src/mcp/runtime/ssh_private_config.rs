// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Administrator-selected, private local OpenSSH inputs. Never an MCP argument.
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::{Arc, OnceLock};

/// JSON remains an optional absolute pathname. The first successful admission
/// pins its private files for this controller; clones share that exact selection.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub struct PrivateSshConfig {
	path: PathBuf,
	#[cfg(target_os = "linux")]
	#[serde(skip)]
	selection: Arc<OnceLock<std::result::Result<Selection, String>>>,
}

impl PrivateSshConfig {
	pub(crate) fn verified_path(&self, target: &str) -> Result<&Path> {
		#[cfg(target_os = "linux")]
		{
			let selected = self
				.selection
				.get_or_init(|| {
					Selection::load(&self.path, target).map_err(|error| format!("{error:#}"))
				})
				.as_ref()
				.map_err(|error| anyhow::anyhow!("{error}"))?;
			selected.verify(target)?;
			Ok(&self.path)
		}
		#[cfg(not(target_os = "linux"))]
		{
			let _ = target;
			bail!("private local SSH configuration requires Linux")
		}
	}
}

#[cfg(target_os = "linux")]
use super::observation_pool::profile::{absolute, private_directory, PinnedFile, Stamp};
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;

#[cfg(target_os = "linux")]
const MAX_PRIVATE_INPUT: usize = 16 * 1024;

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct Selection {
	target: String,
	directory: PathBuf,
	directory_identity: Stamp,
	config: PinnedFile,
	identity: PinnedFile,
	known_hosts: PinnedFile,
}

#[cfg(target_os = "linux")]
fn directives(raw: &[u8]) -> Result<BTreeMap<String, String>> {
	let text = std::str::from_utf8(raw)?;
	let mut result = BTreeMap::new();
	for line in text.lines().map(str::trim) {
		if line.is_empty() || line.starts_with('#') {
			continue;
		}
		if line.chars().any(|value| {
			value.is_control() && value != '\t'
				|| matches!(
					value,
					'\'' | '"' | '\\' | '%' | '$' | '\u{0060}' | '=' | '#'
				)
		}) {
			bail!("unsupported private SSH config syntax");
		}
		let fields: Vec<_> = line.split_ascii_whitespace().collect();
		if fields.len() != 2 {
			bail!("private SSH config needs one fixed value per directive");
		}
		let name = fields[0].to_ascii_lowercase();
		if result.is_empty() && (name != "host" || fields[1] != "*") {
			bail!("private SSH config must begin with exactly one Host * scope");
		}
		if result.insert(name, fields[1].to_owned()).is_some() {
			bail!("duplicate private SSH directive");
		}
	}
	Ok(result)
}

#[cfg(target_os = "linux")]
fn validate_directives(raw: &[u8], path: &Path, target: &str) -> Result<(PathBuf, PathBuf, u16)> {
	let mut values = directives(raw)?;
	for (name, expected) in [
		("host", "*"),
		("hostname", "127.0.0.1"),
		("identitiesonly", "yes"),
		("identityagent", "none"),
		("batchmode", "yes"),
		("stricthostkeychecking", "yes"),
		("globalknownhostsfile", "/dev/null"),
		("updatehostkeys", "no"),
		("checkhostip", "no"),
		("controlmaster", "no"),
		("controlpath", "none"),
		("canonicalizehostname", "no"),
		("permitlocalcommand", "no"),
		("remotecommand", "none"),
		("forwardagent", "no"),
		("forwardx11", "no"),
		("addkeystoagent", "no"),
		("tunnel", "no"),
		("passwordauthentication", "no"),
		("kbdinteractiveauthentication", "no"),
		("connecttimeout", "8"),
		("requesttty", "no"),
		("clearallforwardings", "yes"),
	] {
		if values.remove(name).as_deref() != Some(expected) {
			bail!("private SSH configuration has an unsupported fixed policy");
		}
	}
	let user = values
		.remove("user")
		.context("private SSH user is missing")?;
	if user.is_empty()
		|| user == "root"
		|| !user
			.bytes()
			.all(|value| value.is_ascii_alphanumeric() || b"_-".contains(&value))
	{
		bail!("private SSH user must be one explicit non-root account");
	}
	let port = values
		.remove("port")
		.context("private SSH port is missing")?;
	let number = port.parse::<u16>().context("invalid private SSH port")?;
	if number <= 1023
		|| port != number.to_string()
		|| target != format!("ssh://{user}@127.0.0.1:{number}")
	{
		bail!("private SSH target must match its canonical loopback high-port configuration");
	}
	let identity = PathBuf::from(
		values
			.remove("identityfile")
			.context("private SSH identity is missing")?,
	);
	let known = PathBuf::from(
		values
			.remove("userknownhostsfile")
			.context("private SSH known-hosts file is missing")?,
	);
	// Include, Match, ProxyCommand, ProxyJump, LocalCommand, KnownHostsCommand
	// and forwarding directives never reach OpenSSH.
	if !values.is_empty() {
		bail!("unsupported private SSH directive");
	}
	let parent = path
		.parent()
		.context("private SSH config parent is missing")?;
	for input in [&identity, &known] {
		absolute(input)?;
		if input.parent() != Some(parent) || input == path {
			bail!("private SSH inputs must be distinct files in the same private directory");
		}
	}
	if identity == known {
		bail!("private SSH identity and known-hosts inputs must be distinct");
	}
	Ok((identity, known, number))
}

#[cfg(target_os = "linux")]
impl Selection {
	fn load(path: &Path, target: &str) -> Result<Self> {
		absolute(path)?;
		let directory = path
			.parent()
			.context("private SSH config parent is missing")?
			.to_owned();
		let directory_identity = private_directory(&directory)?;
		let (config, raw) = PinnedFile::load(path, None, MAX_PRIVATE_INPUT, true, false)?;
		let (identity_path, known_path, port) = validate_directives(&raw, path, target)?;
		let (identity, mut private_bytes) =
			PinnedFile::load(&identity_path, None, MAX_PRIVATE_INPUT, true, false)?;
		// No identity material is retained in this policy object or diagnostics.
		private_bytes.fill(0);
		let (known_hosts, hosts) =
			PinnedFile::load(&known_path, None, MAX_PRIVATE_INPUT, true, false)?;
		let text = std::str::from_utf8(&hosts)?;
		let fields: Vec<_> = text.split_ascii_whitespace().collect();
		if fields.len() != 3
			|| fields[0] != format!("[127.0.0.1]:{port}")
			|| fields[1] != "ssh-ed25519"
			|| fields[2].is_empty()
			|| !fields[2]
				.bytes()
				.all(|value| value.is_ascii_alphanumeric() || b"+/=".contains(&value))
		{
			bail!("private SSH known-hosts input must contain exactly the selected Ed25519 loopback host");
		}
		let selected = Self {
			target: target.to_owned(),
			directory,
			directory_identity,
			config,
			identity,
			known_hosts,
		};
		selected.verify(target)?;
		Ok(selected)
	}

	fn verify(&self, target: &str) -> Result<()> {
		if target != self.target
			|| !self
				.directory_identity
				.same_directory(&private_directory(&self.directory)?)
		{
			bail!("private SSH configuration identity changed");
		}
		self.config.verify()?;
		self.identity.verify()?;
		self.known_hosts.verify()?;
		Ok(())
	}
}

#[cfg(all(test, target_os = "linux"))]
#[path = "ssh_private_config_tests.rs"]
mod tests;
