// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed child limits never raise inherited ceilings; controller death kills the worker.
#[cfg(target_os = "linux")]
pub(super) fn apply() -> Result<(), String> {
	for (kind, allowed) in [
		(libc::RLIMIT_AS, 1024 * 1024 * 1024),
		(libc::RLIMIT_CPU, 70),
		(libc::RLIMIT_NOFILE, 32),
		(libc::RLIMIT_CORE, 0),
		(libc::RLIMIT_FSIZE, 0),
	] {
		let mut previous = libc::rlimit {
			rlim_cur: 0,
			rlim_max: 0,
		};
		if unsafe { libc::getrlimit(kind, &mut previous) } != 0 {
			return Err(std::io::Error::last_os_error().to_string());
		}
		let bounded = allowed.min(previous.rlim_cur).min(previous.rlim_max);
		let value = libc::rlimit {
			rlim_cur: bounded,
			rlim_max: bounded,
		};
		if unsafe { libc::setrlimit(kind, &value) } != 0 {
			return Err(std::io::Error::last_os_error().to_string());
		}
	}
	let parent = unsafe { libc::getppid() };
	if parent == 1
		|| unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0
		|| unsafe { libc::getppid() } != parent
	{
		return Err("compiler worker requires its original live controller".into());
	}
	Ok(())
}
#[cfg(not(target_os = "linux"))]
pub(super) fn apply() -> Result<(), String> {
	Err("fixed compiler worker requires qualified Linux descriptor and seccomp semantics".into())
}
