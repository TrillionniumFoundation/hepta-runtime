// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A private test hook observes the original post-commit cleanup boundary.
use super::*;
use std::sync::mpsc::{self, Receiver, Sender};

struct Hook {
	entered: Mutex<Option<Sender<()>>>,
	release: Mutex<Option<Receiver<()>>>,
}

static HOOKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Hook>>>> = OnceLock::new();

pub(in super::super) struct Gate {
	root: PathBuf,
	entered: Receiver<()>,
	release: Option<Sender<()>>,
}

impl Gate {
	pub(in super::super) fn wait(&self) {
		self.entered.recv_timeout(Duration::from_secs(5)).unwrap();
	}

	pub(in super::super) fn release(&mut self) {
		if let Some(sender) = self.release.take() {
			sender.send(()).unwrap();
		}
	}
}

impl Drop for Gate {
	fn drop(&mut self) {
		self.release.take();
		HOOKS
			.get_or_init(|| Mutex::new(HashMap::new()))
			.lock()
			.unwrap()
			.remove(&self.root);
	}
}

pub(in super::super) fn block_cleanup(root: &Path) -> Gate {
	let (entered, observed) = mpsc::channel();
	let (release, held) = mpsc::channel();
	assert!(HOOKS
		.get_or_init(|| Mutex::new(HashMap::new()))
		.lock()
		.unwrap()
		.insert(
			root.to_path_buf(),
			Arc::new(Hook {
				entered: Mutex::new(Some(entered)),
				release: Mutex::new(Some(held)),
			}),
		)
		.is_none());
	Gate {
		root: root.to_path_buf(),
		entered: observed,
		release: Some(release),
	}
}

pub(super) fn before_cleanup(root: &Path) {
	let hook = HOOKS
		.get_or_init(|| Mutex::new(HashMap::new()))
		.lock()
		.unwrap()
		.get(root)
		.cloned();
	let Some(hook) = hook else {
		return;
	};
	let entered = hook.entered.lock().unwrap().take();
	if let Some(entered) = entered {
		entered.send(()).unwrap();
		if let Some(release) = hook.release.lock().unwrap().take() {
			release.recv_timeout(Duration::from_secs(5)).unwrap();
		}
	}
}
