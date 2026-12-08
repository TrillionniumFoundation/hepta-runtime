// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real final fences are repeated within the unchanged worker and step budgets.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicUsize;

struct Hook {
	expirations: AtomicUsize,
	visits: Mutex<Vec<Vec<usize>>>,
	limits: Mutex<Vec<Duration>>,
}
static HOOKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Hook>>>> = OnceLock::new();

struct Guard {
	root: PathBuf,
	hook: Arc<Hook>,
}
impl Guard {
	fn install(root: &Path, expirations: usize) -> Self {
		let hook = Arc::new(Hook {
			expirations: AtomicUsize::new(expirations),
			visits: Mutex::new(Vec::new()),
			limits: Mutex::new(Vec::new()),
		});
		assert!(HOOKS
			.get_or_init(|| Mutex::new(HashMap::new()))
			.lock()
			.unwrap()
			.insert(root.to_path_buf(), hook.clone())
			.is_none());
		Self {
			root: root.to_path_buf(),
			hook,
		}
	}
	fn visits(&self) -> Vec<Vec<usize>> {
		self.hook.visits.lock().unwrap().clone()
	}
}
impl Drop for Guard {
	fn drop(&mut self) {
		HOOKS.get().unwrap().lock().unwrap().remove(&self.root);
	}
}

pub(super) struct Probe {
	hook: Arc<Hook>,
	attempt: usize,
}
pub(super) fn begin_fence(root: &Path) -> Option<Probe> {
	let hook = HOOKS.get()?.lock().unwrap().get(root)?.clone();
	let attempt = {
		let mut visits = hook.visits.lock().unwrap();
		let at = visits.len();
		visits.push(Vec::new());
		at
	};
	Some(Probe { hook, attempt })
}
impl Probe {
	pub(super) fn named_checked(&self, index: usize) {
		self.hook.visits.lock().unwrap()[self.attempt].push(index);
	}
	pub(super) fn spend_original_step(&self, budget: &Budget) {
		self.hook.limits.lock().unwrap().push(budget.limits.time);
		if self
			.hook
			.expirations
			.fetch_update(Ordering::AcqRel, Ordering::Acquire, |left| {
				left.checked_sub(1)
			})
			.is_ok()
		{
			// Spend real monotonic time. No clock, budget or source predicate is
			// replaced; the original Budget::check must produce the typed error.
			let remaining = budget.limits.time.saturating_sub(budget.started.elapsed());
			std::thread::sleep(remaining + Duration::from_millis(3));
		}
	}
}

fn child(test: &str) -> bool {
	const KEY: &str = "HEPTA_FENCE_RETRY_TEST_CHILD";
	if std::env::var(KEY).ok().as_deref() == Some(test) {
		return false;
	}
	let qualified = format!("{}::{test}", module_path!());
	let name = qualified.split_once("::").unwrap().1;
	let output = std::process::Command::new(std::env::current_exe().unwrap())
		.args([name, "--exact", "--nocapture", "--test-threads=1"])
		.env(KEY, test)
		.output()
		.unwrap();
	assert!(
		output.status.success(),
		"{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	true
}
fn fixture(captured: bool, count: usize) -> (tempfile::TempDir, PathBuf) {
	let owner = tempfile::tempdir().unwrap();
	let root = owner.path().canonicalize().unwrap().join("state");
	if captured {
		let config = serde_json::from_value(json!({
			"state_dir": root,
			"hosts": {"fixture": {"ssh_target":"never-connect.invalid",
				"remote_state_dir":"/fixture", "allow_execute":false}}
		}))
		.unwrap();
		super::super::super::super::init_runtime(config).unwrap();
	} else {
		std::fs::create_dir(&root).unwrap();
		std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
		std::fs::create_dir(root.join("jobs")).unwrap();
	}
	std::fs::create_dir_all(root.join("jobs")).unwrap();
	for index in 0..count {
		let record = json!({"id":format!("job-{index:05}"),"host":"fixture",
			"ssh_target":"PRIVATE","unit":"PRIVATE","remote_job_dir":"/PRIVATE",
			"executable":"/bin/true","args":[],"cwd":null,"env_keys":[],
			"created_unix_ms":1,"idempotency_key":null,"request_fingerprint":0});
		let path = root.join(format!("jobs/job-{index:05}.json"));
		std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
	}
	(owner, root)
}
fn proof(root: &Path) -> SourceProof {
	let limits = InventoryLimits::default();
	let mut progress =
		Progress::<()>::begin(root, limits, None, 32 * 1024 * 1024, |_| Ok(())).unwrap();
	let began = Instant::now();
	while !progress
		.observe_step(root, limits, |_| None, |_| 0, |_| Ok(()))
		.unwrap()
	{
		assert!(began.elapsed() < Duration::from_secs(5));
	}
	progress.finish().unwrap().1
}
fn ready_validation(root: &Path, proof: &SourceProof) -> Progress<()> {
	let limits = InventoryLimits::default();
	let mut progress =
		Progress::begin(root, limits, Some(proof), 32 * 1024 * 1024, |_| Ok(())).unwrap();
	let began = Instant::now();
	while progress.read_next != progress.names.len() {
		assert!(!progress.validate_step(root, limits, proof).unwrap());
		assert!(began.elapsed() < Duration::from_secs(5));
	}
	assert!(!progress.complete);
	progress
}

#[test]
fn one_spent_step_repeats_every_named_member_before_completion() {
	if child("one_spent_step_repeats_every_named_member_before_completion") {
		return;
	}
	let (_owner, root) = fixture(true, parallel::MIN_RECORDS);
	let proof = proof(&root);
	assert!(proof.capture.is_some());
	let mut progress = ready_validation(&root, &proof);
	let hook = Guard::install(&root, 1);
	let limits = InventoryLimits::default();
	assert_eq!(limits.time, Duration::from_secs(5));
	let began = Instant::now();
	assert!(!progress.validate_step(&root, limits, &proof).unwrap());
	assert!(began.elapsed() >= limits.time);
	assert!(!progress.complete && progress.content_observation.is_none());
	assert_eq!(progress.read_next, proof.names.len());
	let all: Vec<_> = (0..proof.names.len()).collect();
	assert_eq!(hook.visits(), vec![all.clone()]);
	assert!(progress.validate_step(&root, limits, &proof).unwrap());
	assert!(progress.complete && progress.content_observation.is_some());
	assert_eq!(hook.visits(), vec![all.clone(), all]);
	assert_eq!(
		*hook.hook.limits.lock().unwrap(),
		vec![limits.time, limits.time]
	);
}

#[test]
fn metadata_changed_after_spent_fence_is_refused_by_the_complete_retry() {
	if child("metadata_changed_after_spent_fence_is_refused_by_the_complete_retry") {
		return;
	}
	let (_owner, root) = fixture(true, 3);
	let proof = proof(&root);
	let mut progress = ready_validation(&root, &proof);
	let hook = Guard::install(&root, 1);
	assert!(!progress
		.validate_step(&root, InventoryLimits::default(), &proof)
		.unwrap());
	assert_eq!(hook.visits(), vec![vec![0, 1, 2]]);
	std::fs::set_permissions(
		root.join("jobs/job-00000.json"),
		std::fs::Permissions::from_mode(0o400),
	)
	.unwrap();
	let error = progress
		.validate_step(&root, InventoryLimits::default(), &proof)
		.unwrap_err();
	assert!(!error.is::<SourceTimeBudgetExceeded>());
	assert!(!progress.complete && progress.content_observation.is_none());
}

#[test]
fn missing_member_after_spent_fence_remains_an_error() {
	if child("missing_member_after_spent_fence_remains_an_error") {
		return;
	}
	let (_owner, root) = fixture(true, 3);
	let proof = proof(&root);
	let mut progress = ready_validation(&root, &proof);
	let _hook = Guard::install(&root, 1);
	assert!(!progress
		.validate_step(&root, InventoryLimits::default(), &proof)
		.unwrap());
	std::fs::remove_file(root.join("jobs/job-00000.json")).unwrap();
	let error = progress
		.validate_step(&root, InventoryLimits::default(), &proof)
		.unwrap_err();
	assert!(!error.is::<SourceTimeBudgetExceeded>());
	assert!(!progress.complete && progress.content_observation.is_none());
}

#[test]
fn original_observation_does_not_retry_a_typed_fence_timeout() {
	if child("original_observation_does_not_retry_a_typed_fence_timeout") {
		return;
	}
	let (_owner, root) = fixture(true, 3);
	let limits = InventoryLimits::default();
	let mut progress =
		Progress::<()>::begin(&root, limits, None, 32 * 1024 * 1024, |_| Ok(())).unwrap();
	assert!(!progress
		.observe_step(&root, limits, |_| None, |_| 0, |_| Ok(()))
		.unwrap());
	let hook = Guard::install(&root, 1);
	let error = progress
		.observe_step(&root, limits, |_| None, |_| 0, |_| Ok(()))
		.unwrap_err();
	assert!(error.is::<SourceTimeBudgetExceeded>());
	assert_eq!(
		error.to_string(),
		"durable inventory source time budget exceeded; no partial inventory returned"
	);
	assert_eq!(hook.visits(), vec![vec![0, 1, 2]]);
	assert!(!progress.complete && progress.content_observation.is_none());
}

#[test]
fn strict_namespace_validation_does_not_retry_a_typed_fence_timeout() {
	if child("strict_namespace_validation_does_not_retry_a_typed_fence_timeout") {
		return;
	}
	let (_owner, root) = fixture(false, 3);
	let proof = proof(&root);
	assert!(proof.capture.is_none());
	let mut progress = ready_validation(&root, &proof);
	let hook = Guard::install(&root, 1);
	let error = progress
		.validate_step(&root, InventoryLimits::default(), &proof)
		.unwrap_err();
	assert!(error.is::<SourceTimeBudgetExceeded>());
	assert_eq!(hook.visits(), vec![vec![0, 1, 2]]);
	assert!(!progress.complete && progress.content_observation.is_none());
}

fn response(root: &Path, request: &ProcessListPageParams) -> Result<Value> {
	Ok(serde_json::from_str(
		&super::super::super::inventory_cache::list(root, request)?,
	)?)
}
fn first_page(root: &Path) -> Value {
	let mut request = ProcessListPageParams {
		limit: Some(1),
		..ProcessListPageParams::default()
	};
	let began = Instant::now();
	loop {
		let page = response(root, &request).unwrap();
		if page["validation_pending"] != true {
			return page;
		}
		assert!(began.elapsed() < Duration::from_secs(5));
		request.cursor = page["next_cursor"].as_str().map(str::to_owned);
		std::thread::sleep(Duration::from_millis(1));
	}
}

#[test]
fn continuously_spent_fences_exhaust_the_same_original_thirty_second_worker() {
	if child("continuously_spent_fences_exhaust_the_same_original_thirty_second_worker") {
		return;
	}
	let (_owner, root) = fixture(true, 3);
	let first = first_page(&root);
	assert_eq!(first["membership_mode"], "captured_membership");
	let anchor = first["lease"]["anchor_unix_ms"].clone();
	assert_eq!(first["lease"]["renewals"], 0);
	let original_cursor = first["next_cursor"].as_str().unwrap().to_owned();
	let mut request = ProcessListPageParams {
		cursor: Some(original_cursor.clone()),
		limit: Some(1),
		..ProcessListPageParams::default()
	};
	let hook = Guard::install(&root, usize::MAX);
	let began = Instant::now();
	let mut start: Option<Value> = None;
	let error = loop {
		match response(&root, &request) {
			Ok(page) => {
				assert_eq!(page["validation_pending"], true);
				assert_eq!(page["jobs"], json!([]));
				assert_eq!(page["inventory_complete"], false);
				assert_eq!(page["lease"]["anchor_unix_ms"], anchor);
				assert_eq!(page["lease"]["renewals"], 0);
				assert_eq!(page["observation_deadline_seconds"], 30);
				if !page["observation_started_unix_ms"].is_null() {
					if let Some(previous) = &start {
						assert_eq!(&page["observation_started_unix_ms"], previous);
					} else {
						start = Some(page["observation_started_unix_ms"].clone());
					}
				}
				request.cursor = page["next_cursor"].as_str().map(str::to_owned);
			}
			Err(error) => break error,
		}
		assert!(began.elapsed() < Duration::from_secs(35));
		std::thread::sleep(Duration::from_millis(25));
	};
	assert!(
		error.to_string().contains("observation deadline exceeded"),
		"{error}"
	);
	assert!(began.elapsed() >= Duration::from_secs(30));
	let visits = hook.visits();
	assert!(visits.len() >= 2 && visits.len() <= 6, "{visits:?}");
	assert!(visits.iter().all(|seen| *seen == vec![0, 1, 2]));
	let limits = hook.hook.limits.lock().unwrap().clone();
	assert_eq!(limits.len(), visits.len());
	assert!(limits
		.iter()
		.all(|time| !time.is_zero() && *time <= Duration::from_secs(5)));
	assert!(limits.last().unwrap() < &Duration::from_secs(5));
	request.cursor = Some(original_cursor);
	assert!(
		response(&root, &request).is_err(),
		"expired work cannot leave a usable snapshot"
	);
}

#[test]
fn a_string_lookalike_is_not_the_typed_source_budget_error() {
	let error = anyhow::anyhow!(
		"durable inventory source time budget exceeded; no partial inventory returned"
	);
	assert!(!error.is::<SourceTimeBudgetExceeded>());
	let typed = anyhow::Error::new(SourceTimeBudgetExceeded).context("retained context");
	assert!(typed.is::<SourceTimeBudgetExceeded>());
}
