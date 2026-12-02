// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed 24,576-word local research transaction with source-independent inverse.
//!
//! No MCP authority, live incumbent, generic editing limit or deployed model is changed.

use hepta_shared_cosine_metric::metric::{self, Input, Matrix, Result};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

const N: usize = 1311;
const C: usize = 72;
const D: usize = 96;
const O: usize = 256;
const WORDS: usize = D * O;
const WEIGHT_BYTES: usize = WORDS * 4;
const DATA_BYTES: usize = (N * D + C * D + N) * 4;
const WINDOW_NS: u64 = 60_000_000_000;
const GRAPH: &[u8] = b"cremad-fixed-cached-head-v1;H[1311,96]*W[96,256];T[72,96]*same-W;normalize-eps=1e-12;scale=12;no-encoder-or-recurrent-state-mutation";
const TASK: &[u8] = b"historical-held-replay;new=label<36;nll_gain>=0.10;protected=label>=36;nll_increase<=0.10;top1_drop<=0.02;comparison-tolerance=1e-12;always-restore;no-live-adoption";
type Hash = [u8; 32];

#[repr(C)]
struct Timespec {
	seconds: i64,
	nanos: i64,
}

unsafe extern "C" {
	fn clock_gettime(clock: i32, out: *mut Timespec) -> i32;
	fn flock(fd: i32, operation: i32) -> i32;
}

fn digest(bytes: &[u8]) -> Hash {
	Sha256::digest(bytes).into()
}
fn hex(value: &Hash) -> String {
	value.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_hash(value: &str) -> Result<Hash> {
	if value.len() != 64
		|| value
			.bytes()
			.any(|c| !c.is_ascii_hexdigit() || c.is_ascii_uppercase())
	{
		return Err("expected complete lowercase SHA256".into());
	}
	let mut output = [0; 32];
	for (i, byte) in output.iter_mut().enumerate() {
		*byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
	}
	Ok(output)
}

fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
	let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
	if !metadata.is_file() || metadata.len() > maximum as u64 {
		return Err("regular bounded file required".into());
	}
	let mut file = File::open(path).map_err(|e| e.to_string())?;
	let mut value = Vec::new();
	Read::by_ref(&mut file)
		.take(maximum as u64 + 1)
		.read_to_end(&mut value)
		.map_err(|e| e.to_string())?;
	if value.len() > maximum || value.len() as u64 != metadata.len() {
		return Err("file length changed during bounded read".into());
	}
	Ok(value)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
	let parent = path.parent().ok_or("missing publication parent")?;
	let name = path
		.file_name()
		.and_then(|x| x.to_str())
		.ok_or("non-UTF8 publication name")?;
	let temporary = parent.join(format!(
		".pending-{name}-{}-{}",
		std::process::id(),
		boottime()?
	));
	let mut file = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(&temporary)
		.map_err(|e| e.to_string())?;
	file.write_all(bytes)
		.and_then(|()| file.sync_all())
		.map_err(|e| e.to_string())?;
	// Link is create-only; interrupted staging cannot expose a partial final artifact.
	fs::hard_link(&temporary, path).map_err(|e| e.to_string())?;
	fs::remove_file(temporary).map_err(|e| e.to_string())?;
	sync_dir(parent)
}

fn sync_dir(root: &Path) -> Result<()> {
	File::open(root)
		.and_then(|file| file.sync_all())
		.map_err(|e| e.to_string())
}

fn boot() -> Result<Hash> {
	let file = File::open("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
	let mut bytes = Vec::new();
	file.take(129)
		.read_to_end(&mut bytes)
		.map_err(|e| e.to_string())?;
	if bytes.len() != 37
		|| bytes[36] != b'\n'
		|| bytes[..36].iter().enumerate().any(|(i, c)| {
			if [8, 13, 18, 23].contains(&i) {
				*c != b'-'
			} else {
				!c.is_ascii_hexdigit()
			}
		}) {
		return Err("invalid original kernel boot identity".into());
	}
	Ok(digest(&bytes))
}

fn boottime() -> Result<u64> {
	let mut time = Timespec {
		seconds: 0,
		nanos: 0,
	};
	// This executable is a Linux x86_64 qualification tool; CLOCK_BOOTTIME includes suspend.
	if unsafe { clock_gettime(7, &mut time) } != 0
		|| time.seconds < 0
		|| !(0..1_000_000_000).contains(&time.nanos)
	{
		return Err("CLOCK_BOOTTIME unavailable".into());
	}
	(time.seconds as u64)
		.checked_mul(1_000_000_000)
		.and_then(|x| x.checked_add(time.nanos as u64))
		.ok_or("boottime overflow".into())
}

fn executable_hash() -> Result<Hash> {
	let path = std::env::current_exe().map_err(|e| e.to_string())?;
	Ok(digest(&read(&path, 64 * 1024 * 1024)?))
}

fn lock(root: &Path) -> Result<File> {
	let path = root.join("owner.lock");
	if path.exists()
		&& !fs::symlink_metadata(&path)
			.map_err(|e| e.to_string())?
			.is_file()
	{
		return Err("invalid journal lock file".into());
	}
	let file = OpenOptions::new()
		.read(true)
		.write(true)
		.create(true)
		.truncate(false)
		.mode(0o600)
		.open(path)
		.map_err(|e| e.to_string())?;
	// Kernel-owned advisory locks are released on process exit and SIGKILL.
	if unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 {
		return Err("journal is already owned by another process".into());
	}
	Ok(file)
}

struct Reader<'a> {
	bytes: &'a [u8],
	pos: usize,
}

impl<'a> Reader<'a> {
	fn take<const K: usize>(&mut self) -> Result<[u8; K]> {
		let end = self.pos.checked_add(K).ok_or("offset overflow")?;
		let mut value = [0; K];
		value.copy_from_slice(self.bytes.get(self.pos..end).ok_or("truncated data")?);
		self.pos = end;
		Ok(value)
	}
	fn words(&mut self, count: usize) -> Result<Vec<f64>> {
		let mut value = Vec::with_capacity(count);
		for _ in 0..count {
			let x = f32::from_le_bytes(self.take()?);
			if !x.is_finite() {
				return Err("nonfinite F32 payload refused".into());
			}
			value.push(f64::from(x));
		}
		Ok(value)
	}
}

struct Bundle {
	seed: u32,
	gain: f64,
	selection: Hash,
	model: Hash,
	parent: Vec<u8>,
	candidate: Vec<u8>,
	data: Vec<u8>,
}

fn load_bundle(path: &Path, expected: Hash) -> Result<Bundle> {
	let bytes = read(path, 2 * WEIGHT_BYTES + DATA_BYTES + 128)?;
	if digest(&bytes) != expected {
		return Err("bundle complete SHA256 differs".into());
	}
	let mut r = Reader {
		bytes: &bytes,
		pos: 0,
	};
	if r.take::<8>()? != *b"HCTB01\0\0" {
		return Err("unsupported fixed bundle schema".into());
	}
	let seed = u32::from_le_bytes(r.take()?);
	if ![137, 311, 557].contains(&seed) {
		return Err("seed outside fixed research cohort".into());
	}
	let gain = f64::from_le_bytes(r.take()?);
	if !gain.is_finite() || !(0.0..=1.0).contains(&gain) {
		return Err("declared selection gain outside [0,1]".into());
	}
	let selection = r.take()?;
	let model = r.take()?;
	if r.bytes.len() - r.pos != 2 * WEIGHT_BYTES + DATA_BYTES {
		return Err("fixed bundle length differs".into());
	}
	let parent = r.bytes[r.pos..r.pos + WEIGHT_BYTES].to_vec();
	let candidate = r.bytes[r.pos + WEIGHT_BYTES..r.pos + 2 * WEIGHT_BYTES].to_vec();
	let data = r.bytes[r.pos + 2 * WEIGHT_BYTES..].to_vec();
	let original = decode_input(&parent, &data)?;
	let changed = decode_input(&candidate, &data)?;
	let base_norm: f64 = original.weights.values.iter().map(|x| x * x).sum();
	let delta_norm: f64 = original
		.weights
		.values
		.iter()
		.zip(&changed.weights.values)
		.map(|(a, b)| (a - b).powi(2))
		.sum();
	if delta_norm > 0.04 * base_norm {
		return Err("candidate exceeds fixed 20 percent F64 norm check".into());
	}
	Ok(Bundle {
		seed,
		gain,
		selection,
		model,
		parent,
		candidate,
		data,
	})
}

fn decode_input(weights: &[u8], data: &[u8]) -> Result<Input> {
	if weights.len() != WEIGHT_BYTES || data.len() != DATA_BYTES {
		return Err("fixed tensor or feature length differs".into());
	}
	let mut w = Reader {
		bytes: weights,
		pos: 0,
	};
	let mut r = Reader {
		bytes: data,
		pos: 0,
	};
	let weights = Matrix::new(D, O, w.words(WORDS)?)?;
	let keys = Matrix::new(N, D, r.words(N * D)?)?;
	let text = Matrix::new(C, D, r.words(C * D)?)?;
	let mut labels = Vec::with_capacity(N);
	for _ in 0..N {
		let label = u32::from_le_bytes(r.take()?) as usize;
		if label >= C {
			return Err("label outside the fixed 72-class head".into());
		}
		labels.push(label);
	}
	Ok(Input {
		weights,
		keys,
		text,
		direction: Matrix::new(D, O, vec![0.0; WORDS])?,
		labels,
	})
}

struct Intent {
	hashes: [Hash; 11],
	gain: f64,
	seed: u32,
	began: u64,
}

impl Intent {
	fn bytes(&self) -> Vec<u8> {
		let mut bytes = b"HCTI01\0\0".to_vec();
		for value in self.hashes {
			bytes.extend_from_slice(&value);
		}
		bytes.extend_from_slice(&self.gain.to_le_bytes());
		bytes.extend_from_slice(&self.seed.to_le_bytes());
		bytes.extend_from_slice(&self.began.to_le_bytes());
		bytes
	}
	fn load(root: &Path) -> Result<Self> {
		let bytes = read(&root.join("intent.bin"), 512)?;
		let commitment = read(&root.join("intent.sha256"), 64)?;
		if hex(&digest(&bytes)).as_bytes() != commitment {
			return Err("saved intent commitment differs".into());
		}
		let mut r = Reader {
			bytes: &bytes,
			pos: 0,
		};
		if r.take::<8>()? != *b"HCTI01\0\0" {
			return Err("saved intent schema differs".into());
		}
		let mut hashes = [[0; 32]; 11];
		for hash in &mut hashes {
			*hash = r.take()?;
		}
		let gain = f64::from_le_bytes(r.take()?);
		let seed = u32::from_le_bytes(r.take()?);
		let began = u64::from_le_bytes(r.take()?);
		if r.pos != bytes.len()
			|| hashes[8] != digest(GRAPH)
			|| hashes[9] != digest(TASK)
			|| !gain.is_finite()
			|| !(0.0..=1.0).contains(&gain)
			|| ![137, 311, 557].contains(&seed)
		{
			return Err("saved fixed function or task contract differs".into());
		}
		Ok(Self {
			hashes,
			gain,
			seed,
			began,
		})
	}
	fn admit_forward(&self) -> Result<()> {
		if self.hashes[10] != boot()?
			|| self.hashes[6] != executable_hash()?
			|| self.hashes[7] != digest(include_bytes!("metric.rs"))
		{
			return Err("changed boot, executable or kernel: inverse only".into());
		}
		let now = boottime()?;
		if now < self.began || now - self.began >= WINDOW_NS {
			return Err("original 60-second window expired: inverse only".into());
		}
		Ok(())
	}
	fn function(&self, weight: Hash) -> Hash {
		let mut bytes = self.bytes();
		bytes.extend_from_slice(&weight);
		digest(&bytes)
	}
}

fn prepare(bundle: &Bundle, root: &Path) -> Result<(Intent, File)> {
	let mut builder = fs::DirBuilder::new();
	builder
		.mode(0o700)
		.create(root)
		.map_err(|e| e.to_string())?;
	let owner = lock(root)?;
	let inverse: Vec<u8> = bundle
		.parent
		.iter()
		.zip(&bundle.candidate)
		.map(|(a, b)| a ^ b)
		.collect();
	let intent = Intent {
		hashes: [
			digest(&bundle.parent),
			digest(&bundle.candidate),
			digest(&inverse),
			digest(&bundle.data),
			bundle.selection,
			bundle.model,
			executable_hash()?,
			digest(include_bytes!("metric.rs")),
			digest(GRAPH),
			digest(TASK),
			boot()?,
		],
		gain: bundle.gain,
		seed: bundle.seed,
		began: boottime()?,
	};
	write_new(&root.join("intent.bin"), &intent.bytes())?;
	write_new(
		&root.join("intent.sha256"),
		hex(&digest(&intent.bytes())).as_bytes(),
	)?;
	write_new(&root.join("input.bin"), &bundle.data)?;
	write_new(&root.join("inverse.xor"), &inverse)?;
	write_new(&root.join("candidate.f32"), &bundle.candidate)?;
	write_new(&root.join("working.f32"), &bundle.candidate)?;
	sync_dir(root)?;
	Ok((intent, owner))
}

fn checked(root: &Path, name: &str, expected: Hash, length: usize) -> Result<Vec<u8>> {
	let bytes = read(&root.join(name), length)?;
	if bytes.len() != length || digest(&bytes) != expected {
		return Err(format!(
			"{name} original length or complete commitment differs"
		));
	}
	Ok(bytes)
}

fn restore(root: &Path, intent: &Intent) -> Result<(bool, Vec<u8>)> {
	let candidate = checked(root, "candidate.f32", intent.hashes[1], WEIGHT_BYTES)?;
	let inverse = checked(root, "inverse.xor", intent.hashes[2], WEIGHT_BYTES)?;
	let parent: Vec<u8> = candidate.iter().zip(inverse).map(|(a, b)| a ^ b).collect();
	if digest(&parent) != intent.hashes[0] {
		return Err("inverse does not reconstruct exact parent bytes".into());
	}
	let working = read(&root.join("working.f32"), WEIGHT_BYTES)?;
	let current = digest(&working);
	if current != intent.hashes[0] && current != intent.hashes[1] {
		return Err("unexpected current research weight identity; no overwrite".into());
	}
	let restored_path = root.join("restored.f32");
	if restored_path.exists() {
		checked(root, "restored.f32", intent.hashes[0], WEIGHT_BYTES)?;
	} else {
		write_new(&restored_path, &parent)?;
	}
	let changed = current != intent.hashes[0];
	if changed {
		let pending = root.join("inverse.pending");
		if pending.exists() {
			if read(&pending, WEIGHT_BYTES)? != parent {
				return Err("interrupted inverse payload differs".into());
			}
		} else {
			write_new(&pending, &parent)?;
		}
		fs::rename(pending, root.join("working.f32")).map_err(|e| e.to_string())?;
		sync_dir(root)?;
	}
	checked(root, "working.f32", intent.hashes[0], WEIGHT_BYTES)?;
	Ok((changed, parent))
}

struct Observation {
	score: Hash,
	new_loss: f64,
	old_loss: f64,
	new_count: usize,
	old_count: usize,
	new_correct: usize,
	old_correct: usize,
}

impl Observation {
	fn json(&self) -> String {
		format!(
			"{{\"score_sha256\":\"{}\",\"new_nll\":{},\"old_nll\":{},\"new_count\":{},\"old_count\":{},\"new_correct\":{},\"old_correct\":{}}}",
			hex(&self.score),
			self.new_loss,
			self.old_loss,
			self.new_count,
			self.old_count,
			self.new_correct,
			self.old_correct
		)
	}
}

fn phase(root: &Path, intent: &Intent, name: &str, weights: &[u8]) -> Result<Observation> {
	intent.admit_forward()?;
	let data = checked(root, "input.bin", intent.hashes[3], DATA_BYTES)?;
	let input = decode_input(weights, &data)?;
	write_new(
		&root.join(format!("{name}.claim")),
		hex(&digest(&intent.bytes())).as_bytes(),
	)?;
	sync_dir(root)?;
	// A claim is written before work; a missing result cannot authorize replay.
	intent.admit_forward()?;
	let (_, scores) = metric::scores_only(&input)?;
	intent.admit_forward()?;
	let mut sums = [0.0; 2];
	let mut counts = [0; 2];
	let mut correct = [0; 2];
	let mut raw = Vec::with_capacity(scores.values.len() * 8);
	for (i, row) in scores.values.chunks_exact(C).enumerate() {
		let label = input.labels[i];
		let group = usize::from(label >= 36);
		let mut maximum = row[0];
		let mut argmax = 0;
		for (j, value) in row.iter().enumerate() {
			if *value > maximum {
				maximum = *value;
				argmax = j;
			}
		}
		let sum: f64 = row.iter().map(|x| (x - maximum).exp()).sum();
		sums[group] += maximum + sum.ln() - row[label];
		counts[group] += 1;
		correct[group] += usize::from(label == argmax);
		for value in row {
			raw.extend_from_slice(&value.to_le_bytes());
		}
	}
	if counts.contains(&0) {
		return Err("both original task partitions are required".into());
	}
	let observed = Observation {
		score: digest(&raw),
		new_loss: sums[0] / counts[0] as f64,
		old_loss: sums[1] / counts[1] as f64,
		new_count: counts[0],
		old_count: counts[1],
		new_correct: correct[0],
		old_correct: correct[1],
	};
	write_new(&root.join(format!("{name}.scores.f64")), &raw)?;
	write_new(
		&root.join(format!("{name}.result.json")),
		observed.json().as_bytes(),
	)?;
	sync_dir(root)?;
	Ok(observed)
}

fn quality(parent: &Observation, candidate: &Observation) -> bool {
	candidate.new_count == parent.new_count
		&& candidate.old_count == parent.old_count
		&& candidate.new_loss <= parent.new_loss - 0.10 + 1e-12
		&& candidate.old_loss <= parent.old_loss + 0.10 + 1e-12
		&& candidate.old_correct as f64 / candidate.old_count as f64
			>= parent.old_correct as f64 / parent.old_count as f64 - 0.02 - 1e-12
}

fn run(bundle: Bundle, root: &Path, stage_only: bool) -> Result<()> {
	let started = Instant::now();
	let (intent, _owner) = prepare(&bundle, root)?;
	if stage_only {
		println!(
			"{{\"status\":\"STAGED_PENDING_EVALUATION\",\"intent_sha256\":\"{}\",\"candidate_sha256\":\"{}\",\"forwards\":0,\"promotion\":false}}",
			hex(&digest(&intent.bytes())),
			hex(&intent.hashes[1])
		);
		return Ok(());
	}
	let evaluation = (|| -> Result<(Observation, Observation)> {
		let parent = phase(root, &intent, "parent", &bundle.parent)?;
		let candidate = checked(root, "working.f32", intent.hashes[1], WEIGHT_BYTES)?;
		let candidate = phase(root, &intent, "candidate", &candidate)?;
		Ok((parent, candidate))
	})();
	// Compensation runs after every evaluation outcome, including budget/error refusal.
	let restored = restore(root, &intent);
	let mut verification = None;
	if let Ok((_, bytes)) = &restored {
		if evaluation.is_ok() {
			verification = Some(phase(root, &intent, "restored", bytes));
		}
	}
	let mut passed = false;
	let mut complete = false;
	if let (Ok((parent, candidate)), Some(Ok(returned))) = (&evaluation, &verification) {
		complete = parent.score == returned.score
			&& parent.new_loss.to_bits() == returned.new_loss.to_bits()
			&& parent.old_loss.to_bits() == returned.old_loss.to_bits();
		passed = complete && quality(parent, candidate);
	}
	let status = if restored.is_err() {
		"UNKNOWN_INVERSE_UNCONFIRMED"
	} else if !complete {
		"UNKNOWN_AND_RESTORED"
	} else if passed {
		"QUALITY_PASSED_RESEARCH_RESTORED"
	} else {
		"QUALITY_REJECTED_AND_RESTORED"
	};
	let forwards = ["parent", "candidate", "restored"]
		.iter()
		.filter(|name| root.join(format!("{name}.claim")).exists())
		.count();
	let receipt = format!(
		"{{\"schema\":\"hepta.fixed-shared-head-research-transaction.v1\",\"status\":\"{status}\",\"seed\":{},\"intent_sha256\":\"{}\",\"parent_sha256\":\"{}\",\"candidate_sha256\":\"{}\",\"parent_function_sha256\":\"{}\",\"candidate_function_sha256\":\"{}\",\"research_quality_pass\":{passed},\"restored_bytes_verified\":{},\"restored_output_bit_equal\":{complete},\"model_forward_claims\":{forwards},\"gradient_evaluations\":0,\"optimizer_steps\":0,\"changed_words_allowed\":24576,\"generic_editor_limit_changed\":false,\"promotion\":false,\"full_native_encoder\":false,\"elapsed_seconds\":{}}}",
		intent.seed,
		hex(&digest(&intent.bytes())),
		hex(&intent.hashes[0]),
		hex(&intent.hashes[1]),
		hex(&intent.function(intent.hashes[0])),
		hex(&intent.function(intent.hashes[1])),
		restored.is_ok(),
		started.elapsed().as_secs_f64()
	);
	write_new(&root.join("result.json"), receipt.as_bytes())?;
	write_new(
		&root.join("result.sha256"),
		hex(&digest(receipt.as_bytes())).as_bytes(),
	)?;
	sync_dir(root)?;
	println!("{receipt}");
	if restored.is_err() {
		return Err("inverse could not be confirmed; explicit recovery required".into());
	}
	Ok(())
}

fn recover(root: &Path) -> Result<()> {
	if !fs::symlink_metadata(root)
		.map_err(|e| e.to_string())?
		.is_dir()
	{
		return Err("regular journal directory required".into());
	}
	let _owner = lock(root)?;
	let intent = Intent::load(root)?;
	let (changed, _) = restore(root, &intent)?;
	let same_executable = intent.hashes[6] == executable_hash()?;
	let capsule_verified = same_executable
		&& intent.hashes[7] == digest(include_bytes!("metric.rs"))
		&& checked(root, "input.bin", intent.hashes[3], DATA_BYTES).is_ok();
	println!(
		"{{\"schema\":\"hepta.fixed-shared-head-research-recovery.v1\",\"status\":\"EXACT_WEIGHT_INVERSE_VERIFIED\",\"intent_sha256\":\"{}\",\"restored_parent_sha256\":\"{}\",\"expected_original_function_sha256\":\"{}\",\"function_capsule_verified\":{capsule_verified},\"working_copy_changed\":{changed},\"same_original_executable\":{same_executable},\"source_bundle_read\":false,\"model_forwards\":0,\"promotion\":false}}",
		hex(&digest(&intent.bytes())),
		hex(&intent.hashes[0]),
		hex(&intent.function(intent.hashes[0]))
	);
	Ok(())
}

fn main_result() -> Result<()> {
	let args: Vec<String> = std::env::args().collect();
	match args.get(1).map(String::as_str) {
		Some("run" | "stage") if args.len()==5 => {
			let bundle=load_bundle(&PathBuf::from(&args[2]),parse_hash(&args[3])?)?;
			run(bundle,&PathBuf::from(&args[4]),args[1]=="stage")
		},
		Some("recover") if args.len()==3 => recover(&PathBuf::from(&args[2])),
		_ => Err("usage: shared-cosine-transaction run|stage BUNDLE EXPECTED_SHA NEW_JOURNAL; recover JOURNAL".into()),
	}
}

fn main() {
	if let Err(error) = main_result() {
		eprintln!("{error}");
		std::process::exit(1);
	}
}
