//! Durable, single-claim budget custody for one preregistered cell.
//!
//! An existing cell file is never reopened for generation. Recovery is read-only:
//! a crash, malformed record or partial append is HOLD, not a fresh allowance.
//! The parent driver must freeze the campaign directory and all sixteen cell
//! identities before provider admission; this module does not create campaigns.

use crate::maintenance_bound::CellBudget;
use crate::maintenance_bound::CountRequest;
use crate::maintenance_bound::Reservation;
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::time::Instant;

const MAX_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CellIdentity {
    pub(crate) campaign_sha256: String,
    pub(crate) cohort_sha256: String,
    pub(crate) task_index: u8,
    pub(crate) task_id: String,
    pub(crate) parent_commit: String,
    pub(crate) public_requirement_sha256: String,
    pub(crate) private_oracle_authority_sha256: String,
    pub(crate) runtime_commit: String,
    pub(crate) derived_cli_sha256: String,
    pub(crate) native_evaluator_sha256: String,
    pub(crate) arm: Arm,
    pub(crate) model: String,
    pub(crate) reasoning_effort: String,
    pub(crate) token_limit: u64,
    pub(crate) feedback_rounds: u8,
    pub(crate) work_seconds: u64,
    pub(crate) cleanup_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Arm {
    Ordinary,
    Ndu,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum JournalError {
    #[error("invalid frozen cell identity or private journal directory")]
    Identity,
    #[error("this cell is already claimed; generation cannot be resumed or reset")]
    AlreadyClaimed,
    #[error("journal I/O failed; the cell must hold")]
    Io,
    #[error("journal state or durable record is invalid")]
    State,
}

impl CellIdentity {
    fn validate(&self) -> Result<(), JournalError> {
        fn hex(value: &str, length: usize) -> bool {
            value.len() == length
                && value
                    .bytes()
                    .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
        }
        if self.model != "gpt-6.1-sol"
            || self.reasoning_effort != "high"
            || self.task_index >= 8
            || self.task_id.is_empty()
            || self.task_id.len() > 120
            || self.token_limit != 125_000
            || self.feedback_rounds != 4
            || self.work_seconds != 1800
            || self.cleanup_seconds != 3
            || !hex(&self.parent_commit, 40)
            || !hex(&self.runtime_commit, 40)
            || [
                &self.campaign_sha256,
                &self.cohort_sha256,
                &self.public_requirement_sha256,
                &self.private_oracle_authority_sha256,
                &self.derived_cli_sha256,
                &self.native_evaluator_sha256,
            ]
            .into_iter()
            .any(|v| !hex(v, 64))
        {
            return Err(JournalError::Identity);
        }
        Ok(())
    }

    fn filename(&self) -> String {
        let arm = match self.arm {
            Arm::Ordinary => "ordinary",
            Arm::Ndu => "ndu",
        };
        format!("task-{:02}-{arm}.jsonl", self.task_index)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    sequence: u64,
    elapsed_ns: u128,
    event: Event,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Claim {
        identity: CellIdentity,
    },
    Request {
        round: u8,
        original: Value,
    },
    Reserved {
        count: Value,
        wire_body: Value,
        maximum_charge: u64,
    },
    Completed {
        response_id: String,
        usage: Value,
        conservative_charge: u64,
    },
    Halted,
}

pub(crate) struct CellJournal {
    file: File,
    path: PathBuf,
    inode: (u64, u64),
    sequence: u64,
    bytes: u64,
    round: u8,
    state: Phase,
    charged: u64,
    held: u64,
    started: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Counting,
    Reserved,
    Halted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Recovery {
    pub(crate) held_or_charged: u64,
    pub(crate) completed_requests: u64,
    pub(crate) unresolved_request: bool,
    pub(crate) generation_admitted: bool,
}

fn private_directory(root: &Path) -> Result<(), JournalError> {
    let meta = fs::symlink_metadata(root).map_err(|_| JournalError::Io)?;
    let owner = fs::metadata("/proc/self")
        .map_err(|_| JournalError::Io)?
        .uid();
    if !root.is_absolute()
        || root.canonicalize().map_err(|_| JournalError::Io)? != root
        || !meta.is_dir()
        || meta.uid() != owner
        || meta.mode() & 0o077 != 0
    {
        return Err(JournalError::Identity);
    }
    Ok(())
}

impl CellJournal {
    pub(crate) fn claim(root: &Path, identity: CellIdentity) -> Result<Self, JournalError> {
        private_directory(root)?;
        identity.validate()?;
        let path = root.join(identity.filename());
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    JournalError::AlreadyClaimed
                } else {
                    JournalError::Io
                }
            })?;
        let meta = file.metadata().map_err(|_| JournalError::Io)?;
        let mut journal = Self {
            file,
            path,
            inode: (meta.dev(), meta.ino()),
            sequence: 0,
            bytes: 0,
            round: 0,
            state: Phase::Idle,
            charged: 0,
            held: 0,
            started: Instant::now(),
        };
        journal.append(Event::Claim { identity })?;
        // The durable claim must exist before any count or generation request.
        File::open(root)
            .and_then(|parent| parent.sync_all())
            .map_err(|_| JournalError::Io)?;
        Ok(journal)
    }

    fn append(&mut self, event: Event) -> Result<(), JournalError> {
        let meta = fs::symlink_metadata(&self.path).map_err(|_| JournalError::Io)?;
        if !meta.is_file()
            || (meta.dev(), meta.ino()) != self.inode
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
            || meta.len() != self.bytes
        {
            self.state = Phase::Halted;
            return Err(JournalError::State);
        }
        let record = Record {
            sequence: self.sequence,
            elapsed_ns: self.started.elapsed().as_nanos(),
            event,
        };
        let mut raw = serde_json::to_vec(&record).map_err(|_| JournalError::State)?;
        raw.push(b'\n');
        if raw.len() > MAX_RECORD_BYTES || self.bytes + raw.len() as u64 > MAX_JOURNAL_BYTES {
            self.state = Phase::Halted;
            return Err(JournalError::State);
        }
        if self
            .file
            .write_all(&raw)
            .and_then(|_| self.file.sync_all())
            .is_err()
        {
            self.state = Phase::Halted;
            return Err(JournalError::Io);
        }
        self.sequence += 1;
        self.bytes += raw.len() as u64;
        Ok(())
    }

    pub(crate) fn begin(&mut self, round: u8, original: &Value) -> Result<(), JournalError> {
        if self.state != Phase::Idle
            || round == 0
            || round > 4
            || round < self.round
            || round > self.round + 1
        {
            return Err(JournalError::State);
        }
        CountRequest::new(original.clone()).map_err(|_| JournalError::State)?;
        self.append(Event::Request {
            round,
            original: original.clone(),
        })?;
        self.round = round;
        self.state = Phase::Counting;
        Ok(())
    }

    pub(crate) fn reserve(
        &mut self,
        reservation: &Reservation,
        count: &Value,
    ) -> Result<(), JournalError> {
        if self.state != Phase::Counting || self.charged + reservation.maximum_charge() > 125_000 {
            return Err(JournalError::State);
        }
        self.append(Event::Reserved {
            count: count.clone(),
            wire_body: reservation.wire_body().clone(),
            maximum_charge: reservation.maximum_charge(),
        })?;
        self.held = reservation.maximum_charge();
        self.state = Phase::Reserved;
        Ok(())
    }

    pub(crate) fn complete(
        &mut self,
        response_id: &str,
        usage: &Value,
        charge: u64,
    ) -> Result<(), JournalError> {
        if self.state != Phase::Reserved || response_id.is_empty() || charge > self.held {
            return Err(JournalError::State);
        }
        self.append(Event::Completed {
            response_id: response_id.to_string(),
            usage: usage.clone(),
            conservative_charge: charge,
        })?;
        self.charged += charge;
        self.held = 0;
        self.state = Phase::Idle;
        Ok(())
    }

    pub(crate) fn halt(&mut self) -> Result<(), JournalError> {
        if self.state == Phase::Halted {
            return Ok(());
        }
        let result = self.append(Event::Halted);
        self.state = Phase::Halted;
        result
    }

    pub(crate) fn held_or_charged(&self) -> u64 {
        self.charged + self.held
    }

    pub(crate) fn checked_snapshot(
        &self,
        identity: &CellIdentity,
    ) -> Result<(Recovery, Vec<u8>), JournalError> {
        let metadata = fs::symlink_metadata(&self.path).map_err(|_| JournalError::Io)?;
        if (metadata.dev(), metadata.ino()) != self.inode
            || metadata.len() != self.bytes
            || !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
        {
            return Err(JournalError::State);
        }
        let (recovery, raw) = Self::recover_with_bytes(
            self.path.parent().ok_or(JournalError::State)?, identity
        )?;
        let after = fs::symlink_metadata(&self.path).map_err(|_| JournalError::Io)?;
        if (after.dev(), after.ino()) != self.inode
            || raw.len() as u64 != self.bytes
            || after.len() != self.bytes
            || recovery.held_or_charged != self.held_or_charged()
        {
            return Err(JournalError::State);
        }
        Ok((recovery, raw))
    }

    pub(crate) fn recover(root: &Path, expected: &CellIdentity) -> Result<Recovery, JournalError> {
        Self::recover_with_bytes(root, expected).map(|(recovery, _)| recovery)
    }

    /// Return the very bytes which were independently replayed, never a second
    /// read of a pathname after verification. This does not grant resumption.
    fn recover_with_bytes(
        root: &Path,
        expected: &CellIdentity,
    ) -> Result<(Recovery, Vec<u8>), JournalError> {
        private_directory(root)?;
        expected.validate()?;
        let path = root.join(expected.filename());
        let before = fs::symlink_metadata(&path).map_err(|_| JournalError::Io)?;
        if !before.is_file()
            || before.nlink() != 1
            || before.mode() & 0o077 != 0
            || before.len() > MAX_JOURNAL_BYTES
        {
            return Err(JournalError::State);
        }
        let mut file = File::open(&path).map_err(|_| JournalError::Io)?;
        let opened = file.metadata().map_err(|_| JournalError::Io)?;
        if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
            return Err(JournalError::State);
        }
        let mut raw = Vec::new();
        file.read_to_end(&mut raw).map_err(|_| JournalError::Io)?;
        let after = fs::symlink_metadata(&path).map_err(|_| JournalError::Io)?;
        if (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
        ) != (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
        ) || raw.is_empty()
            || raw.last() != Some(&b'\n')
            || raw.len() > MAX_JOURNAL_BYTES as usize
        {
            return Err(JournalError::State);
        }
        let mut budget = CellBudget::default();
        let mut current = None;
        let mut pending = None;
        let mut phase = Phase::Idle;
        let mut round = 0;
        let mut completed = 0;
        let mut claimed = false;
        for (index, line) in raw[..raw.len() - 1]
            .split(|byte| *byte == b'\n')
            .enumerate()
        {
            if line.len() > MAX_RECORD_BYTES {
                return Err(JournalError::State);
            }
            let record: Record = serde_json::from_slice(line).map_err(|_| JournalError::State)?;
            if record.sequence != index as u64 {
                return Err(JournalError::State);
            }
            match record.event {
                Event::Claim { identity } if index == 0 && identity == *expected => claimed = true,
                Event::Request {
                    round: next,
                    original,
                } if claimed
                    && phase == Phase::Idle
                    && next > 0
                    && next <= 4
                    && next >= round
                    && next <= round + 1 =>
                {
                    current = Some(CountRequest::new(original).map_err(|_| JournalError::State)?);
                    round = next;
                    phase = Phase::Counting;
                }
                Event::Reserved {
                    count,
                    wire_body,
                    maximum_charge,
                } if phase == Phase::Counting => {
                    let cap = wire_body["max_output_tokens"]
                        .as_u64()
                        .ok_or(JournalError::State)?;
                    let reservation = budget
                        .reserve(current.take().ok_or(JournalError::State)?, &count, cap)
                        .map_err(|_| JournalError::State)?;
                    if reservation.wire_body() != &wire_body
                        || reservation.maximum_charge() != maximum_charge
                    {
                        return Err(JournalError::State);
                    }
                    pending = Some(reservation);
                    phase = Phase::Reserved;
                }
                Event::Completed {
                    response_id,
                    usage,
                    conservative_charge,
                } if phase == Phase::Reserved => {
                    if response_id.is_empty() {
                        return Err(JournalError::State);
                    }
                    let usage = budget
                        .complete(&pending.take().ok_or(JournalError::State)?, &usage)
                        .map_err(|_| JournalError::State)?;
                    if usage.conservative_charge != conservative_charge {
                        return Err(JournalError::State);
                    }
                    completed += 1;
                    phase = Phase::Idle;
                }
                Event::Halted if claimed && phase != Phase::Halted => {
                    phase = Phase::Halted;
                    budget.abandon();
                }
                _ => return Err(JournalError::State),
            }
        }
        if !claimed {
            return Err(JournalError::State);
        }
        Ok((Recovery {
            held_or_charged: budget.held_or_charged(),
            completed_requests: completed,
            unresolved_request: phase != Phase::Idle,
            generation_admitted: false,
        }, raw))
    }
}

#[cfg(test)]
#[path = "maintenance_journal_tests.rs"]
pub(crate) mod tests;
