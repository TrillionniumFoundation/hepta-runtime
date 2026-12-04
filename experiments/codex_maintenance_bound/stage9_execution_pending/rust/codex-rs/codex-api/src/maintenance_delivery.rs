//! Complete original-byte delivery bundle for the independently checked MCP.
//! The receipt is written last by the caller; this pure constructor grants no
//! tool permission and does not create or replace a budget journal.
use crate::maintenance_http::Completion;
use crate::maintenance_http::WireEvidence;
use crate::maintenance_journal::CellIdentity;
use crate::maintenance_journal::Recovery;
use crate::maintenance_release::ReleaseError;
use crate::maintenance_release::strict_json;
use serde::Serialize;
use serde_json::Value;
use serde_json::json;
use sha2::Digest;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

const RECORD_LIMIT: usize = 8 * 1024 * 1024;
const JOURNAL_LIMIT: usize = 32 * 1024 * 1024;

pub(crate) fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

pub(crate) fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, ReleaseError> {
    let mut value = serde_json::to_value(value).map_err(|_| ReleaseError)?;
    value.sort_all_objects();
    serde_json::to_vec(&value).map_err(|_| ReleaseError)
}

fn same(left: &Value, right: &Value) -> Result<bool, ReleaseError> {
    Ok(canonical(left)? == canonical(right)?)
}

fn exact(value: &Value, fields: &[&str]) -> Result<(), ReleaseError> {
    let object = value.as_object().ok_or(ReleaseError)?;
    if object.len() != fields.len() || fields.iter().any(|key| !object.contains_key(*key)) {
        return Err(ReleaseError);
    }
    Ok(())
}

pub(crate) struct DeliveryBundle {
    pub(crate) files: BTreeMap<&'static str, Vec<u8>>,
    pub(crate) request_sequence: u64,
    pub(crate) completed_sequence: u64,
    pub(crate) cumulative_charge: u64,
}

/// Snapshot must be the live controller's checked_snapshot, not a separately
/// re-opened or synthesized journal. Its independent reader also verifies all
/// records, the original bytes, full schemas and exact tool permits.
pub(crate) fn construct(
    original: &[u8],
    identity: &CellIdentity,
    recovery: &Recovery,
    journal: &[u8],
    evidence: &WireEvidence,
    completion: &Completion,
) -> Result<DeliveryBundle, ReleaseError> {
    if recovery.unresolved_request
        || recovery.generation_admitted
        || recovery.completed_requests == 0
        || recovery.held_or_charged > 125_000
        || !evidence.count_attempted || !evidence.generation_attempted
        || !evidence.completed
        || evidence.failure.is_some()
        || journal.is_empty()
        || journal.len() > JOURNAL_LIMIT
        || journal.last() != Some(&b'\n')
    {
        return Err(ReleaseError);
    }
    let raw_request = strict_json(original, RECORD_LIMIT)?;
    let mut adapted = raw_request.clone();
    let fields = adapted.as_object_mut().ok_or(ReleaseError)?;
    fields.remove("client_metadata");
    fields.remove("stream_options");
    if !crate::maintenance_scope::maintenance_request_tools_match(&adapted["tools"]) {
        return Err(ReleaseError);
    }
    let expected_count = crate::maintenance_bound::CountRequest::new(adapted.clone())
        .map_err(|_| ReleaseError)?;
    let count_request = strict_json(&evidence.count_request_bytes, RECORD_LIMIT)?;
    let count_response = strict_json(&evidence.count_response, 65_536)?;
    let generation_request = strict_json(&evidence.generation_request_bytes, RECORD_LIMIT)?;
    if !same(&count_request, expected_count.count_body())?
        || !same(&count_request, evidence.count_request.as_ref().ok_or(ReleaseError)?)?
        || !same(&generation_request, evidence.generation_request.as_ref().ok_or(ReleaseError)?)?
    {
        return Err(ReleaseError);
    }

    let mut request: Option<Value> = None;
    let mut reserved: Option<Value> = None;
    let mut complete: Option<Value> = None;
    let mut response_ids = BTreeSet::new();
    let mut previous_elapsed = 0;
    let mut requests = 0;
    let mut completions = 0;
    for (index, raw) in journal[..journal.len() - 1].split(|byte| *byte == b'\n').enumerate() {
        let row = strict_json(raw, RECORD_LIMIT)?;
        exact(&row, &["sequence", "elapsed_ns", "event"])?;
        let elapsed = row["elapsed_ns"].as_u64().ok_or(ReleaseError)?;
        if row["sequence"].as_u64() != Some(index as u64)
            || elapsed < previous_elapsed
            || elapsed > 1_800_000_000_000
        {
            return Err(ReleaseError);
        }
        previous_elapsed = elapsed;
        let event = &row["event"];
        match event["kind"].as_str() {
            Some("claim") if index == 0 => {
                exact(event, &["kind", "identity"])?;
                if canonical(&event["identity"])? != canonical(identity)? {
                    return Err(ReleaseError);
                }
            }
            Some("request") if index > 0 => {
                exact(event, &["kind", "round", "original"])?;
                if request.is_some() && complete.is_none() {
                    return Err(ReleaseError);
                }
                requests += 1;
                request = Some(row);
                reserved = None;
                complete = None;
            }
            Some("reserved") if request.is_some() && reserved.is_none() && complete.is_none() => {
                exact(event, &["kind", "count", "wire_body", "maximum_charge"])?;
                reserved = Some(row);
            }
            Some("completed") if request.is_some() && reserved.is_some() && complete.is_none() => {
                exact(event, &["kind", "response_id", "usage", "conservative_charge"])?;
                let id = event["response_id"].as_str().filter(|id| !id.is_empty()).ok_or(ReleaseError)?;
                if !response_ids.insert(id.to_string()) {
                    return Err(ReleaseError);
                }
                completions += 1;
                complete = Some(row);
            }
            _ => return Err(ReleaseError),
        }
    }
    let request = request.ok_or(ReleaseError)?;
    let reserved = reserved.ok_or(ReleaseError)?;
    let complete = complete.ok_or(ReleaseError)?;
    if requests != completions
        || completions != recovery.completed_requests
        || complete["event"]["response_id"] != completion.response_id
        || complete["event"]["conservative_charge"].as_u64() != Some(completion.usage.conservative_charge)
        || !same(&complete["event"]["usage"], &completion.terminal_response["usage"])?
        || !same(&request["event"]["original"], &adapted)?
        || !same(&reserved["event"]["count"], &count_response)?
        || !same(&reserved["event"]["wire_body"], &generation_request)?
    {
        return Err(ReleaseError);
    }
    let request_sequence = request["sequence"].as_u64().ok_or(ReleaseError)?;
    let completed_sequence = complete["sequence"].as_u64().ok_or(ReleaseError)?;
    if completed_sequence != request_sequence + 2 {
        return Err(ReleaseError);
    }
    let mut files = BTreeMap::from([
        ("journal", journal.to_vec()),
        ("original_request", original.to_vec()),
        ("count_request", evidence.count_request_bytes.clone()),
        ("count_response", evidence.count_response.clone()),
        ("generation_request", evidence.generation_request_bytes.clone()),
        ("generation_response", evidence.generation_response.clone()),
    ]);
    let mut receipt = json!({
        "schema":"hepta.runtime.maintenance-execution-delivery.v1",
        "identity_sha256":digest(&canonical(identity)?),
        "adapted_request_sha256":digest(&canonical(&adapted)?),
        "journal_prefix_sha256":digest(journal),"journal_prefix_bytes":journal.len(),
        "request_sequence":request_sequence,"completed_sequence":completed_sequence,
        "response_id":completion.response_id,
        "observed_charge":completion.usage.conservative_charge,
        "cumulative_charge":recovery.held_or_charged,
        "completion_elapsed_ns":complete["elapsed_ns"]
    });
    for name in ["original_request", "count_request", "count_response",
        "generation_request", "generation_response"] {
        receipt[format!("{name}_sha256")] = json!(digest(files.get(name).ok_or(ReleaseError)?));
    }
    files.insert("receipt", canonical(&receipt)?);
    Ok(DeliveryBundle {
        files,
        request_sequence,
        completed_sequence,
        cumulative_charge: recovery.held_or_charged,
    })
}

#[cfg(test)]
#[path = "maintenance_delivery_tests.rs"]
mod tests;
