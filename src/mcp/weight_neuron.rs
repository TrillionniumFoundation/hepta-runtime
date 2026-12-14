// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Offline native source-to-settlement planning within existing weight custody.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
use anyhow::bail;
use anyhow::Result;
use rmcp::schemars;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PinnedSource {
	Path {
		/// Absolute regular file within configured controller workspace roots.
		path: String,
		/// Lowercase complete-file SHA-256, including every unselected tensor.
		expected_sha256: String,
	},
	Artifact {
		/// Existing verified weight artifact ID. Its manifest supplies the full hash.
		artifact_id: String,
	},
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstantContract {
	/// Explicitly map raw execution cash to clip(cash,-4,4) before native NDU.
	#[default]
	PreclippedCashInstant,
	/// Historical research extension allowing raw first cash outside native bounds.
	RawCashBeforeOuterClip,
	/// Reject any unbounded instant. No implicit clipping is performed.
	BoundedInstant,
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScorerOutputKind {
	/// Candidate planning and classification metrics use the uncalibrated scorer.
	#[default]
	Raw,
	/// Source-only evaluation has a separate, fully bound forecast operation.
	DeployedV8,
}
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceForecastInputs {
	/// Original candidate.json, including its immutable 16..32 training receipts.
	pub metadata: PinnedSource,
	/// Original v3 profile JSON retaining its original numeric spellings.
	pub profile: PinnedSource,
}
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NeuronPlanParams {
	pub base: PinnedSource,
	pub adapter: PinnedSource,
	/// Bound W18NDU01 packet with past post-LayerNorm inputs and separate outcomes.
	pub panel: PinnedSource,
	#[serde(default)]
	pub scorer_output_kind: ScorerOutputKind,
	/// Optional source dependency only; never transferred to an edited adapter.
	#[serde(default)]
	pub source_forecast: Option<SourceForecastInputs>,
	#[serde(default)]
	pub objective: InstantContract,
	/// Include the finite B law and exact hinge representation, within response cap.
	#[serde(default)]
	pub include_audit: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NeuronSourceForecastParams {
	pub base: PinnedSource,
	pub adapter: PinnedSource,
	pub panel: PinnedSource,
	pub source_forecast: SourceForecastInputs,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
mod supported {
	use super::*;
	use anyhow::{ensure, Context};
	use hepta_weight_neuron::{analyze, forecast::V3Profile, pwl::Objective, Identities};
	use std::{
		path::{Path, PathBuf},
		sync::{Arc, OnceLock},
	};
	use tokio::{io::AsyncReadExt, sync::Semaphore};
	static OPERATIONS: OnceLock<Arc<Semaphore>> = OnceLock::new();

	fn compact(mut value: serde_json::Value) -> serde_json::Value {
		// The native CLI retains complete trajectory tables. The MCP default exposes
		// every arm's risk summary without multiplying twelve daily tables per arm.
		for key in ["arms", "controls"] {
			if let Some(arms) = value.get_mut(key).and_then(serde_json::Value::as_array_mut) {
				for arm in arms {
					if let Some(phases) = arm
						.get_mut("evaluations")
						.and_then(serde_json::Value::as_object_mut)
					{
						for result in phases.values_mut() {
							let nominal = result
								.get("scenarios")
								.and_then(serde_json::Value::as_array)
								.and_then(|s| {
									s.iter().find(|s| s["lag_ms"] == 250 && s["fee"] == 0.1)
								})
								.cloned();
							if let Some(fields) = result.as_object_mut() {
								fields.remove("scenarios");
								if let Some(mut nominal) = nominal {
									if let Some(fields) = nominal.as_object_mut() {
										fields.remove("daily");
									}
									fields.insert("nominal".into(), nominal);
								}
							}
						}
					}
				}
			}
		}
		if let Some(rows) = value
			.get_mut("label_quality")
			.and_then(serde_json::Value::as_array_mut)
		{
			for row in rows {
				if let Some(scores) = row
					.get_mut("scores")
					.and_then(serde_json::Value::as_object_mut)
				{
					for score in scores.values_mut() {
						if let Some(fields) = score.as_object_mut() {
							fields.remove("daily");
						}
					}
				}
			}
		}
		if let Some(scores) = value
			.get_mut("constant_quality")
			.and_then(serde_json::Value::as_object_mut)
		{
			for score in scores.values_mut() {
				if let Some(fields) = score.as_object_mut() {
					fields.remove("daily");
				}
			}
		}
		if let Some(phases) = value
			.get_mut("frozen_policy_counterfactual_diagnostics")
			.and_then(serde_json::Value::as_array_mut)
		{
			for phase in phases {
				let mut actions = std::collections::BTreeMap::<i64, [f64; 7]>::new();
				if let Some(rows) = phase
					.get("daily_state_action")
					.and_then(serde_json::Value::as_array)
				{
					for row in rows {
						let Some(action) = row["action"].as_i64() else {
							continue;
						};
						let a = actions.entry(action).or_default();
						for (i, key) in [
							"n",
							"known",
							"residual_low_sum",
							"residual_high_sum",
							"known_residual_sum",
							"known_predicted_sum",
							"known_observed_target_sum",
						]
						.into_iter()
						.enumerate()
						{
							a[i] += row[key].as_f64().unwrap_or(0.);
						}
					}
				}
				if let Some(fields) = phase.as_object_mut() {
					fields.remove("daily_state_action");
					fields.insert("by_action".into(),serde_json::json!(actions.into_iter().map(|(action,v)|serde_json::json!({"action":action,"n":v[0]as usize,"known":v[1]as usize,"residual_low_sum":v[2],"residual_high_sum":v[3],"known_residual_sum":v[4],"known_predicted_sum":v[5],"known_observed_target_sum":v[6]})).collect::<Vec<_>>()));
				}
			}
		}
		value
	}

	async fn open(
		source: &PinnedSource,
		roots: &[PathBuf],
		state: &Path,
		max: u64,
	) -> Result<(tokio::fs::File, std::fs::Metadata, String)> {
		let (file, meta, sha) = match source {
			PinnedSource::Path {
				path,
				expected_sha256,
			} => {
				ensure!(
					hepta_weight_neuron::panel::hash_text(expected_sha256),
					"complete source hash syntax"
				);
				ensure!(
					!Path::new(path).starts_with(state),
					"runtime state requires a verified artifact ID"
				);
				let (file, meta) =
					crate::mcp::rea_files::open_confined(Path::new(path), roots).await?;
				(file, meta, expected_sha256.clone())
			}
			PinnedSource::Artifact { artifact_id } => {
				crate::mcp::weight_artifact::open_pinned_artifact(artifact_id, state).await?
			}
		};
		ensure!(
			meta.is_file() && meta.len() <= max,
			"source file exceeds native operation limit"
		);
		Ok((file, meta, sha))
	}
	async fn read(
		source: &PinnedSource,
		roots: &[PathBuf],
		state: &Path,
		max: u64,
	) -> Result<(Vec<u8>, String)> {
		let (mut file, before, sha) = open(source, roots, state, max).await?;
		let mut b = Vec::with_capacity(before.len() as usize);
		(&mut file)
			.take(max + 1)
			.read_to_end(&mut b)
			.await
			.context("read pinned neuron input")?;
		ensure!(
			b.len() as u64 == before.len(),
			"input size changed while captured"
		);
		crate::mcp::rea_files::ensure_unchanged(&before, &file.metadata().await?)?;
		ensure!(
			hepta_weight_neuron::model::digest(&b) == sha,
			"complete input identity differs"
		);
		Ok((b, sha))
	}
	pub(super) async fn with_roots(
		params: NeuronPlanParams,
		roots: &[PathBuf],
		state: &Path,
	) -> Result<String> {
		ensure!(matches!(params.scorer_output_kind,ScorerOutputKind::Raw),
			"weight_neuron_plan accepts raw scorer research only; use weight_neuron_source_forecast for the bound original deployed_v8 source; edited adapters require their own calibration");
		let permit = OPERATIONS
			.get_or_init(|| Arc::new(Semaphore::new(1)))
			.clone()
			.try_acquire_owned()
			.context("native neuron planner already occupied")?;
		let (base, before, base_sha) =
			open(&params.base, roots, state, 2 * 1024 * 1024 * 1024).await?;
		let (adapter, adapter_sha) = read(&params.adapter, roots, state, 9988).await?;
		let (packet, panel_sha) = read(&params.panel, roots, state, 64 * 1024 * 1024).await?;
		let forecast_bytes = if let Some(inputs) = &params.source_forecast {
			Some((
				read(&inputs.profile, roots, state, 65_536).await?.0,
				read(&inputs.metadata, roots, state, 2 * 1024 * 1024)
					.await?
					.0,
			))
		} else {
			None
		};
		let mut base = base.into_std().await;
		let ids = Identities {
			base_sha256: base_sha,
			adapter_sha256: adapter_sha,
			panel_sha256: panel_sha,
			objective: match params.objective {
				InstantContract::PreclippedCashInstant => Objective::PreclippedCashInstant,
				InstantContract::RawCashBeforeOuterClip => Objective::RawCashBeforeOuterClip,
				InstantContract::BoundedInstant => Objective::BoundedInstant,
			},
		};
		tokio::task::spawn_blocking(move||{
   let _permit=permit;
   let mut forecast_dependency=if let Some((profile,metadata))=forecast_bytes {
    V3Profile::parse(&profile,&ids.adapter_sha256)?.bind_metadata(&metadata)?
   }else{serde_json::json!({"status":"not_provided","source_profile_verified":false})};
   let output=analyze(&mut base,&adapter,&packet,&ids)?;
   crate::mcp::rea_files::ensure_unchanged(&before,&base.metadata()?)?;
   let mut edits=Vec::new();
   for j in 0..hepta_weight_neuron::model::D{
    let p=hepta_weight_neuron::model::A_START+j*4;
    if adapter[p..p+4]!=output.candidate_bytes[p..p+4]{
     edits.push(crate::mcp::weight_tensor::ExactElementEdit{index:j as u64,expected_hex:adapter[p..p+4].iter().map(|b|format!("{b:02x}")).collect(),replacement_hex:output.candidate_bytes[p..p+4].iter().map(|b|format!("{b:02x}")).collect()});
    }
   }
   let candidate_sha=hepta_weight_neuron::model::digest(&output.candidate_bytes);
   forecast_dependency["selected_adapter_sha256"]=serde_json::json!(candidate_sha);
   forecast_dependency["selected_adapter_matches_source_profile"]=serde_json::json!(forecast_dependency["source_adapter_sha256"]==candidate_sha);
   forecast_dependency["edited_candidate_profile_inheritance_allowed"]=serde_json::json!(false);
   forecast_dependency["profile_evaluated_by_this_plan"]=serde_json::json!(false);
   let plan_binding=serde_json::json!({"core_receipt_sha256":output.report["receipt_sha256"],"scorer_output_kind":"raw","forecast_dependency":forecast_dependency});
   let plan_receipt_sha=hepta_weight_neuron::model::digest(&serde_json::to_vec(&plan_binding)?);
   let result=serde_json::json!({"schema":"hepta.weight.neuron-plan.v1","scorer_output_kind":"raw","plan_receipt_sha256":plan_receipt_sha,"forecast_dependency":forecast_dependency,"runtime_manifest_sha256":hepta_weight_neuron::model::digest(include_bytes!("../../Cargo.toml")),"runtime_lock_sha256":hepta_weight_neuron::model::digest(include_bytes!("../../Cargo.lock")),"route_source_sha256":hepta_weight_neuron::model::digest(include_bytes!("weight_neuron.rs")),"inputs":params,"result_detail":"summary; selected full audit is optional","result":compact(output.report),"proposal":{"scorer_output_kind":"raw","deployment_profile_inherited":false,"source_sha256":ids.adapter_sha256,"candidate_sha256":hepta_weight_neuron::model::digest(&output.candidate_bytes),"tensor_name":"model.scorer.3.A","edits":edits},"audit":if params.include_audit{Some(output.audit)}else{None},"production_eligible":false,"source_modified":false});
   let text=serde_json::to_string(&result)?;
   ensure!(text.len()<=crate::utils::truncation::MAX_RESULT_BYTES,"native neuron result exceeds transport cap; omit audit");
   Ok(text)
  }).await.context("native neuron worker failed")?
	}
	pub(super) async fn source_forecast_with_roots(
		params: NeuronSourceForecastParams,
		roots: &[PathBuf],
		state: &Path,
	) -> Result<String> {
		let permit = OPERATIONS
			.get_or_init(|| Arc::new(Semaphore::new(1)))
			.clone()
			.try_acquire_owned()
			.context("native neuron planner already occupied")?;
		let (base, before, base_sha) =
			open(&params.base, roots, state, 2 * 1024 * 1024 * 1024).await?;
		let (adapter, adapter_sha) = read(&params.adapter, roots, state, 9988).await?;
		let (packet, panel_sha) = read(&params.panel, roots, state, 64 * 1024 * 1024).await?;
		let (profile, profile_sha) =
			read(&params.source_forecast.profile, roots, state, 65_536).await?;
		let (metadata, metadata_sha) = read(
			&params.source_forecast.metadata,
			roots,
			state,
			2 * 1024 * 1024,
		)
		.await?;
		let mut base = base.into_std().await;
		tokio::task::spawn_blocking(move|| {
			let _permit=permit;
			let profile=V3Profile::parse(&profile,&adapter_sha)?;
			let dependency=profile.bind_metadata(&metadata)?;
			let panel=hepta_weight_neuron::panel::Panel::parse(&packet,&panel_sha)?;
			hepta_weight_neuron::model::validate_image(&adapter,&adapter_sha)?;
			ensure!(panel.meta.base_sha256==base_sha&&panel.meta.adapter_sha256==adapter_sha,"forecast cross-source binding");
			let scorer=hepta_weight_neuron::model::Scorer::capture_file(&mut base,&base_sha)?;
			let hidden=scorer.hidden(&adapter,&panel.x)?;
			let logits=scorer.forward(&adapter,&hidden)?;
			let evaluation=profile.evaluate_source(&panel,&logits,&adapter_sha)?;
			crate::mcp::rea_files::ensure_unchanged(&before,&base.metadata()?)?;
			let binding=serde_json::json!({"base_sha256":base_sha,"adapter_sha256":adapter_sha,
				"panel_sha256":panel_sha,"profile_sha256":profile_sha,"metadata_sha256":metadata_sha,
				"post_layernorm_sha256":panel.meta.x_sha256,"core_source_sha256":hepta_weight_neuron::implementation_sha256(),
				"route_source_sha256":hepta_weight_neuron::model::digest(include_bytes!("weight_neuron.rs")),
				"source_forecast_dependency":dependency,"evaluation":evaluation});
			let result=serde_json::json!({"schema":"hepta.weight.neuron-source-forecast.v1","scorer_output_kind":"deployed_v8",
				"receipt_sha256":hepta_weight_neuron::model::digest(&serde_json::to_vec(&binding)?),"binding":binding,
				"source_modified":false,"production_eligible":false,"profile_refitted":false,
				"candidate_edits_created":false,"encoder_rerun":false});
			let text=serde_json::to_string(&result)?;
			ensure!(text.len()<=crate::utils::truncation::MAX_RESULT_BYTES,"source forecast result cap");
			Ok(text)
		}).await.context("native source forecast worker failed")?
	}
}

pub async fn plan(params: NeuronPlanParams) -> Result<String> {
	#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
	{
		let config = super::runtime::runtime_config()?;
		supported::with_roots(
			params,
			&config.controller_workspace_roots,
			&config.state_dir,
		)
		.await
	}
	#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
	{
		let _ = params;
		bail!("native neuron HIA kernels are supported only on Linux x86_64 GNU")
	}
}
pub async fn source_forecast(params: NeuronSourceForecastParams) -> Result<String> {
	#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
	{
		let config = super::runtime::runtime_config()?;
		supported::source_forecast_with_roots(
			params,
			&config.controller_workspace_roots,
			&config.state_dir,
		)
		.await
	}
	#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
	{
		let _ = params;
		bail!("native source forecast is supported only on Linux x86_64 GNU")
	}
}
#[cfg(all(test, target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
#[path = "weight_neuron_tests.rs"]
mod weight_neuron_tests;
