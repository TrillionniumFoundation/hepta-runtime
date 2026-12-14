async function installRelease(tools, emit, keep) {
  // Run only after this exact installer and package have been reviewed and frozen.
  // There is no provider dispatch, ledger rewrite, quota change, or automatic rollback.
  const root = "/workspace/scratch/bf5be3b6d2eb/runtime_release_audit";
  const host = "rog";
  const loaded = await tools.exec_command({
    cmd: "python runtime_release_audit/installer/load_inputs.py",
    workdir: "/workspace/scratch/bf5be3b6d2eb",
    max_output_tokens: 200000
  });
  if (loaded.exit_code !== 0) throw new Error("Installer inputs refused; inspect the existing attempt or frozen files.");
  const input = JSON.parse(loaded.output);
  const manifest = input.manifest;
  const journal = root + "/installation_receipts/" + manifest.operation_id;
  const canonical = value => {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  };
  const parse = result => {
    if (result?.isError) throw new Error("Runtime tool reported failure; original receipt retained.");
    if (result?.structuredContent) return result.structuredContent;
    return JSON.parse(result.content.find(item => item.type === "text").text);
  };
  let serial = 0;
  async function archive(label, value) {
    const filename = String(++serial).padStart(3, "0") + "-" + label + ".json";
    const body = JSON.stringify(value, null, 2) + "\n";
    const patch = "*** Begin Patch\n*** Add File: " + journal + "/" + filename + "\n"
      + body.trimEnd().split("\n").map(line => "+" + line).join("\n") + "\n*** End Patch";
    const result = await tools.apply_patch(patch);
    if (result?.isError) throw new Error("Could not persist the installer phase receipt.");
    keep("r7_release_install_last_phase", {journal, filename, value});
  }
  async function call(label, operation) {
    try {
      const raw = await operation();
      await archive(label, raw);
      return parse(raw);
    } catch (error) {
      await archive(label + "-exception", {error: String(error), automatic_retry: false, automatic_rollback: false});
      throw error;
    }
  }
  async function info(label, expected) {
    const result = await call(label, () => tools.mcp__codex_apps__h_file_info({host, path: expected.path}));
    if (result.sha256 !== expected.sha256 || typeof result.version !== "string") {
      throw new Error("Live file differs from the reviewed phase: " + expected.path);
    }
    return result;
  }
  async function baseline(label) {
    // Reads are independent; mutations below remain strictly sequential.
    const rows = await Promise.allSettled(Object.entries(manifest.live_baseline).map(async ([name, expected]) => {
      const raw = await tools.mcp__codex_apps__h_file_info({host, path: expected.path});
      return {name, expected, raw};
    }));
    const result = {};
    for (let index = 0; index < rows.length; index++) {
      const row = rows[index];
      if (row.status !== "fulfilled") {
        await archive(label + "-read-error-" + index, {error: String(row.reason)});
        throw new Error("A baseline read failed before activation.");
      }
      await archive(label + "-" + row.value.name, row.value.raw);
      const parsed = parse(row.value.raw);
      if (parsed.sha256 !== row.value.expected.sha256 || typeof parsed.version !== "string") {
        throw new Error("Reviewed baseline changed: " + row.value.name);
      }
      result[row.value.name] = parsed;
    }
    return result;
  }
  async function native(label, key, verifyOnly) {
    const args = ["-I", "-S", "-B", "-c", input.stage_source];
    if (verifyOnly) args.push("--verify-active");
    await archive(label + "-intent", {host, executable: "/usr/bin/python3", idempotency_key: key,
      stage_source_sha256: manifest.stage_source_sha256, archive_sha256: manifest.archive_sha256,
      argv_mode: verifyOnly ? "verify-active" : "create-immutable-only", resource_limits: manifest.resource_limits});
    const launched = await call(label + "-launch", () => tools.mcp__codex_apps__h_process_start({
      host, executable: "/usr/bin/python3", args, stdin: input.stage_request, idempotency_key: key,
      timeout_seconds: manifest.resource_limits.native_timeout_seconds,
      memory_max_bytes: manifest.resource_limits.memory_max_bytes,
      cpu_quota_percent: manifest.resource_limits.cpu_quota_percent, nice: 10
    }));
    const job = launched.job?.id;
    if (typeof job !== "string") throw new Error("No native job identity returned; preserve the launch and reconcile.");
    keep("r7_release_install_" + label + "_job", job);
    emit({phase: label, job_id: job, action: verifyOnly ? "Verifying active closure" : "Creating immutable release closure"});
    const deadline = Date.now() + 270000;
    let status;
    for (;;) {
      status = await call(label + "-status", () => tools.mcp__codex_apps__h_process_status({host, job_id: job}));
      if (["succeeded", "failed", "cancelled", "timed_out"].includes(status.state)) break;
      if (Date.now() > deadline) throw new Error("Native status remains nonterminal; reconcile the original identity before proceeding.");
      await new Promise(resolve => setTimeout(resolve, 5000));
    }
    const output = await call(label + "-output", () => tools.mcp__codex_apps__h_process_read({
      host, job_id: job, stdout_offset: 0, stderr_offset: 0, limit: 16384
    }));
    if (!output.stdout?.eof || !output.stderr?.eof) throw new Error("Native output needs additional pagination; stop before the next phase.");
    if (status.state !== "succeeded" || status.exit_code !== 0 || !status.output_complete) {
      throw new Error("Native verification failed; preserve its original output and remaining deployment state.");
    }
    const lines = output.stdout.text.trim().split("\n");
    return {job_id: job, status, output, final: JSON.parse(lines[lines.length - 1])};
  }
  async function replacePhase(label, target, expectedSha, proposalName) {
    const before = await info(label + "-before", {path: target, sha256: expectedSha});
    const proposal = input.proposals[proposalName];
    await archive(label + "-intent", {host, path: target, expected_version: before.version,
      expected_sha256: before.sha256, replacement_sha256: proposal.sha256, replacement_bytes: proposal.bytes,
      automatic_retry: false, original_releases_modified: false});
    await call(label + "-cas", () => tools.mcp__codex_apps__h_binary_write({
      host, path: target, expected_version: before.version, data_base64: proposal.data_base64
    }));
    const after = await info(label + "-after", {path: target, sha256: proposal.sha256});
    if (canonical(before.metadata) !== canonical(after.metadata) || before.mode !== after.mode) {
      throw new Error("Atomic publication metadata did not match the original; stop and inspect receipts.");
    }
    emit({phase: label, sha256: after.sha256, status: "published-and-verified"});
    return after;
  }
  await archive("installation-intent", {manifest, phase_order: manifest.phase_order,
    provider_dispatch: false, quota_policy_mutation: false, automatic_rollback: false});
  try {
    await baseline("initial-baseline");
    const staged = await native("stage", manifest.stage_job_key, false);
    if (staged.final.status !== "staged_verified" || staged.final.receipt_path !== manifest.stage_receipt_path) {
      throw new Error("Immutable staging receipt was not the expected one.");
    }
    const fetched = await call("stage-full-receipt", () => tools.mcp__codex_apps__h_read_multiple_files({
      host, paths: [manifest.stage_receipt_path], max_file_bytes: 65536, max_response_bytes: 131072
    }));
    const file = fetched.files[0];
    if (file.sha256 !== staged.final.receipt_sha256 || file.size !== staged.final.receipt_bytes) {
      throw new Error("Staging receipt byte binding mismatch.");
    }
    const receipt = JSON.parse(file.text);
    if (receipt.status !== "staged_verified" || receipt.archive_sha256 !== manifest.archive_sha256
        || receipt.active_files_modified || receipt.old_releases_modified || receipt.provider_calls
        || canonical(receipt.staged_files) !== canonical(input.bundle_manifest.files)) {
      throw new Error("Staging closure does not match the 44-file reviewed package.");
    }
    await baseline("post-stage-baseline");
    await replacePhase("stage-registry", manifest.live_baseline.registry.path,
      manifest.live_baseline.registry.sha256, "stage-registry.json");
    await replacePhase("activate-router", manifest.live_baseline.router_entrypoint.path,
      manifest.live_baseline.router_entrypoint.sha256, "hepta-compute.entrypoint");
    await replacePhase("activate-registry", manifest.live_baseline.registry.path,
      input.proposals["stage-registry.json"].sha256, "activate-registry.json");
    const verified = await native("verify", manifest.verify_job_key, true);
    if (verified.final.status !== "verified" || verified.final.archive_sha256 !== manifest.archive_sha256
        || verified.final.files_verified !== 44 || verified.final.provider_calls || verified.final.new_cloud_jobs) {
      throw new Error("Final actual-entrypoint verification did not pass its fixed contract.");
    }
    const complete = {status: "installed_and_verified", operation_id: manifest.operation_id,
      archive_sha256: manifest.archive_sha256, stage_job_id: staged.job_id, verify_job_id: verified.job_id,
      provider_calls: false, new_cloud_jobs: false, original_releases_modified: false,
      final_verification: verified.final, receipt_directory: journal};
    await archive("complete", complete);
    keep("r7_release_install_complete", complete);
    emit(complete);
    return complete;
  } catch (error) {
    await archive("stopped", {status: "stopped_for_reconciliation", error: String(error),
      automatic_retry: false, automatic_rollback: false,
      note: "Preserve native job and CAS receipts. Once v2 effects exist or are unknown, retain a v2-capable control; do not restore the old decoder."});
    throw error;
  }
}
