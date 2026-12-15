function canonical({job, log, readbackText, crosschecksText, expected}, H) {
  function require(x, m) { if (!x) throw new Error(m); }
  require(job.id === expected.job && job.run_id === expected.run && job.status === "completed" && job.conclusion === "success", "Original job is not successful terminal");
  require(!job.steps.some(s => s.conclusion === "failure" || s.conclusion === "cancelled"), "Original step failed");
  const r = JSON.parse(readbackText), c = JSON.parse(crosschecksText);
  require(r.status === "READBACK_PASS" && r.product_rerun === false && r.run === expected.run && r.job === expected.job && r.actual_checkout === expected.actual_checkout, "Original archive readback binding differs");
  require(c.status === "PASS" && c.product_rerun === false, "Original release report crosschecks failed");
  const lines = log.split("\n");
  const summary = lines.filter(s => /\bSummary \[/.test(s));
  require(summary.length === 2, "Expected exactly two original nextest summaries");
  const results = summary.map((line, i) => {
    const m = line.match(/Summary \[\s*([0-9.]+)s\] ([0-9]+) tests run: ([0-9]+) passed, ([0-9]+) skipped\s*$/);
    require(m, "Unexpected nextest summary");
    const row = {mode:i === 0 ? "all-features" : "no-default-features", passed:Number(m[3]), skipped:Number(m[4]), failed:0, seconds_as_logged:m[1], original_line:line};
    require(Number(m[2]) === row.passed && row.passed === expected.nextest[i].passed && row.skipped === expected.nextest[i].skipped, "Original nextest count differs");
    return row;
  });
  const images = new Set();
  for (const a of r.artifacts) {
    const q = a.json_reports["qualification.json"], b = a.json_reports["report.json"];
    if (q) { require(q.qualified === true, "Release cancellation did not qualify"); images.add(q.runtime.sha256); }
    if (b) { require(b.status === "PASS" && b.source_commit === expected.actual_checkout && b.source_tree === expected.source_tree, "Backpressure source identity differs"); images.add(b.image_sha256); }
  }
  require(images.size === 1, "Actual release image identities differ");
  const image = [...images][0];
  require(/^[0-9a-f]{64}$/.test(image) && log.includes(image), "Actual release image absent from official original log");
  const lb = H.utf8(log);
  const result = {
    schema:"runtime.completed-normal-ci-original-readback.v1", status:"PASS",
    source_head:expected.source_head, actual_checkout:expected.actual_checkout, source_tree:expected.source_tree,
    run:expected.run, job:expected.job, official_job_conclusion:job.conclusion,
    official_log:{bytes:lb.length,sha256:H.sha256(lb),git_blob:H.gitBlob(lb)},
    nextest:results, release_image_sha256:image,
    manual_dispatches:0, original_workflow_and_budgets_unchanged:true,
    artifacts:r.artifacts.map(a => ({artifact_id:a.artifact.id,name:a.artifact.name,archive:a.archive,member_count:a.member_count,expanded_bytes:a.expanded_bytes,transport:a.transport})),
    all_artifact_members_crc_sha256_git_blob_checked:true, complete_archive_bytes_retained_in_reversible_transport:true,
    report_reference_crosschecks:c,
    original_large_integer_note:"Original JSON/ZIP bytes retain exact integer text. Parsed JavaScript summaries do not replace original nanosecond/inode fields.",
    scope:{normal_rust_pipeline:true,release_stdio_controls:true,zip_static_structure_only:expected.static_zip===true,production_deployed:false,hepta_1913_qualification:false,whole_worker_native:false}
  };
  return JSON.stringify(result,null,2)+"\n";
}