/* Exercise the actual installer orchestration against isolated tool responses.
 * No MCP or configured host is contacted. Byte publication is in memory only. */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const directory = __dirname;
const loaded = spawnSync('python', [path.join(directory, 'load_inputs.py')], {encoding: 'utf8', maxBuffer: 2 * 1024 * 1024});
assert.equal(loaded.status, 0, loaded.stderr);
const input = JSON.parse(loaded.stdout);
const source = fs.readFileSync(path.join(directory, 'install_release.js'), 'utf8');
const install = new Function('return (' + source + ')')();
const sha = data => crypto.createHash('sha256').update(data).digest('hex');
const clone = value => JSON.parse(JSON.stringify(value));
const wrap = value => ({structuredContent: value});

async function scenario(fault) {
  const live = Object.fromEntries(Object.values(input.manifest.live_baseline).map((row, i) => [row.path,
    {path: row.path, sha256: row.sha256, version: 'original-' + i, mode: i === 0 ? 384 : 448,
     metadata: {uid: 1000, gid: 1000, link_count: 1, mode: i === 0 ? 384 : 448, xattr_names: [], xattr_sha256: {}}}]));
  const writes = [], starts = [], receipts = [];
  let serial = 0;
  const stageReceipt = {status: 'staged_verified', archive_sha256: input.manifest.archive_sha256,
    active_files_modified: false, old_releases_modified: false, provider_calls: false,
    staged_files: input.bundle_manifest.files};
  const raw = JSON.stringify(stageReceipt);
  const finalStage = {status: 'staged_verified', receipt_path: input.manifest.stage_receipt_path,
    receipt_sha256: sha(raw), receipt_bytes: Buffer.byteLength(raw)};
  if (fault === 'changed-baseline') live[input.manifest.live_baseline.registry.path].sha256 = '0'.repeat(64);
  const tools = {
    async exec_command() { return {exit_code: 0, output: JSON.stringify(input)}; },
    async apply_patch(text) { receipts.push(text); return {}; },
    async mcp__codex_apps__h_file_info({path}) { return wrap(clone(live[path])); },
    async mcp__codex_apps__h_process_start(args) {
      starts.push(args); return wrap({job: {id: args.args.includes('--verify-active') ? 'verify-job' : 'stage-job'}});
    },
    async mcp__codex_apps__h_process_status({job_id}) {
      const failed = (fault === 'stage-failed' && job_id === 'stage-job') || (fault === 'final-verify-failed' && job_id === 'verify-job');
      return wrap({state: failed ? 'failed' : 'succeeded', exit_code: failed ? 1 : 0, output_complete: true});
    },
    async mcp__codex_apps__h_process_read({job_id}) {
      const final = job_id === 'stage-job' ? finalStage : {status: 'verified', archive_sha256: input.manifest.archive_sha256,
        files_verified: 44, provider_calls: false, new_cloud_jobs: false};
      return wrap({stdout: {eof: true, text: JSON.stringify(final) + '\n'}, stderr: {eof: true, text: ''}});
    },
    async mcp__codex_apps__h_read_multiple_files() {
      if (fault === 'changed-after-stage') live[input.manifest.live_baseline.registry.path].sha256 = '1'.repeat(64);
      return wrap({files: [{text: raw, sha256: sha(raw), size: Buffer.byteLength(raw)}]});
    },
    async mcp__codex_apps__h_binary_write(args) {
      const next = writes.length;
      if ((fault === 'stale-first-cas' && next === 0) || (fault === 'router-cas-failed' && next === 1)
          || (fault === 'activation-cas-failed' && next === 2)) throw new Error('simulated expected_version rejection');
      assert.equal(args.expected_version, live[args.path].version);
      const bytes = Buffer.from(args.data_base64, 'base64');
      writes.push({...args, sha256: sha(bytes)});
      live[args.path] = {...live[args.path], sha256: sha(bytes), version: 'published-' + (++serial), size: bytes.length};
      return wrap({path: args.path, sha256: sha(bytes)});
    }
  };
  let result, error;
  try { result = await install(tools, () => {}, () => {}); } catch (caught) { error = caught; }
  return {result, error, writes, starts, receipts, live};
}

(async () => {
  const tests = [];
  let row = await scenario(null);
  assert.ifError(row.error); assert.equal(row.result.status, 'installed_and_verified');
  assert.deepEqual(row.writes.map(item => item.sha256), ['stage-registry.json', 'hepta-compute.entrypoint', 'activate-registry.json'].map(name => input.proposals[name].sha256));
  assert.equal(row.starts.length, 2); tests.push('ordered three-phase CAS success and final verification');
  for (const fault of ['changed-baseline', 'stage-failed', 'changed-after-stage', 'stale-first-cas']) {
    row = await scenario(fault); assert(row.error); assert.equal(row.writes.length, 0);
    assert(row.receipts.some(text => text.includes('stopped_for_reconciliation'))); tests.push(fault);
  }
  row = await scenario('router-cas-failed'); assert(row.error); assert.equal(row.writes.length, 1);
  assert.equal(row.live[input.manifest.live_baseline.registry.path].sha256, input.proposals['stage-registry.json'].sha256);
  assert.equal(row.live[input.manifest.live_baseline.router_entrypoint.path].sha256, input.manifest.live_baseline.router_entrypoint.sha256);
  tests.push('router failure preserves old control and no blind retry');
  row = await scenario('activation-cas-failed'); assert(row.error); assert.equal(row.writes.length, 2);
  assert.equal(row.live[input.manifest.live_baseline.registry.path].sha256, input.proposals['stage-registry.json'].sha256);
  tests.push('final registry failure leaves compatible router with old decoder unmodified');
  row = await scenario('final-verify-failed'); assert(row.error); assert.equal(row.writes.length, 3);
  assert.equal(row.live[input.manifest.live_baseline.registry.path].sha256, input.proposals['activate-registry.json'].sha256);
  tests.push('post-activation failure never restores an old decoder automatically');
  process.stdout.write(JSON.stringify({schema: 'pft.r7.installer-orchestration-synthetic.v1',
    tests: tests.length, passed: tests.length, real_runtime_calls: 0, source_sha256: sha(source), cases: tests}, null, 2) + '\n');
})().catch(error => { console.error(error); process.exitCode = 1; });
