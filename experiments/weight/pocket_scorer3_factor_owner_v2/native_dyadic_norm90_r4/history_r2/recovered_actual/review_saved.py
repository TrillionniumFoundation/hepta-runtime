"""Recover only the already sealed r2 archive; no model or SDK imports."""
import hashlib, json, os, sqlite3, time, zipfile
from pathlib import Path

START = time.monotonic()
ROOT = Path(__file__).resolve().parent
ARCHIVE = Path('/workspace/scratch/bd719729a748/wsp_recovered_custody/NORM90_R2_METADATA_AND_REJECTED_QUALIFICATION_20270101_bd7197.private.zip')
EXPECTED = '78c541dcc5dce5efba05eb98309044c6bbfde6db06b6f84a3a5dd5938fbab648'
def sha(b): return hashlib.sha256(b).hexdigest()
def need(x, message):
    if not x: raise RuntimeError(message)
def create(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())

raw = ARCHIVE.read_bytes()
need(len(raw) == 850180 and sha(raw) == EXPECTED, 'archive identity')
with zipfile.ZipFile(ARCHIVE) as z:
    need(len(z.infolist()) == 169 and z.testzip() is None, 'all CRC')
    manifest = json.loads(z.read('custody/MEMBER_MANIFEST.json'))
    rows = manifest['source_rows']
    need(len(rows) == manifest['source_files'] == 167, 'bound member count')
    total = 0
    for row in rows:
        b = z.read(row['path'])
        need(len(b) == row['bytes'] and sha(b) == row['sha256'], 'original member identity')
        total += len(b)
    need(total == manifest['source_bytes'] == 3731681, 'bound bytes')
    failure_raw = z.read('qualification/phase/FAILURE.private.json')
    outer_raw = z.read('qualification/external/EXTERNAL_TERMINAL.private.json')
    provider_raw = z.read('custody/PROVIDER_AND_SERVICE_OBSERVATIONS.private.json')
    failure, outer, provider = map(json.loads, (failure_raw, outer_raw, provider_raw))
    term = provider['provider_terminal']
    need(term['job_id'] == '1a2d10d8e2f-5600-70c' and term['exit_code'] == 1, 'original failed provider')
    need(all(term[k] for k in ('output_complete','output_durable','terminal_publication_confirmed')), 'original complete terminal')
    need(outer['all_target_children_known_terminal'] is None, 'preserve unknown outer field')
    need(failure['counts_finalized'] is False and failure['unreturned_entry_records'] == [], 'original failure scope')
    need(failure['VM_unconfirmed_case_upper_bound'] == failure['native_unconfirmed_case_upper_bound'] == 0, 'declared target upper bounds')
    counts = failure['counts_snapshot_lower_bounds']
    for k in ('compile_entries','native_runner_entries','reference_runner_entries','sdk_acquire_attempts','new_model_calls','new_training_steps'):
        need(counts[k] == 0, 'target counter')
    databases = {}
    for phase in ('metadata','qualification'):
        member = phase + '/phase/sdk_store/state.sqlite3'
        b = z.read(member)
        p = ROOT / (phase + '.saved.sqlite3')
        create(p, b)
        db = sqlite3.connect('file:' + str(p) + '?mode=ro&immutable=1', uri=True)
        db.execute('PRAGMA query_only=ON')
        need(db.execute('PRAGMA quick_check').fetchone() == ('ok',), 'SQL integrity')
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        permitted = ('artifacts','contexts','costs','leases','requests','slots','versions','execution_budgets')
        observed = {k: db.execute('SELECT count(*) FROM '+k).fetchone()[0] for k in permitted if k in tables}
        db.close()
        need(p.read_bytes() == b, 'saved SQL unchanged')
        databases[phase] = {'bytes':len(b),'sha256':sha(b),'quick_check':'ok','table_counts':observed,'read_only_immutable_local_copy':True}
    need(ARCHIVE.read_bytes() == raw, 'archive unchanged')
    result = {
        'schema':'hepta.norm90.r2-recovered-saved-root-review.v1',
        'status':'COMPLETED_SAVED_ONLY_RECOVERY_REVIEW',
        'original_qualification_status':'FAILED_CORE_CANDIDATE_ADMISSION',
        'archive':{'bytes':len(raw),'sha256':EXPECTED,'members':169,'manifest_bound_members':167,'manifest_bound_bytes':total,'all_bound_member_SHA_and_CRC_verified':True},
        'provider':{k:term[k] for k in ('job_id','state','exit_code','output_complete','output_durable','terminal_publication_confirmed','timed_out')},
        'request_digest':provider['provider_request_digest'],
        'original_failure':{'bytes':len(failure_raw),'sha256':sha(failure_raw),'exception':failure['exception'],'counts_finalized':False,'counts_snapshot_lower_bounds':counts,'VM_unconfirmed_case_upper_bound':0,'native_unconfirmed_case_upper_bound':0,'unreturned_entry_records':[], 'local_unknown_marker':failure['local_unknown_marker']},
        'outer':{'bytes':len(outer_raw),'sha256':sha(outer_raw),'worker_exit_code':outer['worker_exit_code'],'worker_reaped':outer['worker_reaped'],'original_all_target_children_known_terminal':None},
        'SQL':databases,
        'new_work':{'SDK_constructions':0,'compile_VM_native':0,'model_forward_training':0,'new_data_or_RNG':0,'saved_SQL_copies':2},
        'scope':'Saved artifact/counter/SQL recovery; no new historical cgroup claim; original failure and null retained.',
        'elapsed_before_result_fsync_s':time.monotonic()-START,
    }
    b = (json.dumps(result, sort_keys=True, ensure_ascii=False, indent=2)+'\n').encode()
    create(ROOT/'RECOVERED_ROOT_REVIEW.json', b)
    print(json.dumps({'result_bytes':len(b),'result_sha256':sha(b),'archive_bytes':len(raw),'manifest_members_verified':len(rows),'new_scientific_calls':0}))
