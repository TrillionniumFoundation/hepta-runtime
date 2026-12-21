"""Read-only N2/qualification identity chain and raw byte inputs. No dot products."""
from pathlib import Path
import io
import zipfile
from io_support import need, parse, sha, stable_read

N2_KEY = 'wsp4f65-n1-terminal-native-storage-fullsafe-20261221-v1'
HEAD_KEY = 'wsp-exact-q147-h49-native-functional-20261221-4f65-v1'
GROUPS, STATES = 48139, 76984


def exact_pin(raw, pin):
    need(type(pin['bytes']) is int and len(raw) == pin['bytes'] and sha(raw) == pin['sha256'],
         'complete pinned bytes ' + str(pin.get('path', pin.get('name', ''))))
    return raw


def read_absolute(pin):
    return exact_pin(stable_read(pin['path'], min(pin['bytes'], 32 << 20)), pin)


def same_identity(a, b):
    return all(a[k] == b[k] for k in ('bytes', 'sha256'))


def artifact_map(items):
    need(type(items) is list and all(type(x) is dict for x in items), 'artifact records')
    result = {x['name']: x for x in items}
    need(len(result) == len(items), 'unique completed artifact names')
    return result


def normal_parent(parent, protocol_sha, key):
    need(parent['key'] == key and parent['protocol_sha256'] == protocol_sha,
         'original unique key/protocol binding')
    need(parent['child_reaped'] is True and type(parent['exit_code']) is int
         and parent['exit_code'] == 0 and parent['child_state'] == 'exited_and_reaped',
         'original child completed and reaped')
    need(parent['failure'] is None and parent['result_parse_error'] is None
         and parent['timed_out'] is False and parent['cleanup_errors'] == []
         and parent['unmatched_started_completed'] == []
         and parent['result_claims_complete_success'] is True
         and parent['work_accounting'] == 'complete_result_and_durable_intents',
         'original complete terminal without unknown work')


def load_originals(inventory):
    roles = inventory['input_roles']
    raw = {name: read_absolute(pin) for name, pin in roles.items()}
    json_roles = ('N2_PROTOCOL', 'N2_CLAIM', 'N2_PARENT', 'N2_RESULT', 'N2_REVIEW',
                  'SAFE_PROTOCOL', 'SAFE_PARENT', 'SAFE_RESULT', 'SAFE_REVIEW',
                  'HEAD_PROTOCOL', 'HEAD_RESULT', 'HEAD_PARENT', 'HEAD_REVIEW', 'HEAD_BUILD')
    obj = {name: parse(raw[name]) for name in json_roles}
    np, nc, parent, result, review = (obj[x] for x in
        ('N2_PROTOCOL', 'N2_CLAIM', 'N2_PARENT', 'N2_RESULT', 'N2_REVIEW'))
    normal_parent(parent, roles['N2_PROTOCOL']['sha256'], N2_KEY)
    need(np['scientific_key'] == nc['key'] == result['scientific_key'] == N2_KEY,
         'same saved N2 execution')
    need(nc['protocol_sha256'] == roles['N2_PROTOCOL']['sha256'], 'original claim protocol')
    need(result['scientific_completed'] is True and result['exit_code'] == 0
         and result['status'] == 'STORED_EXACT_FULL_SAFE_FAILED'
         and result['stored_original_contract_pass'] is True
         and result['original147_box_pass'] is True, 'original geometric pass and safety rejection')
    need(result['actual_NDU_or_deployment_admitted'] is False
         and result['no_original_numpy_head_or_NDU_admission'] is True,
         'no original floating Actor or quality admission')
    need(review['review_status'] == 'PASS_NEGATIVE_RESULT_VERIFIED'
         and review['scientific_key'] == N2_KEY
         and review['protocol_sha256'] == roles['N2_PROTOCOL']['sha256']
         and review['parent_sha256'] == roles['N2_PARENT']['sha256']
         and review['result_sha256'] == roles['N2_RESULT']['sha256']
         and review['candidate_sha256'] == roles['CANDIDATE_MODEL']['sha256'],
         'independent original N2 saved-output review')
    done = artifact_map(parent['artifacts'])
    retained = artifact_map(result['retained_scientific_files'])
    for name in ('Q147', 'Q147_LIFT', 'CANDIDATE_MODEL', 'SAVED_SCORES', 'GROUP_ACTIONS',
                 'STATE_ACTIONS', 'N2_RESULT'):
        filename = Path(roles[name]['path']).name
        need(same_identity(done[filename], roles[name]), 'completed parent artifact ' + name)
        if name != 'N2_RESULT':
            need(same_identity(retained[filename], roles[name]), 'retained worker artifact ' + name)
    need(same_identity(result['candidate'], roles['CANDIDATE_MODEL']), 'whole saved candidate')
    full = result['full_safe']
    need(full['checked'] is full['complete'] is True
         and full['all_groups_safe'] is full['all_rows_safe'] is False
         and full['groups'] == GROUPS and full['actual_state_membership_checks'] == STATES
         and full['unsafe_groups'] == 223 and full['unsafe_states'] == 289,
         'complete saved safety rejection retained')
    score = full['score_storage']
    need(same_identity(score, roles['SAVED_SCORES']) and score['scale_power'] == -1223
         and score['signed_slot_bytes'] == 176 and score['learned_actions'] == [1, 2, 3],
         'same signed score representation')
    need(result['counts']['full_safe_legal_comparisons'] == 136489,
         'original complete legal comparison count')
    need(same_identity(np['source_pins']['integer_head.py'], roles['INTEGER_HEAD_SOURCE']),
         'original exact-scoring source identity')
    for name in ('GROUP_RECORDS', 'SAFE_GROUPS', 'SAFE_ROWS', 'SAFE_PROTOCOL',
                 'SAFE_PARENT', 'SAFE_RESULT', 'SAFE_REVIEW'):
        need(same_identity(np['shared_inputs'][name], roles[name]), 'original N2 input ' + name)

    sp, parent_s, result_s, review_s = (obj[x] for x in
        ('SAFE_PROTOCOL', 'SAFE_PARENT', 'SAFE_RESULT', 'SAFE_REVIEW'))
    normal_parent(parent_s, roles['SAFE_PROTOCOL']['sha256'], sp['scientific_key'])
    need(result_s['scientific_completed'] is True and result_s['exit_code'] == 0
         and result_s['complete_groups'] == GROUPS and result_s['complete_states'] == STATES
         and result_s['original_required_allowed_retained'] is True,
         'complete original safety compilation')
    need(review_s['status'] == 'PASS' and review_s['unknown_work'] is False
         and review_s['scientific_protocol_sha256'] == roles['SAFE_PROTOCOL']['sha256']
         and same_identity(review_s['scientific_parent'], roles['SAFE_PARENT'])
         and same_identity(review_s['scientific_result'], roles['SAFE_RESULT']),
         'independent safe-mask source result review')
    need(same_identity(sp['source_pins']['extend_full_safe_actions.py'], roles['SAFE_GENERATOR_SOURCE']),
         'safe action construction source')
    sdone = artifact_map(parent_s['artifacts'])
    for name in ('SAFE_GROUPS', 'SAFE_ROWS', 'SAFE_RESULT'):
        need(same_identity(sdone[Path(roles[name]['path']).name], roles[name]),
             'original safe completed artifact ' + name)

    hp, hw, hparent, hreview = (obj[x] for x in
        ('HEAD_PROTOCOL', 'HEAD_RESULT', 'HEAD_PARENT', 'HEAD_REVIEW'))
    need(hp['execution_key'] == hw['execution_key'] == hparent['execution_key'] == HEAD_KEY,
         'qualified native key identity')
    need(hw['protocol_sha256'] == hparent['protocol_sha256'] == roles['HEAD_PROTOCOL']['sha256']
         and hw['passed'] is True and hparent['passed'] is True
         and hparent['child_returncode'] == 0 and hparent['failure'] is None
         and hparent['stop_reason'] is None and hparent['worker_terminal_complete'] is True
         and hparent['worker_result_schema_valid'] is True
         and hparent['immutable_inputs_verified_after_terminal'] is True,
         'native105 completed qualification')
    need(same_identity(hparent['worker_result'], roles['HEAD_RESULT'])
         and hw['kernel_sha256'] == roles['KERNEL']['sha256']
         and hw['kernel_bytes'] == roles['KERNEL']['bytes']
         and hp['generated_source']['sha256'] == roles['HIA_SOURCE']['sha256'],
         'qualified ELF and source causality')
    need(hreview['review_status'] == 'PASS_SAVED_105_NATIVE_OUTPUTS'
         and hreview['protocol_sha256'] == roles['HEAD_PROTOCOL']['sha256']
         and same_identity(hreview['author_parent'], roles['HEAD_PARENT'])
         and same_identity(hreview['author_worker'], roles['HEAD_RESULT'])
         and same_identity(hreview['qualified_kernel'], roles['KERNEL']),
         'independent native posterior')
    need(set(obj['HEAD_BUILD']['binary_inventory']['unresolved_imports']) <= {'abort', 'memset'},
         'qualified integer ELF imports')
    for name, pin in inventory['host_files'].items():
        need(pin == hp['host_files'][name], 'same qualified host role ' + name)
        read_absolute(pin)

    with zipfile.ZipFile(io.BytesIO(raw['GROUP_RECORDS'])) as z:
        names = z.namelist()
        need(len(names) == len(set(names)), 'unique original archive namespace')
        manifest_raw = z.read('MANIFEST.json')
        need(sha(manifest_raw) == inventory['group_archive_manifest_sha256'], 'frozen original manifest')
        manifest = parse(manifest_raw)
        need(manifest == inventory['group_archive_manifest']
             and set(names) == set(manifest) | {'MANIFEST.json'}, 'same complete original archive')
        # Do not parse TARGET_ROWS or old model/advantage/capture members.
        keys = exact_pin(z.read('GROUP_KEYS.raw406'), manifest['GROUP_KEYS.raw406'])
        row_map = exact_pin(z.read('ROW_TO_GROUP.u32le'), manifest['ROW_TO_GROUP.u32le'])
    need(len(keys) == GROUPS*406 and len(row_map) == STATES*4, 'full saved group layout')
    need(len(raw['SAFE_GROUPS']) == len(raw['GROUP_ACTIONS']) == GROUPS
         and len(raw['SAFE_ROWS']) == len(raw['STATE_ACTIONS']) == STATES
         and len(raw['Q147']) == 588 and len(raw['SAVED_SCORES']) == GROUPS*3*176,
         'complete stored arrays')
    provenance_roles = ('N2_PROTOCOL', 'N2_CLAIM', 'N2_PARENT', 'N2_RESULT', 'N2_REVIEW',
        'Q147', 'Q147_LIFT', 'CANDIDATE_MODEL', 'SAVED_SCORES', 'GROUP_ACTIONS', 'STATE_ACTIONS',
        'GROUP_RECORDS', 'SAFE_GROUPS', 'SAFE_ROWS', 'SAFE_PROTOCOL', 'SAFE_PARENT', 'SAFE_RESULT', 'SAFE_REVIEW')
    provenance = {name: {k: roles[name][k] for k in ('bytes', 'sha256')} for name in provenance_roles}
    provenance['selected_archive_members'] = {name: manifest[name] for name in
                                             ('GROUP_KEYS.raw406', 'ROW_TO_GROUP.u32le')}
    return dict(Q147=raw['Q147'], GROUP_KEYS=keys, GROUP_ALLOWED=raw['SAFE_GROUPS'],
                ROW_ALLOWED=raw['SAFE_ROWS'], ROW_MAP=row_map, SAVED_SCORES=raw['SAVED_SCORES'],
                SAVED_ACTIONS=raw['GROUP_ACTIONS'], SAVED_STATE_ACTIONS=raw['STATE_ACTIONS'],
                semantic_sha256=roles['INTEGER_HEAD_SOURCE']['sha256'], provenance=provenance,
                metadata_JSON_parses=len(json_roles)+1, original_files_verified=len(roles),
                qualified_host_files_verified=len(inventory['host_files']))
