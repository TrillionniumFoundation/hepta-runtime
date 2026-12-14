"""Source-bound non-pickle readers for the fixed QVI checkpoint audit."""
from pathlib import Path
from fractions import Fraction
import datetime
import hashlib
import importlib.util
import io
import json
import os
import struct
import sys
import tarfile
import urllib.request
import zipfile
import numpy as np

FIXTURE = 'codex-rs/hepta-neuron/fixtures/hcsn_qvi/'
RESEARCH = 'research/hcsn_continuous_boundary/'
NATIVE = RESEARCH + 'audit/native_continuation/hcsn_qvi_native/'
TRAINING = RESEARCH + 'experiments/primary_training/'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True, allow_nan=False).encode()+b'\n')
        stream.flush()
        os.fsync(stream.fileno())

def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def download(url, maximum_bytes):
    request = urllib.request.Request(url, headers={'User-Agent': 'Hepta-QVI-frozen-research/1'})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(maximum_bytes+1)
    if len(data) > maximum_bytes:
        raise ValueError('download exceeds declared bound')
    return data

def fetch_sources(protocol, cache):
    records = []
    for item in protocol['source_bindings']:
        path = cache / item['path']
        data = path.read_bytes() if path.exists() else download(item['url'], item['bytes'])
        if len(data) != item['bytes'] or sha(data) != item['sha256']:
            raise ValueError('source identity mismatch: '+item['path'])
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(data)
        records.append(item.copy())
    return records

def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    spec.loader.exec_module(result)
    return result

def npz(data):
    with np.load(io.BytesIO(data), allow_pickle=False) as archive:
        return {name: archive[name].copy() for name in archive.files}

def verified_archives(cache):
    manifest = json.loads((cache / (TRAINING+'ARCHIVE_MANIFEST.json')).read_bytes())
    names = ['archives/training_seed271_initial.tar.gz', 'archives/training_seed271_anchor_resume.tar.gz']
    output, records = {}, []
    for name in names:
        spec = next(row for row in manifest if row['archive'] == name)
        data = (cache / (TRAINING+name)).read_bytes()
        if len(data) != spec['bytes'] or sha(data) != spec['sha256']:
            raise ValueError('training archive identity mismatch')
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            members = archive.getmembers()
            if any(not (m.isfile() or m.isdir()) for m in members):
                raise ValueError('unsupported archived member type')
            actual = {m.name: m for m in members if m.isfile()}
            expected = {m['path']: m for m in spec['members']}
            if set(actual) != set(expected) or len(actual) != sum(m.isfile() for m in members):
                raise ValueError('training archive member set mismatch')
            contents = {}
            for member_name, item in expected.items():
                raw = archive.extractfile(actual[member_name]).read()
                if len(raw) != item['bytes'] or sha(raw) != item['sha256']:
                    raise ValueError('archived member identity mismatch: '+member_name)
                contents[member_name] = raw
        output[name] = contents
        records.append(dict(archive=name, bytes=len(data), sha256=sha(data),
            verified_regular_members=len(contents),
            archived_launch=json.loads(contents['training/LAUNCH.json']),
            task_training_protocol=json.loads(contents['training/results/PROTOCOL.json']),
            data_provenance=json.loads(contents['training/DATA_PROVENANCE.json'])))
    return output, records

def unique_inputs(rows):
    xy = rows[:, :16].astype(np.float32).reshape(-1, 8, 2) / 50. - 1.
    change = np.concatenate((np.zeros_like(xy[:, :1]), np.diff(xy, axis=1)), axis=1)
    position = np.broadcast_to(np.linspace(-1, 1, 8, dtype=np.float32)[None, :, None], (*xy.shape[:2], 1))
    return np.concatenate((xy, change, position), axis=-1)

def feature_batches(oracle, params, unique, batch):
    features, logits = [], []
    maximum_mass_error, minimum_probability = 0., 1.
    for start in range(0, len(unique), batch):
        sequence = np.repeat(unique[start:start+batch], 10, axis=1).astype(np.float64)
        result = oracle.forward(params, sequence, arm='qvi', spacing=.05, age_cells=8)
        features.append(result['features'])
        logits.append(result['logits'])
        maximum_mass_error = max(maximum_mass_error, result['maximum_mass_error'])
        minimum_probability = min(minimum_probability, result['minimum_probability'])
    return np.concatenate(features), np.concatenate(logits), dict(
        maximum_mass_error=float(maximum_mass_error), minimum_probability=float(minimum_probability))

def require(condition, message):
    if not condition:
        raise ValueError(message)

def prepare_inputs(protocol, cache):
    binding = fetch_sources(protocol, cache)
    archives, archive_records = verified_archives(cache)
    initial = archives['archives/training_seed271_initial.tar.gz']
    resumed = archives['archives/training_seed271_anchor_resume.tar.gz']
    data_bytes = initial['training/data/pendigits_train_only.npz']
    split_bytes = initial['training/results/split.npz']
    require(sha(data_bytes) == protocol['data']['archive_train_only_sha256'], 'train data identity')
    require(sha(split_bytes) == protocol['data']['original_split_sha256'], 'split identity')
    require(split_bytes == resumed['training/results/split.npz'], 'resume split differs')
    require(data_bytes == resumed['training/data/pendigits_train_only.npz'], 'resume data differs')
    data = npz(data_bytes)
    require(list(data) == ['train'], 'train-only container has unexpected keys')
    rows, split = data['train'], npz(split_bytes)
    require(rows.shape == (7494,17), 'original train shape')
    require(set(split) == {'fit','validation'}, 'split key set')
    fit, dev = split['fit'], split['validation']
    require(fit.shape == (5999,) and dev.shape == (1495,), 'split lengths')
    require(np.array_equal(np.sort(np.r_[fit,dev]), np.arange(7494)), 'split is not a disjoint partition')
    require(np.isfinite(rows).all() and np.array_equal(rows, rows.astype(np.int64)), 'noninteger source row')
    require(np.all((rows[:,-1]>=0)&(rows[:,-1]<10)), 'invalid source label')
    unique = unique_inputs(rows[dev])
    labels = rows[dev,-1].astype(np.uint8)
    fixture = b'HCSNI01\0'+struct.pack('>3I',1495,8,10)+unique.astype('<f4').tobytes()+labels.tobytes()
    require(fixture == (cache/(FIXTURE+'development_inputs.bin')).read_bytes(), 'original dev input bytes differ')
    fmt = module(cache/(NATIVE+'model_format.py'), '_qvi_model_format')
    export = json.loads((cache/(FIXTURE+'TRAINED_EXPORT.json')).read_bytes())
    raw_source = initial['training/results/qvi_271_selected.npz']
    anchor_source = resumed['training/results/qvi_anchored_271_selected.npz']
    require(sha(raw_source)==export['raw_checkpoint_sha256'], 'raw selected checkpoint identity')
    require(sha(anchor_source)==export['anchored_checkpoint_sha256'], 'anchored selected checkpoint identity')
    raw, anchor = npz(raw_source), npz(anchor_source)
    parents = {}
    for name in protocol['parents']:
        raw_model = (cache/(FIXTURE+name+'.hcsnq')).read_bytes()
        params = fmt.decode(raw_model)
        require(fmt.encode(params)==raw_model, 'native model roundtrip failed')
        parents[name] = dict(bytes=raw_model, params=params)
    raw_params = {key:raw[key].astype(np.float64) for key in fmt.SHAPES}
    require(fmt.encode(raw_params)==parents['trained_raw']['bytes'], 'raw source to native export differs')
    anchored_params = parents['trained_anchored_folded']['params']
    core = {key:anchor['core.'+key].astype(np.float64) for key in fmt.SHAPES}
    require(fmt.encode(core)[198:806]==parents['trained_anchored_folded']['bytes'][198:806], 'anchored hidden76 differs')
    require(sha(anchor['anchor'].tobytes())==export['anchor_sha256_f32'], 'anchor identity differs')
    require(np.array_equal(anchor['scale'].astype(np.float64),np.asarray(export['scale'])), 'anchor scale differs')
    folded_w = core['readout']/anchor['scale'].astype(np.float64)[:,None]
    folded_b = core['offset']-np.asarray(export['phi_anchor_f64'])@folded_w
    fold_error = max(float(np.max(abs(folded_w-anchored_params['readout']))),float(np.max(abs(folded_b-anchored_params['offset']))))
    require(fold_error < 2e-10, 'declared anchored fold disagrees with native export')
    retained = {}
    for name, source, member in [
        ('trained_raw', initial, 'training/results/qvi_271_dev_predictions.npz'),
        ('trained_anchored_folded', resumed, 'training/results/qvi_anchored_271_dev_predictions.npz')]:
        matches = [(k,v) for k,v in source.items() if k==member]
        require(len(matches)==1, 'archived prediction member not unique: '+member)
        pred = npz(matches[0][1])
        require(np.array_equal(pred['labels'],labels), 'archived prediction labels differ')
        logits = pred['logits'].astype('<f4')
        packet = b'HCSNP01\0'+struct.pack('>2I',1495,10)+logits.tobytes()
        require(packet == (cache/(FIXTURE+name+'.torch_logits.bin')).read_bytes(), 'retained logits differ')
        retained[name] = dict(logits=logits.astype(np.float64), source_sha256=sha(matches[0][1]), member=matches[0][0])
    stats = {}
    for name,item in parents.items():
        stats[name] = dict(bytes=len(item['bytes']),sha256=sha(item['bytes']), parameters=166,
            header_sha256=sha(item['bytes'][:198]), hidden76_sha256=sha(item['bytes'][198:806]),
            fields={key:dict(shape=list(value.shape),dtype=str(value.dtype),count=value.size,
                minimum=float(value.min()),maximum=float(value.max())) for key,value in item['params'].items()})
    changed = np.frombuffer(parents['trained_raw']['bytes'][198:],dtype='<u8') != np.frombuffer(parents['trained_anchored_folded']['bytes'][198:],dtype='<u8')
    audit = dict(source_bindings=binding,archive_records=archive_records,models=stats,
        raw_to_anchored_changed_words=int(changed.sum()), raw_to_anchored_changed_hidden_words=int(changed[:76].sum()),
        original_training_date='2026-12-08',original_development_selected_parent_epochs=True,
        train_rows=7494,fit_rows=len(fit),development_rows=len(dev),official_test_read=False,
        data_sha256=sha(data_bytes),split_sha256=sha(split_bytes),
        anchored_fold_declared_phi_max_error=fold_error,
        retained_predictions={k:{x:v for x,v in item.items() if x!='logits'} for k,item in retained.items()})
    return dict(parents=parents,rows=rows,fit_indices=fit,dev_indices=dev,dev_unique=unique,
        dev_labels=labels,retained=retained,fmt=fmt,anchored_core=core,
        anchor_sequence=anchor['anchor'].astype(np.float64),declared_phi_anchor=np.asarray(export['phi_anchor_f64']),
        cache=cache,audit=audit)

def read_official_test(protocol, output, candidate_seal_sha256):
    seal_bytes = (output/'CANDIDATES_FROZEN.json').read_bytes()
    seal = json.loads(seal_bytes)
    require(sha(seal_bytes)==candidate_seal_sha256 and seal['all_eight_edits_frozen'], 'candidate seal missing')
    raw = download(protocol['data']['official_archive_url'],5*1024*1024)
    require(sha(raw)==protocol['data']['official_archive_sha256'], 'official archive identity')
    rows = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for name in protocol['data']['official_members']:
            matches = [n for n in archive.namelist() if Path(n).name==name]
            require(len(matches)==1,'official data member not unique')
            rows[name] = np.loadtxt(io.BytesIO(archive.read(matches[0])),delimiter=',',dtype=np.int64)
    require(rows['pendigits.tra'].shape==(7494,17) and rows['pendigits.tes'].shape==(3498,17),'official row count')
    require(np.all((rows['pendigits.tes'][:,-1]>=0)&(rows['pendigits.tes'][:,-1]<10)),'official test labels')
    return rows,dict(sha256=sha(raw),bytes=len(raw),candidate_seal_sha256=candidate_seal_sha256,
        read_after_candidate_seal=True,read_utc=utc(),previous_family_exposure=protocol['data']['official_test_role'])
