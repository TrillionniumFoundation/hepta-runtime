"""Pinned old72 loader. Does not open any historical480 activation output."""
from pathlib import Path
import hashlib
import json
import math
import struct
import os
import stat

OLD_MANIFEST_SHA = '275be5f17c125871fbc7cc319722336d00d0a53db55f8f86a9a0f92796284180'
LATEST_ADAPTER_SHA = '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
BASE_ID = '24a87544b623b73d2a94e8e7110c7e640e1b1d88f15f234540ef252a4ed29af7'


def unique_json(raw):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d: raise ValueError('DUPLICATE_JSON_KEY')
            d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs)


def read_stable(path, cap=4*1024*1024):
    p=Path(path)
    fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>cap:
            raise ValueError('INPUT_FILE_PROFILE')
        chunks=[];remaining=cap+1
        while remaining:
            data=os.read(fd,min(1024*1024,remaining))
            if not data:break
            chunks.append(data);remaining-=len(data)
        raw=b''.join(chunks);after=os.fstat(fd)
        attrs=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink','st_mode')
        if len(raw)>cap or any(getattr(before,k)!=getattr(after,k) for k in attrs):
            raise ValueError('INPUT_CHANGED_DURING_BOUNDED_READ')
        if len(raw)!=before.st_size:raise ValueError('INPUT_LENGTH_CHANGED')
    finally:os.close(fd)
    return raw


def read_pin(path, sha256, cap=4*1024*1024):
    raw=read_stable(path,cap)
    if hashlib.sha256(raw).hexdigest()!=sha256: raise ValueError('INPUT_SHA256')
    return raw


def member(root,name):
    if type(name) is not str or Path(name).name != name or name in ('','.','..'):
        raise ValueError('CAPTURE_MEMBER_NAME')
    return Path(root)/name


def load_old72(root, manifest_sha256=OLD_MANIFEST_SHA):
    if manifest_sha256 != OLD_MANIFEST_SHA: raise ValueError('ORIGINAL72_IDENTITY')
    root=Path(root)
    doc=unique_json(read_pin(root/'MANIFEST.json',manifest_sha256))
    if (doc.get('schema')!='wsp.laya.fixed72.activation_capture.v1'
            or doc.get('status')!='CAPTURE_COMPLETE_NOT_REPAIR'
            or doc.get('complete_row_receipts')!=72): raise ValueError('ORIGINAL72_STATUS')
    records={x['name']:x for x in doc['records']}
    if len(records)!=len(doc['records']) or len(records)!=937:
        raise ValueError('ORIGINAL72_RECORD_DOMAIN')
    def read_record(name):
        r=records[name];b=read_pin(member(root,name),r['sha256'])
        if len(b)!=r['bytes']: raise ValueError('CAPTURE_MEMBER_LENGTH')
        return b
    started=unique_json(read_record('STARTED.json'))
    binding=started['binding']
    if binding['adapter_sha256']!=LATEST_ADAPTER_SHA or binding['base_id']!=BASE_ID:
        raise ValueError('ORIGINAL72_MODEL_BINDING')
    rows=[]
    shapes={'scorer3_input':([1,7,768],21504),'scorer1_input':([1,7,768],21504),
            'act_input':([1,772],3088),'act2_input':([1,256],1024),
            'price_logits':([1,7],28),'action_logits':([1,2],8),
            'raw_price_probs':([1,7],28)}
    for i in range(72):
        row=unique_json(read_record(f'{i:03d}_receipt.json'))
        if row['index']!=i or row['kind']!=('PRICE' if i<32 else 'ACT'):
            raise ValueError('FIXED_32_40_ORDER')
        if type(row['target_class']) is not int or not 0<=row['target_class']<7:
            raise ValueError('PRICE_LABEL_DOMAIN')
        for k in ('kind','row_id','input_id'):
            if row[k]!=binding['ordered_rows'][i][k]:raise ValueError('ROW_BINDING')
        tensors={}
        for name,(shape,nbytes) in shapes.items():
            rec=row['tensors'][name]
            if rec['shape']!=shape or rec['dtype']!='torch.float32' or rec['byte_order']!='little':
                raise ValueError('F32_CAPTURE_SHAPE')
            raw=read_record(rec['name'])
            if len(raw)!=nbytes or not all(math.isfinite(x[0]) for x in struct.iter_unpack('<f',raw)):
                raise ValueError('F32_CAPTURE_WORDS')
            tensors[name]=raw
        mask=read_record(row['tensors']['input_marker_mask']['name'])
        if mask!=b'\x01'*7: raise ValueError('ALL_SEVEN_OPTIONS_REQUIRED')
        if read_record(row['tensors']['input_qtype']['name'])!=struct.pack('<q',0):
            raise ValueError('CHOICE_QTYPE_REQUIRED')
        rows.append({'metadata':row,'tensors':tensors})
    return {'rows':rows,'binding':binding,'manifest_sha256':manifest_sha256,
            'scientific_calls':0,'new480_output_files_opened':0}
