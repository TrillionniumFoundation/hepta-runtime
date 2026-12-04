#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
BASE=HERE.parent/'runtime-r8-bytes-inventory-v1'
def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
before=(BASE/'read-r8-fixed-bytes-inventory.yml').read_bytes()
assert pin(before)['git_blob']=='76886928494a9860468f60492e177e62de27c4ff'
text=before.decode();edits=[]
def change(old,new,count=1):
    global text
    assert text.count(old)==count,(old,text.count(old),count)
    text=text.replace(old,new);edits.append({'before':old,'after':new,'count':count})
reader=pin((HERE/'read_fixed_bytes_fragments.py').read_bytes())
tests=pin((HERE/'test_fixed_bytes_fragments.py').read_bytes())
change('name: Inventory fixed original bytes ZIP completely',
       'name: Read fixed original bytes ZIP with lossless fragments')
change('evidence/hia-r8-bytes-original-stream-inventory-20261204-a0c846c577cc-v1',
       'evidence/hia-r8-bytes-original-fragmented-readback-20261204-a0c846c577cc-v2')
change('name: Inventory one fixed bytes ZIP without interpreting results',
       'name: Read all fixed original bytes and reconstruct selected complete streams')
change('read_fixed_bytes_inventory.py','read_fixed_bytes_fragments.py',3)
change('test_fixed_bytes_inventory.py','test_fixed_bytes_fragments.py',3)
change('            .github/scripts/read_fixed_bytes_fragments.py\n',
       '            .github/scripts/read_fixed_bytes_fragments.py\n'
       '            .github/scripts/read_fixed_bytes_inventory.py\n')
change('9a9ef0f3a5fbd639fb4ffc83eb27db482141ca42b099ad3d787e71c2387dc3a9  .github/scripts/read_fixed_bytes_fragments.py',
       reader['sha256']+'  .github/scripts/read_fixed_bytes_fragments.py')
change('680f007208ac14231aff021325e729c75ac7197daeabcf8e6c88537baa176c2f  .github/scripts/test_fixed_bytes_fragments.py',
       tests['sha256']+'  .github/scripts/test_fixed_bytes_fragments.py')
change("' | sha256sum --check", "' '9a9ef0f3a5fbd639fb4ffc83eb27db482141ca42b099ad3d787e71c2387dc3a9  .github/scripts/read_fixed_bytes_inventory.py' | sha256sum --check")
change('Stream every original ZIP member and retain the complete inventory',
       'Stream every original member and retain exact full originals as gzip fragments')
change('Retain complete data-only inventory and unchanged API bindings',
       'Retain complete inventory original streams fragments and unchanged API bindings')
change('hia-fixed-original-bytes-stream-inventory-',
       'hia-fixed-original-bytes-fragmented-readback-')
inverse=text
for edit in reversed(edits):
    assert inverse.count(edit['after'])==edit['count'],edit['after']
    inverse=inverse.replace(edit['after'],edit['before'])
assert inverse.encode()==before
after=text.encode()
(HERE/'read-r8-fixed-bytes-fragments.yml').write_bytes(after)
(HERE/'workflow-exact-successor.json').write_text(json.dumps({'before':pin(before),'after':pin(after),
    'edits':edits,'whole_inverse_equal':True,'budgets_unchanged':{'controls_seconds':60,'cleanup_seconds':3,
    'reader_seconds':300,'job_minutes':10,'encoded_fragment_bytes':64<<20,'total_encoded_bytes':128<<20,
    'total_decoded_bytes':16<<30},'artifact_code_execution':False},sort_keys=True,indent=2)+'\n')
print(json.dumps({'workflow':pin(after),'reader':reader,'tests':tests,'edits':len(edits)},sort_keys=True))
