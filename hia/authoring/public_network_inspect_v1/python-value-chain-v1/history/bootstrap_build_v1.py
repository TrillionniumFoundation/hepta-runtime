#!/usr/bin/env python3
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import base64,hashlib,json,pathlib,subprocess,sys
base=pathlib.Path('/home/qq/hia-runtime-network-8a2b')
root=base/'network-python-value-v1'
root.mkdir(exist_ok=False)
author=root/'authoring'
author.mkdir()
files=json.load(sys.stdin)
assert set(files)=={'build.py','wire.pseudo','original_oracle_v3.py','retained-value.hepta','retained-value-composition.json'}
for name,f in files.items():
    assert pathlib.Path(name).name==name
    raw=base64.b64decode(f['data_base64'],validate=True)
    assert len(raw)==f['bytes'] and hashlib.sha256(raw).hexdigest()==f['sha256']
    (author/name).write_bytes(raw)
subprocess.run([sys.executable,'-I','-B',str(author/'build.py'),'--runtime',str(base/'source/hia'),'--hepta','/home/qq/hia-closure-8a2b-source-v2','--compiler',str(base/'native-compiler-v2/B3.image.bin'),'--text-owner',str(base/'network-collector-v1/native-build-v1/network_text_v1.hepta'),'--value-owner',str(author/'retained-value.hepta'),'--value-composition',str(author/'retained-value-composition.json'),'--output',str(root/'native-build-v1')],check=True,timeout=300)
