from pathlib import Path
import json,hashlib,tarfile,io,gzip,lzma,sys,time
started=time.monotonic();task=Path('/home/qian-qi/work/wsp-fit53-reference-owner-20261204-v1')
def sha(b):return hashlib.sha256(b).hexdigest()
old_raw=(task/'owner-evidence-v1.tar.gz').read_bytes();assert sha(old_raw)=='cab31535eb4476edf592d9a42561320fd7d0f6d4762da35c0c733fde5a46a618'
with tarfile.open(fileobj=io.BytesIO(old_raw),mode='r:gz') as t:
 entries={m.name:t.extractfile(m).read() for m in t.getmembers() if m.isfile()};assert len(entries)==92
manifest=json.loads(entries.pop('MANIFEST.json'))
for row in manifest['files']:assert sha(entries[row['path']])==row['sha256'] and len(entries[row['path']])==row['bytes']
wire_gzip=entries.pop('stdio-v1/RPC_TRANSCRIPT.json.gz');wire=gzip.decompress(wire_gzip)
result=json.loads(entries['stdio-v1/RESULT.json'])
assert sha(wire_gzip)==result['compressed_transcript_sha256'] and sha(wire)==result['transcript_sha256']
entries['stdio-v1/RPC_TRANSCRIPT.json']=wire
entries['ORIGINAL_PACKAGE_MANIFEST.json']=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
binding={'schema':'hepta.fit53-reference-owner-transport-representation.v1','original_compressed_package_sha256':sha(old_raw),'original_compressed_package_path':str(task/'owner-evidence-v1.tar.gz'),'original_gzip_path':'stdio-v1/RPC_TRANSCRIPT.json.gz','original_gzip_sha256':sha(wire_gzip),'delivered_exact_raw_path':'stdio-v1/RPC_TRANSCRIPT.json','delivered_exact_raw_sha256':sha(wire),'representation_change':'gzip decompression only; exact raw transcript bytes from the executed harness; original gzip/package remain unchanged on the observed host','all_other_original_members_byte_identical':True}
entries['TRANSPORT_BINDING.json']=(json.dumps(binding,sort_keys=True,indent=2)+'\n').encode()
newmanifest={'schema':'hepta.fit53-reference-owner-evidence-files.v2','files':[{'path':n,'bytes':len(b),'sha256':sha(b)} for n,b in sorted(entries.items())]}
manifest_raw=(json.dumps(newmanifest,sort_keys=True,indent=2)+'\n').encode();entries['MANIFEST.json']=manifest_raw
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w') as t:
 for n,b in sorted(entries.items()):
  info=tarfile.TarInfo(n);info.size=len(b);info.mode=0o600;info.mtime=0;t.addfile(info,io.BytesIO(b))
packed=lzma.compress(buf.getvalue(),format=lzma.FORMAT_XZ,preset=6);out=task/'owner-evidence-v2.tar.xz'
with out.open('xb') as f:f.write(packed)
r={'schema':'hepta.fit53-reference-owner-evidence-package.v2','path':str(out),'bytes':len(packed),'sha256':sha(packed),'manifest_sha256':sha(manifest_raw),'entry_count':len(entries),'uncompressed_member_bytes':sum(len(b) for b in entries.values()),'raw_transcript_sha256':sha(wire),'original_package_unchanged':sha((task/'owner-evidence-v1.tar.gz').read_bytes())==sha(old_raw),'wall_seconds':time.monotonic()-started}
(task/'EVIDENCE_PACKAGE_V2.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r))
