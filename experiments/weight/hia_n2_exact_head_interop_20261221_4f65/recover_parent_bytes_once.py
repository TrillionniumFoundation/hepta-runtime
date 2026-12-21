"""Recover known JSON bytes from complete observed stdout, never replay native work."""
from pathlib import Path
import hashlib,json,os,time
R=Path(__file__).resolve().parent; start=time.process_time()
raw=(R/'NATIVE_ACTUAL_TOOL_RECEIPTS.json').read_bytes(); source=json.loads(raw)
if source['terminal']['exit_code']!=0:raise RuntimeError('original normal tool completion required')
value=json.loads(source['terminal']['output'])
parent=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()+b'\n'
digest=hashlib.sha256(parent).hexdigest()
if len(parent)!=3196 or digest!='9b09732dc7d29ff6df58f82c97147c7011a9d6e6d1a8b5de5a897f392c52ef61':
 raise RuntimeError('single known serialization did not exactly recover observed original pin; do not guess')
out=R/'recovered_exact_bytes';out.mkdir()
def save(name,b):
 with (out/name).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
save('LAUNCH_RESULT.json',parent)
receipt=dict(status='RECOVERED_EXACT_BYTES_MATCHING_PRELOSS_PIN',original_observed_sha256=digest,
 source_tool_receipt_sha256=hashlib.sha256(raw).hexdigest(),source='complete original parent stdout from persisted exec tool result',
 bytes=len(parent),new_native=0,new_score_or_argmax_computation=0,new_models=0,new_DP=0,
 missing_guarded_buffers_not_reconstructed=True,missing_worker_RESULT_not_reconstructed=True,
 process_cpu_seconds=time.process_time()-start)
save('RECOVERY_RECEIPT.json',(json.dumps(receipt,sort_keys=True,indent=2)+'\n').encode())
fd=os.open(out,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
print(json.dumps(receipt,sort_keys=True))
