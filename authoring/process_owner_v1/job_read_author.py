"""Generate the closed descriptor-relative JobRecord reader continuation."""
from pathlib import Path
import argparse,hashlib,json,stat,types
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--hepta',type=Path,required=True);p.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[2]);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 root=a.source.resolve(strict=True);out=a.output.absolute();assert not out.exists()
 names=('authoring/process_owner_v1/job_read_author.py','authoring/process_owner_v1/job_read.pseudo','authoring/public_publication_v1/source_support.py','native/process_record.hepta','native/process_record_composition.json','src/mcp/runtime/jobs.rs','src/mcp/runtime/config.rs')
 def take(name):
  path=root/name;before=path.lstat();raw=path.read_bytes();after=path.lstat()
  fields=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
  assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and path.resolve()==path
  assert all(getattr(before,k)==getattr(after,k) for k in fields)
  return raw
 captured={n:take(n) for n in names}
 record=json.loads(captured[names[4]]);assert SHA(captured[names[3]])==record['source_sha256']
 macro=captured[names[5]].split(b'macro_rules! job_record_reader {',1)[1].split(b'\njob_record_reader!(read_record_at_into, JobRecord);',1)[0]
 assert b'.take(MAX_JOB_RECORD_BYTES + 1)' in macro and b'serde_json::from_slice(bytes)' in macro
 support=types.ModuleType('_job_read_author_support');support.__file__=str(root/names[2]);exec(compile(captured[names[2]],support.__file__,'exec'),support.__dict__)
 api=support.tools(a.hepta)
 literals={1:b'{"execution_mode":"',2:b'isolated"',3:b'operator"',4:b',"system_jobctl":',5:b'true',6:b'false',7:b',"id":"'}
 table=['def literal_size(which:u64) -> u64:']
 for key,value in literals.items():table.extend((f'    if which=={key}:',f'        return {len(value)}'))
 table.append('    return 0')
 table.extend(('', 'def literal_byte(which:u64,index:u64) -> u64:'))
 for key,value in literals.items():
  table.append(f'    if which=={key}:')
  for i in range(0,len(value),8):
   number=int.from_bytes(value[i:i+8].ljust(8,b'\0'),'little')
   table.extend((f'        if index>={i} and index<{min(i+8,len(value))}:',f'            return ({number}>>((index-{i})*8))&255'))
 table.append('    return 0')
 W=lambda s:int.from_bytes(s.encode(),'little')
 maximum=4194304;snapshot=4096;canon=((snapshot+40+maximum+1+63)//64)*64;canon_cap=maximum+4096
 constants={'REQUEST':W('HPJRIQ01'),'RESPONSE':W('HPJRIR01'),'STATE':W('HPJRIS01'),'ACTION':W('HPJRFA01'),'RECORD_REQUEST':W('HPRJRQ01'),'GROWTH_MAGIC':W('HGRWS002'),'GROWTH':0xffffffd0,'PENDING':0xfffffff0,'INVALID':0xffffffff,'CAPACITY':0xfffffffe,'REFUSAL_EDGE':0xffffff00,'INPUT':1024,'NAME':2048,'PRE':512,'OPENED':608,'AFTER':704,'CURRENT':800,'SNAPSHOT':snapshot,'CANON':canon,'CANON_CAP':canon_cap,'WORK':canon+canon_cap,'MAXIMUM':maximum,'OPEN_FLAGS':131072|524288|2048}
 pseudo=captured[names[1]].decode()+'\n'+'\n'.join(table)+'\n'
 # The supplied parser is the exact already-qualified source. This new image
 # imports only its exact byte-word primitives; capability 100 maps the whole parser.
 raw,aliases,proof=support.compile_new(api,captured[names[3]],{'get':'f37','put':'f38','read':'f39'},pseudo,constants,'runtime_process_job_read')
 assert all(take(n)==v for n,v in captured.items())
 out.mkdir()
 report={'schema':'hepta.runtime.process-job-read-author.v1',**proof,'aliases':aliases,'constants':constants,'source_bytes':len(raw),'source_sha256':SHA(raw),'original_reader_macro_sha256':SHA(macro),'source_files':{n:{'bytes':len(v),'sha256':SHA(v)} for n,v in captured.items()},'record_child':{'source_sha256':SHA(captured[names[3]]),'request':'HPRJRQ01','mode':1,'type':111},'native_compiled':False,'public_process_qualified':False}
 (out/'process_job_read.hepta').write_bytes(raw);(out/'process_job_read_composition.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');(out/'complete.pseudo').write_text(pseudo)
 assert all(take(n)==v for n,v in captured.items())
 print(json.dumps({k:report[k] for k in ('source_bytes','source_sha256','functions','blocks','operations')}),flush=True)
if __name__=='__main__':main()
