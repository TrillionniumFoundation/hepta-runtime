"""Make implicit assembler padding explicit without changing instructions."""
from pathlib import Path
import hashlib,importlib.util,json,os,re,subprocess,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
def identity(p):
 b=Path(p).read_bytes();return dict(bytes=len(b),sha256=SHA(b))
def require(ok,message):
 if not ok:raise ValueError(message)
def imported(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def is_nop_padding(raw):
 if not raw or not any(raw):return True
 tokens=[bytes.fromhex(x) for x in ['90','6690','0f1f00','0f1f4000','0f1f440000','660f1f440000','0f1f8000000000','0f1f840000000000']]
 for n in range(1,8):
  tokens.append(b'\x66'*n+bytes.fromhex('0f1f840000000000'))
  tokens.append(b'\x66'*n+bytes.fromhex('2e0f1f840000000000'))
 reachable={0}
 for at in range(len(raw)):
  if at not in reachable:continue
  for token in tokens:
   if raw[at:at+len(token)]==token:reachable.add(at+len(token))
 return len(raw) in reachable
def prepare(runtime,source,reference,output):
 runtime,source,reference,output=map(Path,(runtime,source,reference,output))
 require(not output.exists(),'portable assembly output must be fresh')
 raw=source.read_text();lines=raw.splitlines(keepends=True);sites=[];probe=[]
 for line in lines:
  if re.match(r'^\s*\.(?:balign|p2align|align)\b',line):
   index=len(sites);label='hia_padding_probe_'+str(index)
   require(label not in raw,'probe label collision')
   probe.append('.global '+label+'_begin\n'+label+'_begin:\n'+line+'.global '+label+'_end\n'+label+'_end:\n')
   sites.append((index,line))
  else:probe.append(line)
 probe_source=output.with_suffix('.probe.S');probe_object=output.with_suffix('.probe.o')
 probe_source.write_text(''.join(probe))
 command=['as','--64','-o',str(probe_object),str(probe_source)];t=time.monotonic()
 r=subprocess.run(command,capture_output=True,timeout=30,env={**os.environ,'LC_ALL':'C','LANG':'C'})
 output.with_suffix('.probe.stdout').write_bytes(r.stdout);output.with_suffix('.probe.stderr').write_bytes(r.stderr)
 require(r.returncode==0 and not r.stderr,'alignment probe assembly failed')
 layout=imported('inode_padding_original_object_layout',runtime/'runtime_support/binary_write/source/parent/scripts/link_callable.py')
 expected,old_symbols=layout.object_layout(reference.read_bytes());actual,new_symbols=layout.object_layout(probe_object.read_bytes())
 require(len(actual)==len(expected),'assembler changed instruction layout size')
 require(all(new_symbols.get(k)==v for k,v in old_symbols.items()),'assembler changed an original symbol offset')
 spans=[];covered=set();edits=[]
 for index,line in sites:
  label='hia_padding_probe_'+str(index);start=new_symbols[label+'_begin'];end=new_symbols[label+'_end']
  require(0<=start<=end<=len(expected),'alignment extent outside text')
  require(not covered.intersection(range(start,end)),'overlapping alignment directives')
  before=actual[start:end];after=expected[start:end]
  require(is_nop_padding(before) and is_nop_padding(after),'alignment includes application instructions')
  covered.update(range(start,end))
  replacement='/* exact implicit padding '+str(index)+' */\n'
  if after:replacement+='    .byte '+','.join('0x'+format(x,'02x') for x in after)+'\n'
  replacement+=line
  replacement+='/* end exact implicit padding '+str(index)+' */\n'
  edits.append((line,replacement));spans.append(dict(index=index,start=start,end=end,original_directive=line,assembled_before=before.hex(),fixed=after.hex()))
 differences=[i for i,(a,b) in enumerate(zip(actual,expected)) if a!=b]
 require(set(differences)<=covered,'assembler changed bytes outside source alignment directives')
 it=iter(edits);output_lines=[]
 for line in lines:
  if re.match(r'^\s*\.(?:balign|p2align|align)\b',line):
   before,after=next(it);require(line==before,'alignment source order differs');output_lines.append(after)
  else:output_lines.append(line)
 fixed=''.join(output_lines);restored=fixed
 for before,after in reversed(edits):
  require(restored.count(after)==1,'padding inverse is ambiguous');restored=restored.replace(after,before)
 require(restored==raw,'whole original assembly inverse differs')
 output.write_text(fixed)
 report=dict(schema='hepta.runtime.explicit-original-padding.v1',source=identity(source),reference_object=identity(reference),
  output=identity(output),whole_original_source_inverse=True,all_original_symbol_offsets_equal=True,
  original_instructions_and_data_outside_padding_equal=True,only_nop_or_zero_padding=True,spans=spans,
  original_text_sha256=SHA(expected),probe_text_sha256=SHA(actual),difference_bytes=len(differences),
  process=dict(command=command,returncode=r.returncode,seconds=time.monotonic()-t))
 output.with_suffix('.padding.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 return report
