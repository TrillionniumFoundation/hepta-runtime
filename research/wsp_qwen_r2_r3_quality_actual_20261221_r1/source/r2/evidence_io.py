"""Bounded local evidence only; no provider/network/tokenizer imports."""
import ast,hashlib,io,json,stat,zipfile
from pathlib import Path,PurePosixPath
from grader_io import check_pin
def need(v,m):
    if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):
    return (json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode()
def pairs(items):
    v={}
    for k,x in items:
        need(k not in v,'DUPLICATE_JSON_KEY');v[k]=x
    return v
def parse(b):
    return json.loads(b,object_pairs_hook=pairs,
        parse_constant=lambda x:(_ for _ in ()).throw(ValueError('NONFINITE_JSON')))
def ident(b):return {'bytes':len(b),'sha256':sha(b)}
def sized(b):return {'size':len(b),'sha256':sha(b)}
class Reader:
    def __init__(self,manifest):
        self.allowed=set();self.calls=0;self.bytes=0
        for p in manifest['files']:
            need(set(p)=={'path','bytes','sha256'},'EXACT_INPUT_PIN_SCHEMA')
            k=(p['path'],p['bytes'],p['sha256']);need(k not in self.allowed,'DUPLICATE_INPUT_PIN')
            self.allowed.add(k)
        need(len(self.allowed)<=8192 and sum(k[1] for k in self.allowed)<=640<<20,'INPUT_TOTAL_BOUND')
    def read(self,p,maximum=4<<20):
        need(type(p) is dict and set(p)=={'path','bytes','sha256'},'EXACT_PIN_SCHEMA')
        need((p['path'],p['bytes'],p['sha256']) in self.allowed,'UNFROZEN_INPUT')
        path=Path(p['path'])
        need(path.is_absolute() and '..' not in path.parts and
             not any(q.is_symlink() for q in (path,*path.parents)),'ABSOLUTE_NONSYMLINK_INPUT')
        b=check_pin(p,maximum);self.calls+=1;self.bytes+=len(b);return b
    def json(self,p,maximum=4<<20):return parse(self.read(p,maximum))
def pointer(v,route):
    need(type(route) is list and len(route)<=16,'BOUNDED_OUTCOME_POINTER')
    for k in route:
        need(type(k) in (str,int),'OUTCOME_POINTER_TYPE');v=v[k]
    need(type(v) is dict,'OUTCOME_RECORD');return v
def normalized_launcher(b):
    t=ast.parse(b);literals={}
    for n in t.body:
        if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name):
            k=n.targets[0].id
            if k in ('PROTOCOL','PROTOCOL_SHA256','WORKER_SOURCE'):
                need(k not in literals,'DUPLICATE_LAUNCHER_LITERAL')
                literals[k]=ast.literal_eval(n.value);n.value=ast.Constant(None)
    need(len(literals)==3,'THREE_LAUNCHER_LITERALS')
    return ast.dump(t,include_attributes=False),literals
def zip_inventory(z):
    infos=z.infolist()
    need(0<len(infos)<=4096 and sum(i.file_size for i in infos)<=96<<20,'ZIP_TOTAL_BOUNDS')
    inventory={}
    for i in infos:
        p=PurePosixPath(i.filename)
        need(not p.is_absolute() and all(k not in ('','.','..') for k in p.parts)
             and i.filename not in inventory and not i.is_dir() and
             not stat.S_ISLNK(i.external_attr>>16) and i.file_size<=32<<20,'ZIP_MEMBER_BOUNDARY')
        b=z.read(i);need(len(b)==i.file_size,'ZIP_MEMBER_SIZE');inventory[i.filename]=sized(b)
    return inventory
ROW_FIELDS={'arm','batch_id','batch_row','seed','question_index','generated_token_ids_including_EOS',
    'returned_padding_tokens','finish_reason','text','raw_text_with_special_tokens',
    'grading_status','gold_in_model_payload'}
def verify_row(raw,active,i,eos):
    need(len(raw)<=16<<20,'ORIGINAL_ROW_LIMIT');v=parse(raw)
    need(type(v) is dict and set(v)==ROW_FIELDS and canonical(v)==raw,'ORIGINAL_ROW_SCHEMA')
    need(v['arm']==active['arm'] and v['batch_id']==active['batch_id'] and v['seed']==active['seed']
         and v['batch_row']==i and v['question_index']==active['question_indices'][i]
         and v['grading_status']=='NOT_GRADED_GENERATION_ONLY' and v['gold_in_model_payload'] is False,
         'ORIGINAL_ROW_FIXED_IDENTITY')
    ids=v['generated_token_ids_including_EOS'];pad=v['returned_padding_tokens']
    need(type(ids) is list and 1<=len(ids)<=32768 and
         all(type(x) is int and 0<=x<2**63 for x in ids) and
         type(pad) is int and 0<=pad<=32768-len(ids),'ORIGINAL_TOKEN_METADATA')
    need((v['finish_reason']=='stop' and ids[-1]==eos and eos not in ids[:-1]) or
         (v['finish_reason']=='length' and len(ids)==32768 and pad==0 and eos not in ids),
         'ORIGINAL_EOS_OR_NORMAL_LENGTH_COMPLETION')
    need(type(v['text']) is str and type(v['raw_text_with_special_tokens']) is str,'ORIGINAL_TEXT_FIELDS')
    return v
def original_row(reader,locator):
    b=reader.read(locator['archive_pin'],64<<20)
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        i=z.getinfo(locator['member'])
        need(i.file_size==locator['bytes']<=16<<20,'ROW_SECOND_READ_BOUND');raw=z.read(i)
    need(ident(raw)=={k:locator[k] for k in ('bytes','sha256')},'ROW_SECOND_READ_PIN')
    return verify_row(raw,locator['active_cell'],locator['batch_row'],locator['eos_token_id'])
