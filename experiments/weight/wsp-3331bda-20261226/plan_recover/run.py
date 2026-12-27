"""Only creates new files inside a unique test directory. No in-place model writes."""
from collections import Counter
from pathlib import Path
import argparse,subprocess,sys,tempfile,json,itertools,shutil
from engine import BASE,Ops,build,controls,require
from journal import (A,B,FILE,PATCH,RESTORE,OPEN,READ,manifest,path,encode,decode,sha,
                     save,scan,sync,inventory,intent)
from schema_probe import setup,RUNTIME

# label, initial cut, subsequent recovery cuts, damaged evidence, expected outcome
CASES=[
 ('fresh','none',[],'','confirmed'),
 ('prepared','prepared',[],'','unchanged'),
 ('issued','issued',[],'','quarantine'),
 ('missing_reply','lost_patch',[],'','confirmed'),
 ('no_ticket','patch_reply',[],'','confirmed'),
 ('ticket_draft','patch_draft',[],'','confirmed'),
 ('registered','registered',[],'','confirmed'),
 ('evaluated','validated',[],'','confirmed'),
 ('adopt_twice','lost_patch',['adopted','undo_intent'],'','confirmed'),
 ('lost_both','lost_patch',['lost_restore','adopted_back'],'','confirmed'),
 ('undo_started','validated',['undo_intent'],'','confirmed'),
 ('undo_reply','validated',['restore_reply'],'','confirmed'),
 ('undo_draft','validated',['restore_draft'],'','confirmed'),
 ('undo_registered','validated',['restore_recorded'],'','confirmed'),
 ('undo_verified','validated',['verified'],'','confirmed'),
 ('undo_closed','validated',['closed'],'','confirmed'),
 ('duplicate','lost_patch',[],'duplicate','quarantine'),
 ('foreign','lost_patch',[],'foreign','quarantine'),
 ('corrupt','lost_patch',[],'corrupt','quarantine'),
 ('partial','lost_patch',[],'partial','quarantine'),
 ('chain','registered',[],'chain','quarantine'),
 ('handle','registered',[],'handle','quarantine'),
 ('intent','registered',[],'intent','quarantine'),
 ('undo_data','registered',['lost_restore'],'undo_data','quarantine'),
 ('undo_link','validated',['lost_restore'],'undo_link','quarantine')]


def source():
    files=['run.py','controller.py','transport.py','journal.py','schema_probe.py','recover.hia','emit.py','engine.py']
    return {k:sha((BASE/k).read_bytes()) for k in [*files,'../bridge/stdio_local.py']}


def fresh(root):
    root.mkdir(mode=0o700)
    work,_,src=setup(root)
    (root/'journal').mkdir(mode=0o700)
    save(root/'writer',b'single writer')
    save(root/'intent.sha',sha(encode(intent(root))).encode())
    for f in (src,root/'local.json'):
        with f.open('rb') as fd:
            import os
            os.fsync(fd.fileno())
    for folder in (work,root,root.parent):
        sync(folder)


def launch(root,mode,cut,lib):
    args=[sys.executable,'-B',str(BASE/'transport.py'),str(root),mode,cut,lib or '-']
    reply=subprocess.run(args,cwd=root,stdout=subprocess.PIPE,check=True,timeout=60)
    row=decode(reply.stdout)
    require(row['mode']==mode and row['cut']==cut and path(root).read_bytes()==A,'process result')
    return row


def damage(root,method):
    # Mutations are exclusively to newly staged, owned test evidence. No source writes.
    if not method:
        return
    store=inventory(root)
    index={decode((s/'manifest.json').read_bytes())['kind']:s for s in store.iterdir()}
    patch=index['patch']
    bogus='wa1_'+'f'*64
    require(bogus!=patch.name,'reserved fake id')
    def modify(file,**kw):
        rec=decode(file.read_bytes())
        rec.update(kw)
        file.write_bytes(encode(rec))
    if method=='duplicate':
        other=store/bogus
        other.mkdir(mode=0o700)
        (other/'manifest.json').write_bytes(encode(manifest(root,bogus)))
        (other/FILE).write_bytes(B)
    elif method=='foreign':
        modify(patch/'manifest.json',source_path=str(root/'inputs'/'other.safetensors'))
    elif method=='corrupt':
        (patch/FILE).write_bytes(B[:-1]+bytes([B[-1]^1]))
    elif method=='partial':
        (patch/'manifest.json').write_bytes(b'{')
    elif method=='chain':
        modify(root/'journal'/'02.json',previous='0'*64)
    elif method=='handle':
        modify(root/'journal'/'02.json',token=bogus)
    elif method=='intent':
        (root/'intent.sha').write_bytes(b'0'*64)
    elif method=='undo_data':
        (index['restore']/FILE).write_bytes(B)
    elif method=='undo_link':
        modify(index['restore']/'manifest.json',parent_artifact_id=bogus)
    else:
        raise ValueError('unknown mutation')


def run_case(root,case,lib):
    label,cut,retries,mutation,expected=case
    fresh(root)
    records=[launch(root,'stage',cut,lib)]
    for stop in retries:
        records.append(launch(root,'recover',stop,lib))
    damage(root,mutation)
    for _ in range(2):
        records.append(launch(root,'recover','none',lib))
    require(records[-1]['status']==expected,'final status '+label)
    require(records[-2]['status'] in ({'confirmed','restored'} if expected=='confirmed' else {expected}),'prior status')
    rpc=sum((Counter(v['rpc']) for v in records),Counter())
    require(rpc[PATCH]==int(cut not in ('prepared','issued')) and rpc[RESTORE]==int(expected=='confirmed' or
            mutation in ('undo_data','undo_link')),'unexpected operations')
    require(records[-1]['rpc'].get(RESTORE,0)==0,'duplicate undo')
    require((root/'halt.json').exists()==(expected=='quarantine'),'quarantine')
    if expected=='confirmed':
        p,r=scan(root,Ops(root.parent,lib))
        require(len(p)==len(r)==1 and r[0][1]==p[0],'confirmed inventory')
        require((root/'inputs'/'returned.safetensors').read_bytes()==A,'returned')
    require(path(root).read_bytes()==A,'parent')
    return dict(label=label,outcome=expected,records=records,unchanged=True)


def summary(rows):
    records=[m for row in rows for m in row['records']]
    calls=sum((Counter(r['rpc']) for r in records),Counter())
    modes=Counter(v['outcome'] for v in rows)
    return dict(cases=len(rows),starts=len(records),outcomes=dict(modes),rpc=dict(calls),
                exits=dict(Counter(str(v['code']) for v in records)),
                actions=dict(Counter(str(a) for r in records for a,f in r['trace'])))


def run(native=True,smoke=False):
    require(__debug__,'assertions required')
    base=Path(tempfile.mkdtemp(prefix='run-',dir=BASE))
    print('isolated directory',base.name,flush=True)
    prog=build(base,native)
    lib=prog['binary']
    control=controls(Ops(base,lib))
    rows=[]
    for case in (CASES[:1] if smoke else CASES):
        print('case',case[0],flush=True)
        rows.append(run_case(base/case[0],case,lib))
    return dict(program=prog,sources=source(),runtime=RUNTIME if native else None,controls=control,
                summary=summary(rows),rows=rows,activation=False)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('out',type=Path)
    p.add_argument('--reference',action='store_true')
    p.add_argument('--smoke',action='store_true')
    args=p.parse_args()
    require(not args.out.exists(),'use a new receipt file')
    data=run(not args.reference,args.smoke)
    raw=encode(data)+b'\n'
    with args.out.open('xb') as f:
        f.write(raw)
    print(len(raw),sha(raw),data['summary'],data['controls'])
