#!/usr/bin/env python3
"""Read-only audit of five exact additive experiment commits; no checkout mutation."""
import argparse,gzip,hashlib,io,json,subprocess,sys,zipfile
from pathlib import Path
CORE='50fa70272c8f5528172b644b21d3d5630890e451';CT='7525e5bbc2edd81efe5c127950244954aa06df04';OLD_CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07';RT='4544be62643af7116c2a59a588f685dd0dfafa7e'
R670='3d493ec2d17b492e4a8a113685a49c45c1d6334f';R672='fe4917cd2131af819333e66f93a65b1c565e069f'
CHAIN=[(662,'43b6e831d2af7dc83e83a9fbfc0fd85623c58030','463206c5e3b321b089c2f645a34446a16bc3ef27','e945332a461c9758650426dfa7f4a44c6dad6baa','experiments/hia-current-1420-full-discovery-source-chain-20261224/',7),(664,'1874f5f2991ada82b18bb0f233ab8bdf410d4664','43b6e831d2af7dc83e83a9fbfc0fd85623c58030','37e1d479b196d77592814eb5e664a084f8711287','experiments/hia-current-1420-published-request-input-schema-source-20261224/',6),(667,'46102e083e219838f34335c911e8729bd9bd7b47','1874f5f2991ada82b18bb0f233ab8bdf410d4664','a7192d32350a0988233459da921ac4139082c2bd','experiments/hia-agent-only-cold-discovery-pack-1549-20261224/',12),(669,'241eef0cb6dfacebd1505a1bdfa7f73cf54414bc','46102e083e219838f34335c911e8729bd9bd7b47','5d98170cdeaabd8d064b7a2e2194252c49bd0e6b','experiments/hia-agent-pack-stock-direct-machine-1549-20261224/',7),(671,'1241ed07bbf81c61ad2ca9423e7d8cec516ca844','241eef0cb6dfacebd1505a1bdfa7f73cf54414bc','067c7706edda4ad3ef7403c8ba1f69b8c3790b8e','experiments/hia-agent-pack-stock-mobile-scalar-1549-20261224/',4)]
ROOT_TREES={R670:'1f41bfdaa4231dc8c8de4521c463390b1e38a038',R672:'507937991992fc81c08f920aa4ab5662308b1ace'}
def git(r,*args):return subprocess.check_output(['git','-C',str(r),*args])
def require(ok,msg):
    if not ok:raise ValueError(msg)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def raw(r,sha,path):return git(r,'show',sha+':'+path)
def identity(r,sha,path):
    line=git(r,'ls-tree',sha,'--',path).decode().strip();meta,rel=line.split('\t',1);mode,typ,blob=meta.split();require(rel==path and mode=='100644' and typ=='blob','unexpected file identity '+path);data=raw(r,sha,path);require(hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==blob,'Git object bytes differ '+path);return {'path':path,'mode':mode,'git_blob':blob,**pin(data)}
def dump(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def clean(r):return not git(r,'status','--short')
def main():
    p=argparse.ArgumentParser();p.add_argument('--hepta',type=Path,required=True);p.add_argument('--history',type=Path,required=True);p.add_argument('--root',type=Path,required=True);p.add_argument('--pack',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();core,hist,root,pack=a.hepta.resolve(strict=True),a.history.resolve(strict=True),a.root.resolve(strict=True),a.pack.resolve(strict=True)
    require(git(core,'rev-parse','HEAD').decode().strip()==CORE and git(core,'rev-parse','HEAD^{tree}').decode().strip()==CT and git(hist,'rev-parse','HEAD').decode().strip()==RT ,'exact source roots required');require(all(clean(r) for r in (core,hist)),'clean historical sources required');root_head_before=git(root,'rev-parse','HEAD').decode().strip();root_clean_before=clean(root);require(root_head_before!=RT,'root compare must not be original historical source');require(not a.output.exists() and not any(a.output.absolute().is_relative_to(r) for r in (core,hist,root,pack)),'fresh outside-repo output required')
    catalog=raw(core,CORE,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json');require(pin(catalog)['sha256']=='f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171' and len(json.loads(catalog)['tools'])==12,'current catalog differs');root_pins=[]
    for rev,tree in ROOT_TREES.items():
        require(git(root,'rev-parse',rev+'^{tree}').decode().strip()==tree,'root immutable tree mismatch');catpath='src/mcp/hia_tool_catalog.json';require(raw(root,rev,catpath)==catalog,'root catalog bytes differ from exact Hepta')
        root_pins.append({'commit':rev,'tree':tree,'catalog':identity(root,rev,catpath)})
    rows=[];groups=[];all_paths=set()
    for pr,sha,parent,tree,prefix,count in CHAIN:
        lines=git(hist,'cat-file','-p',sha).decode().splitlines();require(lines[:2]==['tree '+tree,'parent '+parent] and not lines[2].startswith('parent '),'lineage changed');changes=[line.split('\t') for line in git(hist,'diff','--name-status',parent,sha).decode().splitlines()];require(len(changes)==count and all(st=='A' and path.startswith(prefix) for st,path in changes),'unexpected commit scope '+str(pr));group=[]
        for _,path in changes:
            require(path not in all_paths,'duplicate path');all_paths.add(path);entry=identity(hist,sha,path);require(identity(hist,CHAIN[-1][1],path)==entry,'later lineage drift');require(all(not git(root,'ls-tree',rev,'--',path) for rev in ROOT_TREES),'path collision with root exact tree '+path)
            entry.update({'source_pr':pr,'source_commit':sha,'exact_copy_only':True});rows.append(entry);group.append(path)
        groups.append({'pr':pr,'commit':sha,'parent':parent,'tree':tree,'prefix':prefix,'paths':group,'source_commit_pin_retained':True})
    require(len(rows)==36,'exact total additive paths differs')
    def get(pr,name):
        c=next(c for c in CHAIN if c[0]==pr);return raw(hist,c[1],c[4]+name)
    wire=get(662,'ACTUAL_DISCOVERY_SOURCE_CHAIN.legacy.json.gz');actual_wire=gzip.decompress(wire);discovery=json.loads(get(662,'ACTUAL_DISCOVERY_SOURCE_CHAIN.json'));schema=json.loads(gzip.decompress(get(664,'ACTUAL_PUBLISHED_REQUEST_SCHEMA_CONTROLS.json.gz')));deps=json.loads(get(667,'DEPENDENCIES.json'));fixture=get(664,'PORTABLE_REQUEST_FIXTURES.json');require(fixture==get(667,'PORTABLE_TOOL_FIXTURES.json'),'fixture data changed in pack');actual_tools=json.loads(actual_wire)['result']['tools'];require(actual_tools[:12]==[{'title':t['name'].replace('_',' ').upper(),**t} for t in json.loads(catalog)['tools']] and len(actual_tools)==15,'exact original published tool rows differ')
    require(schema['actual_published_tools_list_wire']==pin(actual_wire) and json.loads(fixture)['actual_published_tools_list_wire']==pin(actual_wire) and schema['catalog']==discovery['catalog']==pin(catalog),'original public fixture chain differs')
    for filename,expected in deps['package_files'].items():require(pin(get(667,filename))==expected and (pack/filename).read_bytes()==get(667,filename),'cold start pack exact content differs '+filename)
    require((pack/'DEPENDENCIES.json').read_bytes()==get(667,'DEPENDENCIES.json'),'pack dependency manifest differs')
    for ref,expected in deps['source_files'].items():
        scope,path=ref.split(':',1)
        if scope=='Hepta':data=raw(core,CORE,path)
        elif scope=='Runtime@664':data=raw(hist,CHAIN[1][1],path)
        elif scope=='Runtime@662':data=raw(hist,CHAIN[0][1],path)
        else:raise ValueError('unknown dependency scope')
        require(pin(data)==expected,'exact dependency pin mismatch '+ref)
    # Data-only exact historical dependencies, not candidate copy paths, source adapters or branches.
    prior_data=[]
    for rev,path,consumer in [
        ('d4b3e90d559e5d422cf588cabe9f76218a775d00','experiments/hia-current-1420-full-catalog-wire-source-reference-20261224/EXPLICIT_FULL_SOURCE_ACTUAL.wire.json.gz',662),
        ('d4b3e90d559e5d422cf588cabe9f76218a775d00','experiments/hia-current-1420-full-catalog-wire-source-reference-20261224/EXPLICIT_FULL_SOURCE_ACTUAL.json',662),
        ('909e2f97163cd7bc887783143926857a63f56774','experiments/hia-current-1420-typed-catalog-delta-20261224/TYPED_CATALOG_DELTA_AND_SOURCE_SCHEMA_CONTROLS.json.gz',664)]:
        d=identity(hist,rev,path);d.update({'historical_commit':rev,'consumer_pr':consumer,'import_into_root_tree':False});prior_data.append(d)
    p655=json.loads(raw(hist,prior_data[1]['historical_commit'],prior_data[1]['path']));p655wire=gzip.decompress(raw(hist,prior_data[0]['historical_commit'],prior_data[0]['path']));require(p655['projected']==pin(p655wire) and p655['catalog']==pin(catalog) and json.loads(p655wire)=={'tools':actual_tools[:12]},'historical full catalog data differs')
    p645=json.loads(gzip.decompress(raw(hist,prior_data[2]['historical_commit'],prior_data[2]['path'])));require(len(p645['actual_full_schema_controls'])==59,'historical typed fixture count changed')
    # Archive data validation only; no loading or execution of object archive members.
    machine=json.loads(get(669,'ARTIFACT_MANIFEST.json'));mobile=json.loads(get(671,'ACTUAL_MOBILE_OBJECT_REPORT.json'));arows=[]
    for pr,name,members,manifest_name in [(669,'PURE_MACHINE_ARTIFACTS.zip',machine['members'],'ARTIFACT_MANIFEST.json'),(671,'OBJECT_ARTIFACTS.zip',mobile['artifact_members'],None)]:
        with zipfile.ZipFile(io.BytesIO(get(pr,name))) as z:
            require(set(z.namelist())==set(members)|({manifest_name} if manifest_name else set()),'archive inventory differs');require(all(pin(z.read(k))==v for k,v in members.items()),'archive payload differs')
            if manifest_name:require(z.read(manifest_name)==get(669,manifest_name),'archive manifest differs')
        arows.append({'source_pr':pr,'data_members':len(members),'archive':pin(get(pr,name)),'exact_member_integrity':True,'executed':False})
    # Original source checker remains untouched. New root fails at strict Runtime HEAD gate.
    script=pack/'build_and_check_agent_pack.py';checks=[]
    for r,expected in [(root,1),(hist,0)]:
        proc=subprocess.run([sys.executable,'-I','-B',str(script),'--hepta',str(core),'--runtime',str(r),'--mode','check'],capture_output=True,timeout=60);require(proc.returncode==expected,'unexpected stock check outcome')
        if expected:
            reason=proc.stderr.decode().splitlines()[-1];require(reason=='ValueError: exact Runtime source/evidence objects required' and not proc.stdout,'unexpected root refusal reason');result={'runtime_head':git(root,'rev-parse','HEAD').decode().strip(),'root_worktree_clean_at_check':clean(root),'exit_code':1,'actual_refusal':reason,'stock_gate_unchanged':True}
        else:
            observed=json.loads(proc.stdout);require(observed['actual_pure_vm_calls']==320 and observed['actual_expected_checked_traps']==23 and observed['actual_portable_fixture_hosted_schema_checks']==19 and observed['deterministic_files']==5,'original exact source recheck differs');result={'runtime_head':RT,'exit_code':0,'actual_stdout':observed}
        checks.append(result)
    require(all(clean(r) for r in (core,hist)),'historical source changed during evidence audit')
    report={'schema':'hepta.audit.agent-pack-additive-evidence-lineage-672.v1','status':'EXACT_36_ADDITIVE_PATHS_COLLISION_FREE_HISTORICAL_PINS_REQUIRED','root_lineage':root_pins,'core':{'commit':CORE,'tree':CT,'catalog':identity(core,CORE,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json')},'five_commit_groups':groups,'candidate_exact_path_blob_manifest':rows,'candidate_file_count':len(rows),'candidate_total_bytes':sum(r['bytes'] for r in rows),'candidate_unique_blob_count':len({r['git_blob'] for r in rows}),'all_candidate_paths_absent_on_670_and_672':True,'historical_data_dependencies_not_imported':prior_data,'historical_source_pins':[{'source_prs':[662,664],'runtime_commit':RT,'core_commit':OLD_CORE,'retained_manifest':discovery['author_manifest'],'note':'Original exact source pair and retained author source inventory remain external historical provenance; do not import or execute owner source.'},{'source_prs':[667,669,671],'runtime_commit':RT,'core_commit':CORE,'core_tree':CT,'note':'Original exact source pair, plus immutable evidence commits listed in groups; use separate pack checkout.'}],'current_public_catalog_exact_bytes':pin(catalog),'actual_prior_source_discovery_wire':pin(actual_wire),'actual_prior_typed_fixture_count':59,'portable_fixture_exact_between_664_and_667':True,'actual_archive_data_checks':arows,'actual_original_pack_check_controls':checks,'root_worktree_concurrent_status':{'head_at_start':root_head_before,'clean_at_start':root_clean_before,'head_at_end':git(root,'rev-parse','HEAD').decode().strip(),'clean_at_end':clean(root),'all_root_lineage_reads_from_git_objects_only':True},'current_root_catalog_equality_grants_requalification':False,'branch_merge_performed':False,'source_or_owner_changed':False,'production_qualified':False}
    a.output.write_bytes(dump(report));print(json.dumps({k:v for k,v in report.items() if k not in ('candidate_exact_path_blob_manifest','five_commit_groups')},sort_keys=True))
if __name__=='__main__':main()
