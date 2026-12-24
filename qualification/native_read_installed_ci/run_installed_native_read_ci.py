"""One disposable same-head installed NativeRead producer and consumer fixture."""
import hashlib,os,stat,sys,types
from pathlib import Path
_COMMON=Path(__file__).absolute().with_name("ci_common.py")
_fd=os.open(_COMMON,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
_primary=None
try:
    _before=os.fstat(_fd)
    if not stat.S_ISREG(_before.st_mode)or _before.st_nlink!=1 or _before.st_size!=14115:raise ValueError("fixed common source shape")
    _raw=b""
    while len(_raw)<14115:
        _part=os.read(_fd,14115-len(_raw))
        if not _part:raise ValueError("short common source")
        _raw+=_part
    if os.read(_fd,1)or hashlib.sha256(_raw).hexdigest()!="3ba471607a801d9617920d5e916d05e5742c48e890f6e84d962d3c45eaef17f5":raise ValueError("fixed common source pin")
    _stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if _stamp(_before)!=_stamp(os.fstat(_fd))or _stamp(_before)!=_stamp(_COMMON.lstat()):raise ValueError("common source custody")
except BaseException as _error:_primary=_error;raise
finally:
    try:os.close(_fd)
    except BaseException as _error:
        if _primary is None:raise
        _primary.add_note("common source close: "+repr(_error))
C=types.ModuleType("_native_ci_common_"+Path(__file__).stem);C.__file__=str(_COMMON);C.__package__=""
sys.modules[C.__name__]=C
exec(compile(_raw,str(_COMMON),"exec",dont_inherit=True,optimize=0),C.__dict__)


import argparse,json,pwd,re,subprocess,traceback
SCHEMA="hepta.audit.native-read-disposable-installed-ci.v1"
QUAL="qualification/native_read_installed_ci"
INSTALL_REL="deploy/worker-manager-gateway"
OBSERVER_REL="tools/native_read_installed_qualification/qualify_original_installed_success_terminal.py"
OBSERVER_PIN={"bytes":66939,"sha256":"5fc443168900e37ba494528b4ea2000dcb828b3748576f60037e01e36a689b54"}
PIPELINE_MEMBERS=("ci_common.py","ci_commands.py","rebind_original_adapters.py",
 "run_original_pipeline.py","run_original_phase_over_mcp.py","compile_success_policy.py")
def exact_file(path,expected=None,cap=64<<20):
    raw,physical=C.capture(path,cap,expected)
    return {"path":str(C.absolute(str(path))),**C.data_pin(raw)},raw,physical
def transfer_new_tree(root,uid,gid):
    """Transfer only a complete new root-owned private tree, retaining each row."""
    root=C.absolute(str(root));C.require(type(uid)is int and type(gid)is int and uid>0 and gid>0,"new operator IDs")
    rows=[];directories=[]
    def visit(path):
        before=path.lstat()
        C.require(before.st_uid==before.st_gid==0 and not stat.S_IMODE(before.st_mode)&0o7022,
          "only original root-owned private members may transfer")
        if stat.S_ISDIR(before.st_mode):
            directories.append((path,C.stamp(before)))
            with os.scandir(path)as entries:
                children=sorted(list(entries),key=lambda x:x.name)
            for entry in children:
                C.require(not entry.is_symlink(),"ownership transfer refuses links")
                visit(Path(entry.path))
        else:
            C.require(stat.S_ISREG(before.st_mode)and before.st_nlink==1,"ownership transfer regular singleton")
            raw,physical=C.capture(path,max(before.st_size,1))
            fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK);primary=None
            try:
                C.require(C.stamp(os.fstat(fd))==physical==C.stamp(path.lstat()),"transfer first identity")
                os.fchown(fd,uid,gid);after=os.fstat(fd)
                C.require(after.st_uid==uid and after.st_gid==gid and after.st_mode==before.st_mode
                  and after.st_ino==before.st_ino and after.st_dev==before.st_dev
                  and after.st_size==before.st_size and after.st_mtime_ns==before.st_mtime_ns
                  and C.stamp(after)==C.stamp(path.lstat()),"transfer changed more than ownership/ctime")
            except BaseException as error:primary=error;raise
            finally:
                try:os.close(fd)
                except BaseException as error:
                    if primary is None:raise
                    primary.add_note("transfer close: "+repr(error))
            reread,current=C.capture(path,max(len(raw),1),C.data_pin(raw))
            C.require(reread==raw and current==C.stamp(after),"transferred complete bytes differ")
            rows.append({"path":str(path),"bytes":len(raw),"sha256":C.sha(raw),
              "before":list(physical),"after":list(current)})
    visit(root)
    for path,first in reversed(directories):
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);primary=None
        try:
            current=os.fstat(fd)
            C.require(C.stamp(current)==first==C.stamp(path.lstat()),"transfer directory replaced")
            os.fchown(fd,uid,gid);after=os.fstat(fd)
            C.require(after.st_uid==uid and after.st_gid==gid and after.st_mode==current.st_mode
              and after.st_ino==current.st_ino and after.st_dev==current.st_dev
              and C.stamp(after)==C.stamp(path.lstat()),"directory transfer differs")
            rows.append({"path":str(path),"directory":True,"before":list(first),"after":list(C.stamp(after))})
        except BaseException as error:primary=error;raise
        finally:
            try:os.close(fd)
            except BaseException as error:
                if primary is None:raise
                primary.add_note("directory transfer close: "+repr(error))
    return rows
def archive_tree(source,target):
    """Preserve exact selected evidence, never account SSH keys or source checkouts."""
    source=C.absolute(str(source));target=C.absolute(str(target));target.mkdir(mode=0o700)
    rows=[];total=0
    def visit(src,dst):
        nonlocal total
        first=src.lstat()
        C.require(stat.S_ISDIR(first.st_mode),"archive directory type")
        with os.scandir(src)as entries:names=sorted(e.name for e in entries)
        for name in names:
            p=src/name;q=dst/name;s=p.lstat()
            C.require(name not in(".ssh",".hia-private-ssh",".git"),"private account or Git material is not an evidence member")
            if stat.S_ISDIR(s.st_mode):
                q.mkdir(mode=0o700);visit(p,q)
            else:
                C.require(stat.S_ISREG(s.st_mode)and s.st_nlink==1,"archive regular singleton")
                row,raw,physical=exact_file(p,cap=128<<20)
                total+=len(raw);C.require(total<=4<<30,"bounded actual evidence archive")
                retained=C.publish(q,raw,0o600)
                _,after=C.capture(p,max(len(raw),1),row)
                C.require(after==physical,"original evidence changed while retaining")
                rows.append({"original":row,"original_physical":list(physical),"retained":retained,
                  "original_path_rewritten":False})
        with os.scandir(src)as entries:C.require(names==sorted(e.name for e in entries),"evidence member inventory changed")
        C.require(C.stamp(src.lstat())==C.stamp(first),"evidence directory changed")
    visit(source,target)
    return {"source":str(source),"target":str(target),"files":rows,"file_count":len(rows),"bytes":total,
      "private_ssh_files_included":False,"copied_records_grant_execution":False}
INSTALLATION_BASE=Path("/usr/local/libexec/hepta-worker-manager")
INSTALLATION_MEMBERS={"INSTALLATION.json":(0o644,65536),"INSTALLER_RECEIPT.json":(0o644,65536),
 "policy.py":(0o644,1<<20),"gateway":(0o755,32<<20)}
def installation_directory(root,owner):
    root=C.absolute(str(root));before=root.lstat()
    C.require(stat.S_ISDIR(before.st_mode)and before.st_uid==before.st_gid==owner
      and stat.S_IMODE(before.st_mode)==0o755,"original installed directory ownership/mode")
    with os.scandir(root)as entries:names=sorted(entry.name for entry in entries)
    C.require(names==sorted(INSTALLATION_MEMBERS),"complete four-member installation required")
    C.require(C.stamp(root.lstat())==C.stamp(before),"installed directory changed while enumerating")
    return {"path":str(root),"physical":list(C.stamp(before)),"members":names,"owner":owner}
def recheck_installation_capture(custody):
    original=custody["directory"]
    C.require(installation_directory(Path(original["path"]),original["owner"])==original,
      "original installation directory identity changed")
    custody["inputs"].recheck();custody["retained"].recheck()
def retain_installation_capture(installed,output,installer_pin,policy_pin,original_owner=0):
    """Retain four actual files separately from inputs the installer later removes."""
    C.require(type(original_owner)is int and original_owner>=0,"explicit installation owner")
    path=C.absolute(installed["installation"])
    C.require(path.name=="INSTALLATION.json"and installed.get("gateway")==str(path.parent/"gateway"),
      "original installation file coordinates")
    inputs=C.Capture();raw=inputs.read(path,cap=65536)
    C.require(C.sha(raw)==installed["installation_sha256"],"original installation raw digest")
    config=C.decode(raw)
    C.require(type(config)is dict and C.wire(config)==raw and type(config.get("operator_uid"))is int
      and config["operator_uid"]>0 and type(config.get("installation_id"))is str
      and re.fullmatch("[0-9a-f]{64}",config["installation_id"])is not None,"original canonical installation")
    expected=INSTALLATION_BASE/("u"+str(config["operator_uid"]))/config["installation_id"]
    C.require(path.parent==expected,"actual fixed installation locator")
    directory=installation_directory(expected,original_owner)
    blobs={}
    for name,(mode,limit)in INSTALLATION_MEMBERS.items():
        member=expected/name
        wanted={"policy.py":policy_pin,"gateway":config["gateway"]}.get(name)
        data=inputs.read(member,wanted,cap=limit);physical=inputs.files[str(member)][1]
        C.require(physical[4:6]==(original_owner,original_owner)and stat.S_IMODE(physical[2])==mode,
          "actual installed file owner/mode differs")
        blobs[name]=data
    C.require(C.data_pin(blobs["policy.py"])==config["policy"],"installed policy/configuration binding")
    receipt=C.decode(blobs["INSTALLER_RECEIPT.json"])
    C.require(C.wire(receipt)==blobs["INSTALLER_RECEIPT.json"]and receipt==installed["receipt"]
      and receipt.get("schema")=="hepta.hia.worker-manager-installation-receipt.v1"
      and receipt.get("installation")==str(path)
      and receipt.get("installation_sha256")==installed["installation_sha256"]
      and receipt.get("installer_sha256")==installer_pin["sha256"]
      and receipt.get("policy_sha256")==policy_pin["sha256"],"actual installer receipt/source binding")
    custody={"directory":directory,"inputs":inputs,"retained":C.Capture()}
    C.require(installation_directory(expected,original_owner)==directory,"installation capture directory changed")
    inputs.recheck()
    output=C.absolute(str(output));C.require(not output.exists(),"fresh installed-byte evidence")
    output.mkdir(mode=0o700);rows={}
    for name,data in blobs.items():
        original=expected/name;retained=C.publish(output/name,data,0o600)
        custody["retained"].reference(retained,cap=INSTALLATION_MEMBERS[name][1])
        rows[name]={"original":{"path":str(original),**C.data_pin(data),
          "physical":list(inputs.files[str(original)][1])},"retained":retained}
    recheck_installation_capture(custody)
    record={"schema":"hepta.audit.native-read-ci-installed-byte-retention.v1",
      "directory":directory,"files":rows,"file_count":4,"all_original_bytes_and_physical_identities_unchanged":True,
      "original_files_chowned":False,"original_paths_rewritten":False,"actual_gateway_executed_by_this_capture":False,
      "scope":"retention of the actual original installation, not execution qualification"}
    custody["record"]=C.publish(output/"CAPTURE.json",C.pretty(record),0o600)
    custody["retained"].reference(custody["record"],cap=1<<20)
    recheck_installation_capture(custody)
    return custody

def load_component(held,harness,name,module_name):
    row=harness["files"][QUAL+"/"+name]
    C.require(row["path"]==str(Path(harness["root"])/QUAL/name),"actual harness component locator")
    return held.module(row["path"],module_name,{k:row[k]for k in("bytes","sha256")})
def root_harness_snapshot(root,captures):
    """Use the real original runner for Git; root never adds a safe-directory exception."""
    root=C.absolute(str(root));uid=os.environ.get("SUDO_UID","");gid=os.environ.get("SUDO_GID","")
    C.require(re.fullmatch("[1-9][0-9]*",uid)is not None and re.fullmatch("[1-9][0-9]*",gid)is not None,
      "original runner numeric identity")
    runner=pwd.getpwuid(int(uid));C.require(runner.pw_name=="runner"and runner.pw_gid==int(gid)
      and root.lstat().st_uid==runner.pw_uid,"original runner checkout owner")
    def git(arguments):
        command=["/usr/bin/setpriv","--reuid",uid,"--regid",gid,"--init-groups","--",
          "/usr/bin/git","--no-replace-objects","-c","gc.auto=0","-c","maintenance.auto=false",
          "-c","core.hooksPath=/dev/null","-C",str(root),*arguments]
        env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","GIT_CONFIG_GLOBAL":"/dev/null",
          "GIT_CONFIG_NOSYSTEM":"1","GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1","GIT_NO_REPLACE_OBJECTS":"1"}
        result=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
          cwd=root,env=env,timeout=30)
        C.require(result.returncode==0,"original runner Git failed: "+repr((command,result.returncode,result.stderr)))
        return result.stdout
    head=git(["rev-parse","HEAD"]).decode().strip();tree=git(["rev-parse","HEAD^{tree}"]).decode().strip()
    raw=git(["ls-tree","-rz","--full-tree","HEAD","--",QUAL,".github/workflows/hia-installed-native-read-ci.yml"])
    rows={}
    for record in raw.split(b"\0"):
        if not record:continue
        meta,name=record.split(b"\t",1);mode,kind,blob=meta.split()
        rel=name.decode()
        C.require(kind==b"blob"and mode in(b"100644",b"100755")and rel not in rows
          and not Path(rel).is_absolute()and ".."not in Path(rel).parts,"complete harness Git entry")
        data=captures.read(root/rel,cap=4<<20)
        C.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==blob.decode(),"harness full blob")
        physical=captures.files[str(root/rel)][1]
        C.require(bool(physical[2]&0o111)==(mode==b"100755"),"harness executable mode")
        rows[rel]={"path":str(root/rel),"mode":mode.decode(),"blob":blob.decode(),**C.data_pin(data)}
    C.require(QUAL+"/run_installed_native_read_ci.py"in rows and QUAL+"/prepare_ci_input.py"in rows,"complete harness entries")
    actual=set()
    def walk(path):
        with os.scandir(path)as entries:
            for entry in entries:
                C.require(not entry.is_symlink(),"harness symlink")
                if entry.is_dir(follow_symlinks=False):walk(Path(entry.path))
                else:
                    C.require(entry.is_file(follow_symlinks=False),"harness special entry")
                    actual.add(Path(entry.path).relative_to(root).as_posix())
    walk(root/QUAL);C.require(actual=={p for p in rows if p.startswith(QUAL+"/")},"full harness physical inventory")
    return {"commit":head,"tree":tree,"files":rows,
      "scope":"complete qualification/native_read_installed_ci plus its exact workflow; other product paths are separate frozen checkouts"}
def validate_input(held,path,expected,args):
    raw=held.read(path,cap=4<<20);C.require(C.sha(raw)==expected,"independent CI input digest")
    value=C.decode(raw)
    C.closed(value,("schema","runtime_source","core_source","harness","build_receipt","binary","jobctl_binary",
      "source_rows","original_assets","python","tools","evidence_root","workflow"),"CI input")
    C.require(value["schema"]=="hepta.audit.native-read-disposable-ci-input.v1","CI input schema")
    C.require(os.getuid()==os.geteuid()==os.getgid()==os.getegid()==0
      and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
      and sys.platform=="linux"and os.uname().machine=="x86_64","explicit isolated Linux x86-64 administrator")
    C.require(args.ephemeral_ci_fixture and args.tighten_hosted_runner_sudoers_mode,"both explicit fixture actions required")
    C.require(value["workflow"]["repository"]=="TrillionniumFoundation/hepta-runtime"
      and value["workflow"]["run_id"]+"-"+value["workflow"]["run_attempt"]==args.token,
      "actual original workflow run identity")
    for name in("core","runtime"):C.require(value[name+"_source"]==C.selected_source(value[name+"_source"]["path"],name),"frozen "+name)
    root=C.absolute(value["harness"]["path"])
    C.require(Path(__file__).absolute()==root/QUAL/"run_installed_native_read_ci.py","actual main origin")
    expected_harness=C.decode(held.reference(value["harness"]["source_manifest"],cap=8<<20))
    actual=root_harness_snapshot(root,held)
    C.require(actual==expected_harness and actual["commit"]==value["harness"]["commit"]==value["workflow"]["sha"]
      and actual["tree"]==value["harness"]["tree"],"complete actual harness Git/source binding")
    return value,raw,{**actual,"root":str(root)}
class Fixture:
    def __init__(self,cfg,raw,harness,held,args):
        self.cfg=cfg;self.held=held;self.harness=harness;self.args=args
        self.out=C.absolute(cfg["evidence_root"]);C.require(not self.out.exists(),"fresh fixture evidence")
        self.out.mkdir(mode=0o700);C.publish(self.out/"INPUT.json",raw,0o600)
        self.report={"schema":SCHEMA,"status":"STARTED","source_pair":{n:cfg[n+"_source"]for n in("runtime","core")},
          "harness":{k:harness[k]for k in("commit","tree","scope")},"errors":[],"cleanup_errors":[],
          "original_processes_closed":True,"gateway_removed":True,"native_pipeline_passed":False,
          "actual_rust_mcp_passed":False,"actual_installed_terminal_passed":False,
          "default_sealed_route_qualified":False,"full_product_qualified":False}
        self.driver=C.source_driver(held,cfg["runtime_source"]["path"])
        self.prepare=load_component(held,harness,"prepare_ci_input.py","_ci_main_input_admission")
        self.commands_module=load_component(held,harness,"ci_commands.py","_ci_main_owned_commands")
        self.environment_module=load_component(held,harness,"ci_fixture_environment.py","_ci_main_owned_environment")
        self.environment={k:v for k,v in os.environ.items()if k in("HOME","USER","LOGNAME","SUDO_UID","SUDO_GID","SUDO_USER",
          "GITHUB_ACTIONS","RUNNER_ENVIRONMENT","GITHUB_REPOSITORY","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT")}
        self.environment.update({"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C",
          "PYTHONDONTWRITEBYTECODE":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_NOSYSTEM":"1",
          "GIT_NO_LAZY_FETCH":"1","GIT_NO_REPLACE_OBJECTS":"1","GIT_OPTIONAL_LOCKS":"0"})
        self.commands=self.commands_module.Commands(held,cfg["core_source"]["path"],self.out/"commands",self.environment)
        self.envout=self.out/"environment";self.envout.mkdir(mode=0o700)
        self.env=self.environment_module.Environment(args.token,self.envout)
        self.before=None;self.installation=None;self.install_attempted=False;self.owned_closed=True
        self.installation_capture=None
        self.account_sources=None;self.material=None;self.pipeline_report=None;self.account_inputs=C.Capture()
        self.root_package=None;self.package_flags=None;self.original_qualifier=None;self.account_archived=False
    def own_command(self,label,argv,seconds,environment=None,cwd=None):
        stdout,stderr,row=self.commands.run(label,argv,cwd or self.cfg["core_source"]["path"],seconds,environment)
        return stdout,stderr,row
    def source_admission(self):
        pair=self.report["source_pair"]
        build,build_before=self.prepare.actual_build(self.held,self.cfg["build_receipt"]["path"],pair)
        C.require(self.cfg["binary"]==build["binary"]and self.cfg["jobctl_binary"]==build["jobctl_binary"],"actual retained build binaries")
        self.before={n:self.driver.source_snapshot(pair[n])for n in("core","runtime")}
        C.require(self.before==build_before,"original complete build/source physical closure")
        self.report["source_before"]={n:C.publish(self.out/(n+"-source-before.json"),C.pretty(v),0o600)for n,v in self.before.items()}
        self.prepare.verify_tool_aliases(self.cfg["tools"])
        for tool in self.cfg["tools"]:self.held.reference(tool["resolved"],cap=256<<20,links=None)
        C.require(self.cfg["python"]in[t["resolved"]for t in self.cfg["tools"]],"selected original qualification Python")
        for name in("core","runtime"):
            raw=self.held.reference(self.cfg["source_rows"][name],cap=4<<20)
            C.require(C.decode(raw)==C.source_rows(self.before[name]),"complete original source rows")
        self.held.reference(self.cfg["original_assets"]["manifest"],cap=1<<20)
        C.require(len(self.cfg["original_assets"]["files"])==27,"original assets inventory")
        for row in self.cfg["original_assets"]["files"].values():self.held.reference(row,cap=2<<20)
    def source_pin(self,rel):
        rows=C.source_rows(self.before["runtime"]);wanted=rows[rel]
        path=Path(self.cfg["runtime_source"]["path"])/rel
        raw=self.held.read(path,wanted,cap=1<<20)
        return {"path":str(path),**C.data_pin(raw)},raw
    def install_administrator_package(self):
        self.root_package=self.env.base/"administrator-package";self.root_package.mkdir(mode=0o700)
        pins={}
        for name,mode in(("install.py",0o500),("gateway.py",0o644)):
            original,raw=self.source_pin(INSTALL_REL+"/"+name)
            pins[name]=C.publish(self.root_package/name,raw,mode)
            C.require(C.capture(self.root_package/name,1<<20,pins[name])[1][4:6]==(0,0),"new administrator package ownership")
        self.package_flags=["--installer-sha256",pins["install.py"]["sha256"],"--policy-sha256",pins["gateway.py"]["sha256"]]
        original,raw=self.source_pin(INSTALL_REL+"/qualify_installation.py")
        self.original_qualifier=self.held.module(original["path"],"_ci_original_gateway_qualification",original)
        receiver=pwd.getpwuid(int(os.environ.get("SUDO_UID","0")))
        self.original_qualifier.prepare_hosted_runner_sudoers(self.args,receiver,self.out,self.report)
        self.report["administrator_package"]={"original_pins":pins,"source":str(Path(self.cfg["runtime_source"]["path"])/INSTALL_REL)}

    def clone_original_sources(self):
        source=self.env.home/"source";source.mkdir(mode=0o700)
        selected={};relations={}
        for name in("core","runtime"):
            donor=self.cfg[name+"_source"];target=source/("Core"if name=="core"else"Runtime")
            old=os.umask(0o022)
            try:
                self.own_command("clone-"+name,["/usr/bin/git","-c","gc.auto=0","-c","maintenance.auto=false",
                  "-c","core.hooksPath=/dev/null","clone","--no-hardlinks","--no-checkout",donor["path"],str(target)],120)
                self.own_command("checkout-"+name,["/usr/bin/git","--no-replace-objects","-c","core.hooksPath=/dev/null",
                  "-C",str(target),"checkout","--detach",donor["commit"]],60)
            finally:os.umask(old)
            row=C.selected_source(target,name);snapshot=self.driver.source_snapshot(row)
            C.require(C.source_rows(snapshot)==C.source_rows(self.before[name]),"actual clone complete source differs")
            relations[name]={"donor":donor,"clone":row,"snapshot":C.publish(self.out/("clone-"+name+"-before-transfer.json"),C.pretty(snapshot),0o600),
              "native_git_clone":True,"hardlinks_allowed":False,"full_source_rows_equal":True}
            selected[name]=row
        a=self.env.account
        transfer=transfer_new_tree(source,a["uid"],a["gid"])
        self.report["source_clone"]={"sources":relations,"explicit_ownership_transfer":
          C.publish(self.out/"source-ownership-transfer.json",C.pretty(transfer),0o600),
          "qualification_inherited":False}
        self.account_sources=selected
    def prepare_account_inputs(self):
        root=self.env.home/"inputs";root.mkdir(mode=0o700)
        code=root/"implementation";code.mkdir(mode=0o700)
        members={}
        for name in PIPELINE_MEMBERS:
            source=self.harness["files"][QUAL+"/"+name]
            raw=self.held.read(source["path"],source,cap=1<<20)
            members[name]=C.publish(code/name,raw,0o400)
        originals=root/"originals";originals.mkdir(mode=0o700);assets={}
        for name,row in self.cfg["original_assets"]["files"].items():
            C.require(Path(name).name==name,"flat fixed asset")
            assets[name]=C.publish(originals/name,self.held.reference(row,cap=2<<20),0o400)
        rows={}
        for name,row in self.cfg["source_rows"].items():
            rows[name]=C.publish(root/(name.upper()+"_SOURCE_ROWS.json"),self.held.reference(row,cap=4<<20),0o400)
        raw=self.held.reference(self.cfg["build_receipt"],cap=8<<20)
        build=C.publish(root/"BUILD_RECEIPT.json",raw,0o400)
        original_binary=self.cfg["binary"]
        raw=self.held.read(original_binary["path"],original_binary,cap=512<<20)
        binary={**C.publish(root/"hepta-runtime",raw,0o500),
          "source_commit":C.RUNTIME["commit"],"source_tree":C.RUNTIME["tree"]}
        ordinary=self.environment_module.ordinary_configuration(self.env.account,self.env.ssh,
          str(self.env.home/"controller-state"),str(self.env.home/"remote-state"))
        config=C.publish(root/"ORDINARY_RUNTIME_CONFIG.json",C.wire(ordinary),0o600)
        authority={"host":"ci-original-producers","ssh_target":self.env.ssh["target"],
          "remote_state_dir":ordinary["hosts"]["ci-original-producers"]["remote_state_dir"],
          "execution_mode":"operator","controller_state_dir":ordinary["state_dir"],
          "worker_state_root":str(self.env.home/"store")}
        authority_pin=C.publish(root/"AUTHORITY.json",C.wire(authority)[:-1],0o600)
        temporary=self.env.home/"temporary";temporary.mkdir(mode=0o700)
        temp_transfer=transfer_new_tree(temporary,self.env.account["uid"],self.env.account["gid"])
        environment={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC","HOME":str(self.env.home),
          "USER":self.env.account["name"],"LOGNAME":self.env.account["name"],"PYTHONDONTWRITEBYTECODE":"1",
          "TMPDIR":str(temporary),"GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_NOSYSTEM":"1",
          "GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1","GIT_NO_REPLACE_OBJECTS":"1",
          "CLANG":"/usr/bin/clang-20","HEPTA_CLANG":"/usr/bin/clang-20"}
        product_driver={"path":str(Path(self.account_sources["runtime"]["path"])/C.DRIVER_REL),**C.DRIVER_PIN}
        cfg={"schema":"hepta.audit.native-read-disposable-ci-pipeline.v1.input",
          "core_source":self.account_sources["core"],"runtime_source":self.account_sources["runtime"],
          "source_rows":rows,"original_assets":assets,"python":self.cfg["python"],"authority":authority_pin,
          "ordinary_runtime_config":config,"binary":binary,"build_receipt":build,"driver":product_driver,
          "bridge":members["run_original_phase_over_mcp.py"],
          "implementation":{n:members[n]for n in("ci_commands.py","rebind_original_adapters.py","run_original_pipeline.py")},
          "workspace":str(self.env.home/"original-pipeline"),"journal_root":str(self.env.home/"release-ledger"),
          "environment":environment,"token":self.args.token}
        pipeline_input=C.publish(root/"PIPELINE_INPUT.json",C.pretty(cfg),0o600)
        transfer=transfer_new_tree(root,self.env.account["uid"],self.env.account["gid"])
        self.report["account_input_ownership_transfer"]=C.publish(self.out/"account-input-ownership-transfer.json",
          C.pretty({"inputs":transfer,"temporary":temp_transfer}),0o600)
        self.report["copied_build_receipt"]={"original":self.cfg["build_receipt"],"copy":build,"full_bytes_equal":True,
          "transitive_original_paths_rewritten":False}
        self.report["copied_binary"]={"original":original_binary,"copy":binary,"complete_bytes_equal":True}
        for row in(*members.values(),*assets.values(),*rows.values(),build,authority_pin,config,pipeline_input):
            self.account_inputs.reference(row,cap=8<<20)
        self.account_inputs.read(binary["path"],binary,cap=512<<20)
        self.material={"root":root,"members":members,"assets":assets,"source_rows":rows,"build_receipt":build,
          "binary":binary,"authority":authority_pin,"ordinary_runtime_config":config,"driver":product_driver,
          "pipeline":cfg,"pipeline_input":pipeline_input,"environment":environment}

    def run_pipeline(self):
        m=self.material;self.env.check_manager("before-original-pipeline");self.owned_closed=False
        command=self.env.operator_argv([self.cfg["python"]["path"],"-I","-B",m["members"]["run_original_pipeline.py"]["path"],
          "--input",m["pipeline_input"]["path"],"--expected-input-sha256",m["pipeline_input"]["sha256"]])
        primary=None
        try:self.own_command("original-pipeline",command,5400)
        except BaseException as error:primary=error
        finally:
            path=Path(m["pipeline"]["workspace"])/"REPORT.json"
            try:
                row,raw,_=exact_file(path,cap=32<<20);report=C.decode(raw)
                C.require(report["schema"]=="hepta.audit.native-read-disposable-ci-pipeline.v1"
                  and report["source_pair"]==self.account_sources,"actual pipeline identity")
                self.report["original_pipeline"]=row;self.pipeline_report=report
                self.owned_closed=report["original_processes_closed"]is True and self.commands.all_closed
                self.report["original_processes_closed"]=self.owned_closed
                C.require(report["status"]=="PASS"and report["complete_pipeline_passed"]is True
                  and report["complete_source_unchanged"]is True and report["captured_inputs_unchanged"]is True
                  and report["errors"]==[] and self.owned_closed,"same-head original pipeline did not complete")
                self.report["native_pipeline_passed"]=True
            except BaseException as error:
                if primary is None:primary=error
                else:primary.add_note("pipeline original report: "+repr(error))
            try:self.env.check_manager("after-original-pipeline")
            except BaseException as error:
                if primary is None:primary=error
                else:primary.add_note("original manager after pipeline: "+repr(error))
        if primary is not None:raise primary
    def install_gateway(self):
        a=self.env.account;self.install_attempted=True;self.report["gateway_removed"]=False
        command=["/usr/bin/python3","-I","-S","-B",str(self.root_package/"install.py"),"install",
          "--operator-uid",str(a["uid"]),"--operator-gid",str(a["gid"]),
          "--runtime-commit",C.RUNTIME["commit"],"--runtime-tree",C.RUNTIME["tree"],"--core-commit",C.CORE["commit"],
          "--python","/usr/bin/python3","--active-jobs","3","--cpu-quota-percent","100",
          "--memory-max-bytes","2147483648","--minimum-nice","0",*self.package_flags]
        stdout,stderr,command_record=self.own_command("install-original-gateway",command,180)
        C.require(stderr==b"","original installation diagnostics")
        installed=C.decode(stdout)
        C.require(installed["schema"]=="hepta.hia.worker-manager-install-result.v1"and installed["status"]=="INSTALLED",
          "original installation result")
        row,raw,physical=exact_file(installed["installation"],cap=65536)
        C.require(row["sha256"]==installed["installation_sha256"]and physical[4:6]==(0,0)
          and stat.S_IMODE(physical[2])==0o644,"actual root installation identity")
        self.installation=installed
        self.report["installation"]={"result":command_record["original_files"]["stdout"],"configuration":row,
          "physical":list(physical),"original_result":installed,"whole_native_qualification_inherited":False}
        pins=self.report["administrator_package"]["original_pins"]
        self.installation_capture=retain_installation_capture(installed,self.out/"installed-original-bytes",
          pins["install.py"],pins["gateway.py"],0)
        self.report["installation"]["retained_original_files"]=self.installation_capture["record"]
    def success_policy(self):
        m=self.material;out=self.env.home/"success-policy-r1"
        value={"schema":"hepta.audit.native-read-ci-success-policy-build.v1.input",
          "runtime_source":self.account_sources["runtime"],"core_source":self.account_sources["core"],
          "compiler":m["assets"]["B3.image.bin"],"python":self.cfg["python"]}
        inputdir=self.env.home/"success-policy-input";inputdir.mkdir(mode=0o700)
        selected=C.publish(inputdir/"INPUT.json",C.pretty(value),0o600)
        relation=transfer_new_tree(inputdir,self.env.account["uid"],self.env.account["gid"])
        self.report["policy_input_ownership_transfer"]=C.publish(self.out/"policy-input-ownership-transfer.json",C.pretty(relation),0o600)
        command=self.env.operator_argv([self.cfg["python"]["path"],"-I","-B",m["members"]["compile_success_policy.py"]["path"],
          "--input",selected["path"],"--expected-input-sha256",selected["sha256"],"--output",str(out)])
        self.own_command("original-success-policy",command,300)
        row,raw,_=exact_file(out/"POLICY_BUILD.json",cap=8<<20);record=C.decode(raw)
        C.require(record["status"]=="PASS"and record["actual_policy_compile"]is True and record["source_unchanged"]is True
          and record["inputs_unchanged"]is True and record["errors"]==[]
          and record["owner"]["qualification_seconds"]==20 and record["owner"]["cleanup_seconds"]==3,
          "actual original success-policy compilation")
        self.report["success_policy"]=row
        return row

    def materialize_consumer(self,stage,value):
        C.require(stage in("driver","terminal"),"explicit consumer preparation stage")
        entry=self.harness["files"][QUAL+"/prepare_installed_consumer.py"]
        selected=C.publish(self.out/(stage+"-preparation-input.json"),C.pretty(value),0o600)
        out=self.env.home/("consumer-"+stage+"-r1")
        command=["/usr/bin/python3","-I","-S","-B",entry["path"],"--stage",stage,"--input",selected["path"],
          "--expected-input-sha256",selected["sha256"],"--output",str(out)]
        self.own_command("prepare-"+stage,command,180)
        report_pin,raw,_=exact_file(out/"REPORT.json",cap=8<<20);record=C.decode(raw)
        C.require(record["schema"]=="hepta.audit.native-read-ci-consumer-preparation.v1"
          and record["stage"]==stage and record["passed"]is True and record["original_inputs_unchanged"]is True
          and record["native_execution_started"]is False,"actual pure consumer materialization")
        actual_input,input_raw,_=exact_file(out/"INPUT.json",cap=2<<20)
        C.require(record["consumer_input"]==actual_input,"materialized exact consumer input")
        digest,digest_raw,_=exact_file(out/"INPUT.sha256",cap=65)
        C.require(digest_raw==(actual_input["sha256"]+"\n").encode(),"consumer independent digest")
        C.require(not(out/"execution").exists(),"consumer output cannot be precreated")
        transferred=transfer_new_tree(out,self.env.account["uid"],self.env.account["gid"])
        C.require(exact_file(out/"INPUT.json",actual_input,2<<20)[1]==input_raw
          and exact_file(out/"REPORT.json",report_pin,8<<20)[1]==raw,"ownership transfer changed prepared bytes")
        relation=C.publish(self.out/(stage+"-ownership-transfer.json"),C.pretty(transferred),0o600)
        self.report[stage+"_preparation"]={"report":report_pin,"input":actual_input,"input_digest":digest,
          "ownership_transfer":relation,"actual_execution_output":str(out/"execution")}
        return out,record,actual_input
    def consume_installed(self,policy):
        C.require(self.pipeline_report is not None and self.report["native_pipeline_passed"],"actual fresh pipeline required")
        p=dict(self.pipeline_report["native_products"])
        for name in("collection","capsule","native_identity"):
            C.require(type(p[name])is dict,"original native member pin")
            p[name]=p[name]["path"]
        m=self.material
        value={"schema":"hepta.audit.native-read-ci-consumer-preparation.v1.input",
          "runtime_source":self.account_sources["runtime"],"core_source":self.account_sources["core"],
          "binary":m["binary"],"build_receipt":m["build_receipt"],"authority":m["authority"],
          "ordinary_runtime_config":m["ordinary_runtime_config"],
          "installation":self.report["installation"]["configuration"],
          "installation_result":self.report["installation"]["result"],"success_policy":policy,"native_products":p}
        driver_out,prepared,selected=self.materialize_consumer("driver",value)
        self.env.check_manager("before-installed-driver");self.owned_closed=False
        command=self.env.operator_argv(["/usr/bin/env","HEPTA_REAL_RUST_NATIVE_READ_INPUT="+selected["path"],
          self.cfg["python"]["path"],"-I","-B",m["driver"]["path"]])
        self.own_command("actual-installed-rust-mcp",command,900)
        actual_report,raw,_=exact_file(driver_out/"execution/REPORT.json",cap=32<<20)
        actual_input,input_raw,_=exact_file(driver_out/"execution/INPUT.json",cap=2<<20)
        record=C.decode(raw)
        C.require(record["passed"]is True and record["actual_rust_owner_capture_observed"]is True
          and record["same_request_same_owner_after_rust_restart"]is True
          and record["complete_source_pair_unchanged"]is True,"actual installed Rust content/original-owner qualification")
        C.require(input_raw==exact_file(selected["path"],selected,2<<20)[1],"actual driver input differs")
        self.report["actual_rust_mcp"]={"report":actual_report,"input":actual_input}
        self.report["actual_rust_mcp_passed"]=True
        terminal_value={"schema":"hepta.audit.native-read-ci-consumer-preparation.v1.terminal-input",
          "driver_preparation":self.report["driver_preparation"]["report"],
          "qualification_report":actual_report,"qualification_input":actual_input}
        terminal_out,terminal_prepared,terminal_input=self.materialize_consumer("terminal",terminal_value)
        observer=Path(self.account_sources["runtime"]["path"])/OBSERVER_REL
        exact_file(observer,OBSERVER_PIN,1<<20)
        command=self.env.operator_argv(["/usr/bin/env","HEPTA_REAL_RUST_NATIVE_READ_TERMINAL_INPUT="+terminal_input["path"],
          self.cfg["python"]["path"],"-I","-B",str(observer)])
        self.own_command("actual-original-installed-terminal",command,900)
        row,raw,_=exact_file(terminal_out/"execution/REPORT.json",cap=32<<20);terminal=C.decode(raw)
        C.require(terminal["passed"]is True and terminal["actual_rust_mcp_terminal_qualified"]is True
          and terminal["complete_source_pair_unchanged"]is True and terminal["jobs"]
          and all(r["passed"]is True for r in terminal["jobs"]),"complete original installed success custody/release")
        self.report["actual_installed_terminal"]=row;self.report["actual_installed_terminal_passed"]=True
        self.owned_closed=self.commands.all_closed
        self.report["original_processes_closed"]=self.owned_closed
        self.env.check_manager("after-installed-terminal")
    def preserve_account_evidence(self):
        C.require(self.owned_closed and self.commands.all_closed,"unknown process ownership cannot become an immutable archive")
        self.account_inputs.recheck()
        archive=self.out/"account-evidence";archive.mkdir(mode=0o700)
        evidence=[]
        names=("inputs","original-pipeline","success-policy-input","success-policy-r1",
          "consumer-driver-r1","consumer-terminal-r1")
        for name in names:
            src=self.env.home/name
            if src.exists():
                C.require(src.is_dir()and not src.is_symlink(),"owned evidence root type")
                evidence.append(archive_tree(src,archive/name))
        self.report["retained_account_evidence"]=C.publish(self.out/"ACCOUNT_EVIDENCE.json",C.pretty(evidence),0o600)
        self.account_archived=True
    def remove_gateway(self):
        if not self.install_attempted:
            self.report["gateway_removed"]=True;return
        C.require(self.installation is not None,"installation attempt has no authoritative result; retain it")
        C.require(self.owned_closed and self.commands.all_closed,"original jobs not closed; no authority removal")
        C.require(self.installation_capture is not None,"original installation bytes were not retained; no removal")
        recheck_installation_capture(self.installation_capture)
        self.report["installation"]["original_bytes_rechecked_before_removal"]=True
        directory=self.out/"root-manager-originals";directory.mkdir(mode=0o700)
        records=self.original_qualifier.retain_root_records(self.installation,directory)
        self.report["original_root_records"]=records
        C.require(records["active_count"]==0,"original installed manager still has active ownership")
        command=["/usr/bin/python3","-I","-S","-B",str(self.root_package/"install.py"),"remove",
          "--installation",self.installation["installation"],"--installation-sha256",self.installation["installation_sha256"],
          *self.package_flags]
        stdout,stderr,row=self.own_command("remove-original-gateway",command,180)
        result=C.decode(stdout)
        C.require(stderr==b""and result["schema"]=="hepta.hia.worker-manager-uninstall-result.v1"
          and result["status"]=="REMOVED"and result["installation_sha256"]==self.installation["installation_sha256"]
          and result["completed_original_records_retained"]is True and result["other_installations_changed"]is False
          and result["apparmor_policy_changed"]is False and result["global_sysctl_changed"]is False,
          "complete original authority removal")
        self.report["gateway_removal"]={"result":row["original_files"]["stdout"],"original":result}
        self.report["gateway_removed"]=True
    def execute(self):
        self.source_admission();self.env.admit();self.install_administrator_package()
        self.env.start_manager();self.env.start_ssh();self.clone_original_sources();self.prepare_account_inputs()
        self.run_pipeline();self.install_gateway();policy=self.success_policy();self.consume_installed(policy)
    def finish(self,primary):
        self.owned_closed=self.owned_closed and self.commands.all_closed
        self.report["original_processes_closed"]=self.owned_closed
        if self.env.account is not None:
            try:self.preserve_account_evidence()
            except BaseException as error:
                self.report["cleanup_errors"].append({"where":"preserve original account evidence","error":repr(error)})
                if primary is None:primary=error
                else:primary.add_note("preserve original account evidence: "+repr(error))
            try:self.remove_gateway()
            except BaseException as error:
                self.report["cleanup_errors"].append({"where":"original gateway removal","error":repr(error)})
                if primary is None:primary=error
                else:primary.add_note("original gateway removal: "+repr(error))
        try:
            closed=self.env.finish(original_processes_closed=self.owned_closed and self.account_archived,
              gateway_removed=self.report["gateway_removed"])
            C.require(closed,"owned CI environment cleanup incomplete")
            self.report["environment"]=exact_file(self.envout/"OWNED_ENVIRONMENT.json",cap=8<<20)[0]
            self.report["owned_environment_removed"]=self.env.account is None or self.env.report.get("account_removed")is True
        except BaseException as error:
            self.report["cleanup_errors"].append({"where":"owned environment cleanup","error":repr(error)})
            if primary is None:primary=error
            else:primary.add_note("owned environment cleanup: "+repr(error))
        if self.before is not None:
            try:
                after={n:self.driver.source_snapshot(self.cfg[n+"_source"])for n in("core","runtime")}
                self.report["source_after"]={n:C.publish(self.out/(n+"-source-after.json"),C.pretty(v),0o600)for n,v in after.items()}
                C.require(after==self.before,"complete original sources changed")
                self.report["complete_source_pair_unchanged"]=True
            except BaseException as error:
                self.report["cleanup_errors"].append({"where":"source closure","error":repr(error)})
                if primary is None:primary=error
                else:primary.add_note("source closure: "+repr(error))
        try:
            actual=root_harness_snapshot(Path(self.harness["root"]),self.held)
            C.require(actual=={k:v for k,v in self.harness.items()if k!="root"},"complete harness source changed")
            self.prepare.verify_tool_aliases(self.cfg["tools"]);self.held.recheck()
            self.report["original_inputs_unchanged"]=True
        except BaseException as error:
            self.report["cleanup_errors"].append({"where":"harness/tools/input closure","error":repr(error)})
            if primary is None:primary=error
            else:primary.add_note("harness/tools/input closure: "+repr(error))
        self.report["orchestration_commands"]=self.commands.rows
        passed=(primary is None and not self.report["errors"]and not self.report["cleanup_errors"]
          and all(self.report.get(k)is True for k in("native_pipeline_passed","actual_rust_mcp_passed",
            "actual_installed_terminal_passed","original_processes_closed","gateway_removed","owned_environment_removed",
            "complete_source_pair_unchanged","original_inputs_unchanged")))
        self.report["status"]="PASS"if passed else"FAIL"
        self.report["actual_installed_native_read_qualified"]=passed
        try:result=C.publish(self.out/"REPORT.json",C.pretty(self.report),0o600)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("fixture report publication: "+repr(error))
            result=None
        return primary,result

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--ephemeral-ci-fixture",action="store_true",required=True)
    p.add_argument("--tighten-hosted-runner-sudoers-mode",action="store_true",required=True)
    p.add_argument("--input",required=True);p.add_argument("--expected-input-sha256",required=True)
    p.add_argument("--token",required=True);args=p.parse_args()
    C.require(re.fullmatch("[0-9a-f]{64}",args.expected_input_sha256)is not None,"independent input SHA spelling")
    held=C.Capture();held.read(_COMMON,{"bytes":14115,"sha256":"3ba471607a801d9617920d5e916d05e5742c48e890f6e84d962d3c45eaef17f5"})
    C.require(held.files[str(_COMMON)][1]==_stamp(_before),"first bootstrap identity")
    held.modules.append((C.__name__,C,str(_COMMON)))
    cfg,raw,harness=validate_input(held,args.input,args.expected_input_sha256,args)
    os.umask(0o077);fixture=Fixture(cfg,raw,harness,held,args);primary=None;result=None
    try:fixture.execute()
    except BaseException as error:
        primary=error;fixture.report["errors"].append({"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:primary,result=fixture.finish(primary)
    if result is not None:print(json.dumps({"status":fixture.report["status"],"report":result},sort_keys=True),flush=True)
    if primary is not None:raise primary
    C.require(fixture.report["status"]=="PASS","actual installed fixture did not qualify")
    return 0
if __name__=="__main__":raise SystemExit(main())
