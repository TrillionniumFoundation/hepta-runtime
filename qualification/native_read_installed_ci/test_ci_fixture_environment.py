#!/usr/bin/env python3
"""Finite inert controls for the disposable CI environment; never administer this host."""
import copy,errno,importlib.util,json,os,pathlib,sys,tempfile,types,unittest
from unittest import mock
SOURCE=pathlib.Path(__file__).with_name("ci_fixture_environment.py")
spec=importlib.util.spec_from_file_location("_inert_ci_environment",SOURCE)
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
class Controls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="owned-ci-inert-");self.root=pathlib.Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def unit(self,active=True):
        return {"Id":"user@1277.service","LoadState":"loaded","ActiveState":"active"if active else"inactive",
            "SubState":"running"if active else"dead","MainPID":"334455"if active else"0",
            "InvocationID":"a"*32 if active else"","ControlGroup":"/user.slice/user-1277.slice/user@1277.service"if active else"",
            "User":"1277"}
    def test_complete_unit_properties(self):
        row=self.unit();raw="\n".join(k+"="+v for k,v in row.items()).encode()+b"\n"
        self.assertEqual(m.parse_properties(raw),row)
    def test_missing_duplicate_unknown_properties(self):
        raw="\n".join(k+"="+v for k,v in self.unit().items()).encode()+b"\n"
        for changed in(raw.split(b"\n",1)[1],raw+b"Id=user@1277.service\n",raw+b"Extra=ignored\n"):
            with self.assertRaises(ValueError):m.parse_properties(changed)
    def test_property_bounds_and_encoding(self):
        for raw in(b"",b"x"*16385,b"\xff"):
            with self.assertRaises((ValueError,UnicodeError)):m.parse_properties(raw)
    def test_fresh_inactive_manager(self):
        m.inactive_manager(self.unit(False),1277)
    def test_existing_manager_is_never_adopted(self):
        for k,v in(("ActiveState","active"),("MainPID","77"),("ControlGroup","/existing"),
            ("InvocationID","a"*32),("Id","user@1000.service")):
            row=self.unit(False);row[k]=v
            with self.assertRaises(ValueError):m.inactive_manager(row,1277)
    def test_active_manager_exact_identity(self):
        self.assertEqual(m.active_manager(self.unit(),1277),334455)
    def test_foreign_or_invalid_active_identity(self):
        for k,v in(("User","0"),("ControlGroup","/user.slice/user-1278.slice/user@1277.service"),
            ("InvocationID","0"*32),("MainPID","0003"),("Id","user@1278.service"),("SubState","dead")):
            row=self.unit();row[k]=v
            with self.assertRaises(ValueError):m.active_manager(row,1277)
        with self.assertRaises(ValueError):m.active_manager(self.unit(),True)
    def proc_stat(self,pid,name,ticks):
        fields=["S","1"]+["0"]*17+[str(ticks)]+["0"]*4
        return (str(pid)+" ("+name+") "+" ".join(fields)+"\n").encode()
    def test_proc_name_parentheses_and_starttime(self):
        raw=self.proc_stat(77,"worker ) name (still",123456)
        self.assertEqual(m.start_ticks(raw,77),123456)
    def test_proc_truncation_pid_and_exact_ticks(self):
        for raw in(b"77 (x) S",self.proc_stat(78,"x",1),self.proc_stat(77,"x",0)):
            with self.assertRaises(ValueError):m.start_ticks(raw,77)
    def identity(self):
        p={"pid":334455,"start_ticks":99,"uid":1277,"cmdline_sha256":"1"*64,"status_sha256":"2"*64}
        return {"unit":self.unit(),"process":p}
    def test_same_live_identity(self):
        first=self.identity();changed=dict(first["process"]);changed["status_sha256"]="3"*64
        m.unchanged_manager(first,first["unit"],changed)
    def test_replaced_manager_rejected(self):
        for k,v in(("pid",334456),("start_ticks",100),("uid",1278),("cmdline_sha256","4"*64)):
            first=self.identity();p=dict(first["process"]);p[k]=v
            with self.assertRaises(ValueError):m.unchanged_manager(first,first["unit"],p)
        first=self.identity();current=dict(first["unit"]);current["InvocationID"]="b"*32
        with self.assertRaises(ValueError):m.unchanged_manager(first,current,first["process"])
    def test_private_ssh_closed_local_route(self):
        raw=m.private_config("hiaci12a1",22022,self.root/"private").decode().splitlines()
        self.assertEqual(raw[:4],["Host *","Hostname 127.0.0.1","User hiaci12a1","Port 22022"])
        values=dict(line.split(" ",1)for line in raw[1:])
        self.assertEqual(values["StrictHostKeyChecking"],"yes");self.assertEqual(values["IdentityAgent"],"none")
        self.assertEqual(values["PasswordAuthentication"],"no");self.assertEqual(values["ClearAllForwardings"],"yes")
        self.assertEqual(len(raw),6+len(m.PRIVATE_OPTIONS))
    def test_private_ssh_foreign_route_refused(self):
        for user,port,path in(("root",22022,self.root),("name space",22022,self.root),
            ("hiaci1",22,self.root),("hiaci1",False,self.root),("hiaci1",22022,self.root/"with space")):
            with self.assertRaises(ValueError):m.private_config(user,port,path)
    def test_fixed_host_key_format(self):
        self.assertEqual(m.known_host(22022,b"ssh-ed25519 QUJD comment\n"),
            b"[127.0.0.1]:22022 ssh-ed25519 QUJD\n")
        for raw in(b"ssh-rsa QUJD\n",b"ssh-ed25519 @@@\n",b"ssh-ed25519 QUJD a b\n"):
            with self.assertRaises(ValueError):m.known_host(22022,raw)
    def test_ordinary_config_has_no_hia_or_fallback(self):
        account={"name":"hiaci1","uid":1277};ssh={"user":"hiaci1","target":"ssh://hiaci1@127.0.0.1:22022",
            "port":22022,"config":str(self.root/"config")}
        cfg=m.ordinary_configuration(account,ssh,str(self.root/"controller"),str(self.root/"remote"))
        self.assertEqual(set(cfg),{"state_dir","hosts"});h=cfg["hosts"]["ci-original-producers"]
        self.assertFalse(h["allow_detached_fallback"]);self.assertEqual(h["privileged_actions"],{})
        self.assertTrue(h["allow_execute"]and h["allow_job_network"])
        ssh["target"]="ssh://other@127.0.0.1:22022"
        with self.assertRaises(ValueError):m.ordinary_configuration(account,ssh,str(self.root),str(self.root/"r"))

    def test_administrator_and_isolation_gate_precedes_mutation(self):
        env=m.Environment("12-1",self.root)
        with mock.patch.object(m,"sys_flags",return_value=False),mock.patch.object(m,"success",side_effect=AssertionError("no mutation")):
            with self.assertRaises(ValueError):env.admit()
        self.assertFalse(env.report["account_created"])
    def test_unknown_original_jobs_retain_services(self):
        env=m.Environment("12-1",self.root);env.account={"name":"inert","uid":1277,"gid":1277,"home":str(self.root)}
        env.report["kernel_before"]={}
        with mock.patch.object(m,"kernel_policy",return_value={}),mock.patch.object(env,"stop_ssh")as ssh,mock.patch.object(env,"stop_manager")as manager:
            self.assertFalse(env.finish(original_processes_closed=False,gateway_removed=True))
        ssh.assert_not_called();manager.assert_not_called()
        self.assertIn("retain account",env.report["cleanup_errors"][0]["message"])
    def test_unknown_gateway_retain_services(self):
        env=m.Environment("13-1",self.root);env.account={"name":"inert","uid":1277,"gid":1277,"home":str(self.root)}
        env.report["kernel_before"]={}
        with mock.patch.object(m,"kernel_policy",return_value={}),mock.patch.object(env,"stop_ssh")as ssh:
            self.assertFalse(env.finish(original_processes_closed=True,gateway_removed=False))
        ssh.assert_not_called()
    def test_inert_command_retains_exact_streams(self):
        r,out,err=m.bounded([sys.executable,"-I","-S","-B","-c","import sys;sys.stdout.buffer.write(b'original\\n');sys.stderr.buffer.write(b'diagnostic\\n')"],
            self.root,"inert",20)
        self.assertEqual((r["returncode"],out,err),(0,b"original\n",b"diagnostic\n"))
        self.assertTrue(r["cleanup_completed"]);self.assertFalse(r["complete_family_or_ECHILD_claimed"])
        self.assertEqual((self.root/"inert.stdout").read_bytes(),out)
        self.assertEqual((self.root/"inert.stderr").read_bytes(),err)
    def test_original_nonzero_is_not_success(self):
        with self.assertRaisesRegex(ValueError,"failed"):
            m.success([sys.executable,"-I","-S","-B","-c","raise SystemExit(7)"],self.root,"nonzero",20)
        r=json.loads((self.root/"nonzero.json").read_bytes());self.assertEqual(r["returncode"],7)
    def test_timeout_retains_failure_and_reaped_leader(self):
        with self.assertRaises(ValueError):
            m.bounded([sys.executable,"-I","-S","-B","-c","import time;time.sleep(5)"],self.root,"timeout",1)
        r=json.loads((self.root/"timeout.json").read_bytes());self.assertTrue(r["cleanup_completed"])
        self.assertNotEqual(r["returncode"],0);self.assertIsNotNone(r["error"])
    def test_stdout_bound_is_checked_while_reading(self):
        with self.assertRaisesRegex(ValueError,"output bound"):
            m.bounded([sys.executable,"-I","-S","-B","-c","import os;os.write(1,b'x'*(9<<20))"],self.root,"large",20)
        self.assertLessEqual((self.root/"large.stdout").stat().st_size,(8<<20)+1)
        r=json.loads((self.root/"large.json").read_bytes());self.assertTrue(r["cleanup_completed"])
    def test_publication_preserves_write_primary(self):
        primary=OSError(errno.ENOSPC,"write-primary");secondary=OSError(errno.EIO,"close-secondary");close=os.close
        def bad_close(fd):close(fd);raise secondary
        with mock.patch.object(m.os,"write",side_effect=primary),mock.patch.object(m.os,"close",side_effect=bad_close):
            with self.assertRaises(OSError)as got:m.publish(self.root/"published",b"x")
        self.assertIs(got.exception,primary);self.assertIn("close-secondary"," ".join(primary.__notes__))
    def test_input_preserves_read_primary(self):
        p=self.root/"input";p.write_bytes(b"x")
        primary=OSError(errno.EIO,"read-primary");secondary=OSError(errno.EIO,"close-secondary");close=os.close
        def bad_close(fd):close(fd);raise secondary
        with mock.patch.object(m.os,"read",side_effect=primary),mock.patch.object(m.os,"close",side_effect=bad_close):
            with self.assertRaises(OSError)as got:m.small_file(p,16)
        self.assertIs(got.exception,primary);self.assertIn("close-secondary"," ".join(primary.__notes__))

    def session_fields(self):
        return {"Id":"c7","User":"1277","Name":"hiaci12a1","Leader":"4411",
            "Service":"sshd","Type":"unspecified","Class":"user","Remote":"yes",
            "RemoteHost":"127.0.0.1","Scope":"session-c7.scope","State":"online"}
    def session_wire(self,row):
        return ("\n".join(k+"="+v for k,v in row.items())+"\n").encode()
    def test_held_session_requires_actual_pam_identity(self):
        row=self.session_fields()
        self.assertEqual(m.session_properties(self.session_wire(row),{"uid":1277,"name":"hiaci12a1"},"c7"),row)
    def test_held_session_refuses_crossed_user_service_scope(self):
        for key,value in {"User":"1278","Name":"other","Service":"login","Class":"background",
            "Remote":"no","RemoteHost":"127.0.0.2","Scope":"session-c8.scope","State":"closing","Leader":"0"}.items():
            row=self.session_fields();row[key]=value
            with self.subTest(field=key),self.assertRaises(ValueError):
                m.session_properties(self.session_wire(row),{"uid":1277,"name":"hiaci12a1"},"c7")
    def test_held_session_closed_fields_and_name(self):
        raw=self.session_wire(self.session_fields())
        for bad in(raw+b"Unknown=x\n",raw+b"Id=c7\n",raw.split(b"\n",1)[1]):
            with self.assertRaises(ValueError):m.session_properties(bad,{"uid":1277,"name":"hiaci12a1"},"c7")
        for name in("","../c7",".","..","c7\n"):
            with self.assertRaises(ValueError):m.session_properties(raw,{"uid":1277,"name":"hiaci12a1"},name)
    def test_session_same_owner_refuses_replaced_process(self):
        original={"properties":self.session_fields(),"leader":{"pid":4411,"start_ticks":22},
            "remote":{"pid":4412,"start_ticks":23},"client":{"pid":4413,"start_ticks":24}}
        m.same_session(original,original["properties"],original["leader"],original["remote"],original["client"])
        for name in("leader","remote","client"):
            changed=copy.deepcopy(original);changed[name]["start_ticks"]+=1
            with self.subTest(process=name),self.assertRaises(ValueError):
                m.same_session(original,changed["properties"],changed["leader"],changed["remote"],changed["client"])
        changed=copy.deepcopy(original);changed["properties"]["Leader"]="4419"
        with self.assertRaises(ValueError):m.same_session(original,changed["properties"],original["leader"],original["remote"],original["client"])
    def test_unconfirmed_session_retains_all_services(self):
        env=m.Environment("12-1",self.root);env.account={"name":"inert","uid":1277}
        env.session_client=object();env.report["kernel_before"]={}
        with mock.patch.object(m,"kernel_policy",return_value={}),mock.patch.object(env,"stop_manager")as manager,mock.patch.object(env,"stop_ssh")as ssh:
            self.assertFalse(env.finish(original_processes_closed=True,gateway_removed=True))
        manager.assert_not_called();ssh.assert_not_called()
        self.assertIn("unconfirmed held PAM session",env.report["cleanup_errors"][0]["message"])
    def test_known_cleanup_keeps_session_until_manager_stop(self):
        env=m.Environment("12-1",self.root);env.account={"name":"inert","uid":1277}
        env.report["kernel_before"]={};calls=[]
        def action(name):
            def call(*args,**kwargs):calls.append(name)
            return call
        with mock.patch.object(m,"kernel_policy",return_value={}),mock.patch.object(env,"check_ssh_files"),\
             mock.patch.object(env,"stop_manager",side_effect=action("manager")),\
             mock.patch.object(env,"stop_session",side_effect=action("session")),\
             mock.patch.object(env,"confirm_session_removed",side_effect=action("scope")),\
             mock.patch.object(env,"stop_ssh",side_effect=action("sshd")),\
             mock.patch.object(env,"stop_runtime_directory",side_effect=action("runtime")),\
             mock.patch.object(env,"check_account"),mock.patch.object(m,"success",side_effect=action("account")),\
             mock.patch.object(m.pwd,"getpwnam",side_effect=KeyError):
            self.assertTrue(env.finish(original_processes_closed=True,gateway_removed=True))
        self.assertEqual(calls,["manager","session","scope","sshd","runtime","account"])
    def test_inert_holder_preserves_ready_and_close_protocol(self):
        child=m.subprocess.Popen([sys.executable,"-I","-S","-B","-c",m.SESSION_CODE],
            stdin=m.subprocess.PIPE,stdout=m.subprocess.PIPE,stderr=m.subprocess.PIPE,
            env={**os.environ,"XDG_SESSION_ID":"c7"})
        try:
            ready=child.stdout.readline();record=json.loads(ready)
            self.assertEqual(record["state"],"READY");self.assertEqual(record["pid"],child.pid)
            self.assertEqual(record["uid"],os.getuid());self.assertIsNone(child.poll())
            remainder,err=child.communicate(b"finish-owned-ci-session\n",timeout=3)
            closed=dict(record);closed["state"]="CLOSED"
            self.assertEqual(child.returncode,0);self.assertEqual(err,b"");self.assertEqual(json.loads(remainder),closed)
        finally:
            if child.poll()is None:child.kill();child.wait(timeout=3)
            for stream in(child.stdin,child.stdout,child.stderr):
                if stream is not None:stream.close()
    def test_active_scope_cannot_be_marked_removed(self):
        env=m.Environment("12-1",self.root);env.session_client=object()
        env.session={"properties":{"Scope":"session-c7.scope"}};env.report["held_pam_session_closed"]={}
        raw=b"Id=session-c7.scope\nLoadState=loaded\nActiveState=active\nSubState=running\nControlGroup=/user.slice/session-c7.scope\n"
        with mock.patch.object(m,"bounded",return_value=({"returncode":0},raw,b"")):
            with self.assertRaises(ValueError):env.confirm_session_removed()
        self.assertNotIn("held_pam_session_removed",env.report)
    def test_proc_observation_preserves_primary_plus_close(self):
        path=self.root/"proc-input";path.write_bytes(b"x")
        primary=OSError(errno.EIO,"proc-read-primary");secondary=OSError(errno.EIO,"proc-close-secondary");close=os.close
        def bad_close(fd):close(fd);raise secondary
        with mock.patch.object(m.os,"read",side_effect=primary),mock.patch.object(m.os,"close",side_effect=bad_close):
            with self.assertRaises(OSError)as got:m.proc_bytes(path,32)
        self.assertIs(got.exception,primary);self.assertIn("proc-close-secondary"," ".join(primary.__notes__))

    def bare_route_fixture(self):
        env=m.Environment("12-1",self.root);env.home=self.root/"operator";env.home.mkdir(mode=0o700)
        client=env.home/".hia-private-ssh";client.mkdir(mode=0o700)
        account=env.home/".ssh";account.mkdir(mode=0o700)
        a=types.SimpleNamespace(pw_name="hiaci12a1",pw_uid=os.getuid(),pw_gid=os.getgid())
        raw=m.private_config(a.pw_name,22022,client);m.publish(client/"config",raw)
        return env,client,account,a,raw
    def test_bare_ssh_account_route_is_same_full_bytes(self):
        env,client,account,a,raw=self.bare_route_fixture()
        with mock.patch.object(env,"check_account",return_value=a):
            row=env.install_account_ssh_config(client,account,22022)
        self.assertEqual((account/"config").read_bytes(),raw)
        self.assertEqual(row["sha256"],m.sha(raw));self.assertTrue(row["same_complete_bytes"])
        self.assertEqual(set(env.ssh_files),{str(client/"config"),str(account/"config")})
        env.check_ssh_files()
    def test_bare_ssh_route_never_adopts_existing_account_config(self):
        env,client,account,a,raw=self.bare_route_fixture()
        m.publish(account/"config",b"Host foreign\n")
        with mock.patch.object(env,"check_account",return_value=a):
            with self.assertRaises(FileExistsError):env.install_account_ssh_config(client,account,22022)
        self.assertEqual((account/"config").read_bytes(),b"Host foreign\n")
    def test_bare_ssh_route_refuses_foreign_private_config(self):
        env,client,account,a,raw=self.bare_route_fixture()
        (client/"config").write_bytes(raw.replace(b"Port 22022",b"Port 22023"))
        with mock.patch.object(env,"check_account",return_value=a):
            with self.assertRaises(ValueError):env.install_account_ssh_config(client,account,22022)
        self.assertFalse((account/"config").exists())
    def test_bare_ssh_route_same_bytes_replacement_rejected(self):
        env,client,account,a,raw=self.bare_route_fixture()
        with mock.patch.object(env,"check_account",return_value=a):env.install_account_ssh_config(client,account,22022)
        replacement=account/"replacement";m.publish(replacement,raw);os.replace(replacement,account/"config")
        with self.assertRaises(ValueError):env.check_ssh_files()

if __name__=="__main__":unittest.main()
