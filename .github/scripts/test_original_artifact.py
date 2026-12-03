"""Synthetic transport controls; never native or original qualification."""
import ast,base64,contextlib,copy,hashlib,io,json,os,pathlib,stat,sys,tempfile,unittest,zipfile
from unittest import mock
SOURCE=pathlib.Path(sys.argv[1]).absolute()
RAW=SOURCE.read_bytes()
TREE=ast.parse(RAW,filename=str(SOURCE))
MAIN=next(i for i,n in enumerate(TREE.body) if isinstance(n,ast.Try))
PREFIX=compile(ast.Module(body=TREE.body[:MAIN],type_ignores=[]),str(SOURCE),"exec")
BODY=compile(ast.Module(body=TREE.body[MAIN:],type_ignores=[]),str(SOURCE),"exec")
def context():
    scope={"__file__":str(SOURCE),"__name__":"artifact_reader_control"}
    exec(PREFIX,scope);return scope
def original_metadata(scope):
    run,job,workflow,number,name,size,digest=scope["CASES"]["r3_common"]
    return {
      "git/commits/"+scope["HEAD"]:{"sha":scope["HEAD"],"tree":{"sha":scope["TREE"]},"parents":[{"sha":p} for p in scope["PARENTS"]]},
      "actions/runs/"+str(run):{"id":run,"head_sha":scope["HEAD"],"run_attempt":1,
        "repository":{"id":scope["REPO_ID"],"full_name":scope["REPO"]},"path":".github/workflows/"+workflow},
      "actions/jobs/"+str(job):{"id":job,"run_id":run,"head_sha":scope["HEAD"],"status":"completed","conclusion":"failure"},
      "actions/artifacts/"+str(number):{"id":number,"name":name,"size_in_bytes":size,"digest":"sha256:"+digest,
        "expired":False,"workflow_run":{"id":run,"head_sha":scope["HEAD"],"repository_id":scope["REPO_ID"]}},
      "actions/artifacts/"+str(number)+"/zip":"https://example.blob.core.windows.net/container/signed",
    }
def make_zip():
    raw=io.BytesIO()
    members={
      "cold/process-owner.receipt":b"HIACOR01"+bytes(range(128)),
      "cold/qualification/original-signed/evidence.hiaqj":b"HIAQAZ01"+bytes(range(255))*8,
      "cold/qualification/original-signed/plan.hiastd":b"original plan fixture\n",
      "cold/report.json":b'{"original_result":"failure"}\n',
    }
    with zipfile.ZipFile(raw,"w",compression=zipfile.ZIP_STORED) as archive:
        for name,data in members.items():
            info=zipfile.ZipInfo(name);info.create_system=3;info.external_attr=(stat.S_IFREG|0o600)<<16
            archive.writestr(info,data)
    return raw.getvalue(),members
class Tests(unittest.TestCase):
    def test_exact_original_metadata_and_success_status_refusal(self):
        scope=context();values=original_metadata(scope)
        scope["api"]=lambda path,redirect=False:copy.deepcopy(values[path])
        self.assertEqual(scope["official_spec"]("r3_common")["original_failed_job"]["conclusion"],"failure")
        job_key=next(k for k in values if k.startswith("actions/jobs/"))
        values[job_key]["conclusion"]="success"
        with self.assertRaises(ValueError):scope["official_spec"]("r3_common")
    def test_all_original_identity_edges_reject_mutation(self):
        scope=context();original=original_metadata(scope)
        cases=[
          ("git/commits/"+scope["HEAD"],("parents",),[{"sha":"0"*40}]),
          ("git/commits/"+scope["HEAD"],("tree","sha"),"0"*40),
          ("actions/runs/47102259790",("head_sha",),"0"*40),
          ("actions/runs/47102259790",("run_attempt",),2),
          ("actions/jobs/144238776497",("run_id",),1),
          ("actions/artifacts/15717273048",("expired",),True),
          ("actions/artifacts/15717273048",("digest",),"sha256:"+"0"*64),
          ("actions/artifacts/15717273048",("size_in_bytes",),229650178),
          ("actions/artifacts/15717273048",("workflow_run","repository_id"),1),
        ]
        for key,path,value in cases:
            with self.subTest(key=key,path=path):
                values=copy.deepcopy(original);target=values[key]
                for part in path[:-1]:target=target[part]
                target[path[-1]]=value
                scope["api"]=lambda p,redirect=False:copy.deepcopy(values[p])
                with self.assertRaises(ValueError):scope["official_spec"]("r3_common")
    def test_private_redirect_url_boundary(self):
        allowed=context()["allowed"]
        self.assertTrue(allowed("https://example.blob.core.windows.net/private?sig=test"))
        for url in ("http://example.blob.core.windows.net/a","https://example.blob.core.windows.net.evil.test/a",
                    "https://token@example.blob.core.windows.net/a","https://example.blob.core.windows.net:81/a",
                    "https://example.blob.core.windows.net/a#fragment","https://api.github.com/a"):
            with self.subTest(url=url):self.assertFalse(allowed(url))
    def test_duplicate_json_refused(self):
        with self.assertRaises(ValueError):context()["exact_json"](b'{"a":1,"a":2}')
    def test_held_fd_regular_read_and_mutation(self):
        scope=context()
        with tempfile.TemporaryDirectory() as name:
            path=pathlib.Path(name)/"source";path.write_bytes(b"original")
            self.assertEqual(scope["read"](path,8),b"original")
            opened=scope["owned_open"](path,8)
            try:
                path.write_bytes(b"mutated!")
                with self.assertRaises(ValueError):scope["validate"](opened)
            finally:scope["close"](opened)
    def test_symlink_parent_and_hardlink_refused(self):
        scope=context()
        with tempfile.TemporaryDirectory() as name:
            root=pathlib.Path(name);real=root/"real";real.mkdir();file=real/"input";file.write_bytes(b"x")
            (root/"link").symlink_to(real,target_is_directory=True)
            with self.assertRaises(OSError):scope["read"](root/"link"/"input",1)
            os.link(file,root/"hardlink")
            with self.assertRaises(ValueError):scope["read"](file,1)
    def test_path_swap_never_reads_substitute(self):
        scope=context()
        with tempfile.TemporaryDirectory() as name:
            root=pathlib.Path(name);path=root/"input";external=root/"external";backup=root/"backup"
            path.write_bytes(b"original");external.write_bytes(b"external")
            opened=scope["owned_open"](path,8)
            try:
                path.rename(backup);path.symlink_to(external)
                self.assertEqual(os.read(opened[1][-1],8),b"original")
                path.unlink();backup.rename(path)
                try:scope["validate"](opened)
                except ValueError:pass
            finally:scope["close"](opened)
    def full_fixture(self,damaged=False):
        scope=context();raw,members=make_zip()
        if damaged:
            blob=bytearray(raw);where=raw.index(b"HIACOR01");blob[where+8]^=1;raw=bytes(blob)
        expected={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
        class Download:
            def open(self,*args,**kwargs):return io.BytesIO(raw)
        spec={"head":scope["HEAD"],"case":"r3_common","artifacts":[{
            "id":7,"size_in_bytes":expected["bytes"],"sha256":expected["sha256"],
            "workflow_run":{"id":8,"head_sha":scope["HEAD"]},"run_id":8,
            "download_url":"https://example.blob.core.windows.net/synthetic"}]}
        scope["official_spec"]=lambda case:spec
        with tempfile.TemporaryDirectory() as name:
            out=pathlib.Path(name)/"output";logs=io.StringIO()
            with mock.patch.object(sys,"argv",[str(SOURCE),"r3_common",str(out),hashlib.sha256(RAW).hexdigest()]),\
                 mock.patch("urllib.request.build_opener",return_value=Download()),contextlib.redirect_stdout(logs):
                if damaged:
                    with self.assertRaises(RuntimeError):exec(BODY,scope)
                else:exec(BODY,scope)
            if damaged:
                self.assertEqual(json.loads((out/"failure.json").read_bytes())["status"],"HOLD")
                self.assertEqual(json.loads((out/"failure.json").read_bytes())["error"]["type"],"BadZipFile")
                self.assertFalse((out/"report.json").exists());return
            report=json.loads((out/"report.json").read_bytes())
            self.assertEqual(report["status"],"COMPLETE_TRANSPORT_READBACK")
            self.assertEqual(report["artifacts"][0]["zip"],expected)
            self.assertEqual(report["artifacts"][0]["members"],len(members))
            self.assertFalse(report["native_executed"])
            with zipfile.ZipFile(out/"physical-phase-journals.zip") as archive:
                expected_names=["7/"+k for k in members if "/qualification/" in k]
                self.assertEqual(archive.namelist(),expected_names)
                for key in expected_names:self.assertEqual(archive.read(key),members[key[2:]])
            receipts=json.loads((out/"original-small-receipts.json").read_bytes())
            self.assertEqual(base64.b64decode(receipts[0]["raw_base64"]),members["cold/process-owner.receipt"])
            self.assertFalse((out/"failure.json").exists())
    def test_complete_zip_all_bytes_and_original_receipts(self):self.full_fixture()
    def test_original_zip_crc_corruption_never_passes(self):self.full_fixture(True)
if __name__=="__main__":
    unittest.main(argv=[sys.argv[0]],verbosity=2)
