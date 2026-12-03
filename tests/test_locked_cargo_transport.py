"""Actual ordinary archive and fixed-lock boundaries; no network or Cargo invocation."""
import ast,hashlib,importlib.util,io,json,tarfile,time,tomllib,unittest
from pathlib import Path
ROOT=Path(__file__).absolute().parents[1]
path=ROOT/"scripts/locked_cargo_transport.py"
assert hashlib.sha256(path.read_bytes()).hexdigest()=="d26418f54e31ec17583ae333ac2c3b11dc91fa75024df42def2ad1472bc69f9b"
spec=importlib.util.spec_from_file_location("locked_transport_controls",path)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.deadline=time.monotonic()+30;m.DEADLINE=m.deadline
BODIES={"alpha-1.0.0.crate":b"actual archived data alpha\n","beta-2.0.0.crate":b"actual archived data beta\x00\xff"}
PACKAGES=[{"name":"alpha","version":"1.0.0","checksum":hashlib.sha256(BODIES["alpha-1.0.0.crate"]).hexdigest()},
          {"name":"beta","version":"2.0.0","checksum":hashlib.sha256(BODIES["beta-2.0.0.crate"]).hexdigest()}]
def archive(entries=None,*,mode=0o400,kind=tarfile.REGTYPE):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as t:
        for name,body in (list(BODIES.items()) if entries is None else entries):
            i=tarfile.TarInfo(name);i.size=len(body);i.mode=mode;i.uid=i.gid=i.mtime=0
            i.uname=i.gname="";i.type=kind
            if kind!=tarfile.REGTYPE:i.size=0;i.linkname="../foreign"
            t.addfile(i,io.BytesIO(body) if i.size else None)
    return stream.getvalue()
class TransportControls(unittest.TestCase):
    def test_01_complete_ordinary_bytes(self):
        rows,total=m.validate_tar(archive(),PACKAGES)
        self.assertEqual(set(rows),set(BODIES));self.assertEqual(total,sum(map(len,BODIES.values())))
    def test_02_missing_member(self):
        with self.assertRaises(ValueError):m.validate_tar(archive(list(BODIES.items())[:1]),PACKAGES)
    def test_03_duplicate_member(self):
        with self.assertRaises(ValueError):m.validate_tar(archive([list(BODIES.items())[0]]*2),PACKAGES)
    def test_04_wrong_checksum(self):
        values=list(BODIES.items());values[0]=(values[0][0],values[0][1]+b"x")
        with self.assertRaises(ValueError):m.validate_tar(archive(values),PACKAGES)
    def test_05_wrong_mode(self):
        with self.assertRaises(ValueError):m.validate_tar(archive(mode=0o600),PACKAGES)
    def test_06_link_is_not_a_crate(self):
        with self.assertRaises(ValueError):m.validate_tar(archive(kind=tarfile.SYMTYPE),PACKAGES)
    def test_07_extra_member(self):
        with self.assertRaises(ValueError):m.validate_tar(archive(list(BODIES.items())+[("extra.crate",b"q")]),PACKAGES)
    def test_08_nonzero_trailing_data(self):
        with self.assertRaises(ValueError):m.validate_tar(archive()+b"x"*10240,PACKAGES)
    def test_09_truncated_end(self):
        with self.assertRaises(ValueError):m.validate_tar(archive()[:-1],PACKAGES)
    def test_10_exact_original_downloader_full_bytes(self):
        raw=(ROOT/"inputs/downloader.py").read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),m.DOWNLOADER_PIN)
        ast.parse(raw)
        self.assertIn("ThreadPoolExecutor(max_workers=8)",raw.decode())
    def test_11_complete_original_manifest(self):
        raw=(ROOT/"inputs/packages.json").read_bytes()
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),m.PACKAGE_PIN)
        packages=json.loads(raw)
        lock={"package":[dict(p,source="registry+https://github.com/rust-lang/crates.io-index") for p in packages]}
        self.assertEqual(m.registry_packages(lock),packages)
        lock["package"].append(lock["package"][0])
        with self.assertRaises(ValueError):m.registry_packages(lock)
    def test_12_non_registry_source_refused(self):
        with self.assertRaises(ValueError):
            m.registry_packages({"package":[{"name":"x","version":"1","checksum":"0"*64,"source":"https://example.invalid"}]})
    def test_13_actual_source_lock_entry_reaches_normal_git(self):
        # Exercise the real entry through its first object-ID call, with the
        # actual already checked out lock bytes; stop before any Git mutation.
        lock=(ROOT.parent/"exact-lock/Cargo.lock").read_bytes()
        self.assertEqual((len(lock),hashlib.sha256(lock).hexdigest()),m.LOCK_PIN)
        original_read,original_run=m.read,m.run
        class ReachedGit(Exception):pass
        def held(path,maximum,expected=None,mode=None,timed=True):
            self.assertEqual(path.name,"Cargo.lock")
            self.assertEqual(expected,m.LOCK_PIN)
            return lock,{"bytes":len(lock),"sha256":hashlib.sha256(lock).hexdigest(),"mode":0o644},()
        def command(argv,**kwargs):
            self.assertEqual(argv,[m.GIT,"rev-parse","HEAD"])
            raise ReachedGit
        try:
            m.read,m.run=held,command
            with self.assertRaises(ReachedGit):m.source_lock()
        finally:
            m.read,m.run=original_read,original_run
if __name__=="__main__":unittest.main(verbosity=2)
