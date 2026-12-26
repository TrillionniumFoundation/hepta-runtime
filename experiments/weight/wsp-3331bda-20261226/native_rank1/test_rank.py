"""CPU-only independent arithmetic and retained integration checks."""
import json,sys,unittest
from collections import Counter
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from model import ROOT,block,bits,digest,H,view,patch_args,probes
from qualify import SOURCE,CORE,ELF,reference_page,reference_cert,pack,unpack
import emit


class Readout(unittest.TestCase):
    def test_design(self):
        x=probes()
        for i in range(48):
            for j in range(48):
                self.assertEqual(sum(row[i]*row[j] for row in x),64*int(i==j))

    def test_controls(self):
        x=[0 if i%8==0 or i>=48 else i+1 for i in range(64)]
        m=[[f*v for v in x] for f in (1,4,-3)]
        v=pack(m)
        self.assertEqual(m,unpack(v))
        self.assertGreater(reference_cert(v),0)
        for j in (0,23,48,51):
            tmp=[list(row) for row in m]
            tmp[2][j]+=1
            self.assertEqual(reference_cert(pack(tmp)),0)
        self.assertEqual(reference_page(8,[1]+[0]*63),-1)
        self.assertEqual(reference_page(16,[0]*64),-1)

    def test_assembly(self):
        self.assertEqual(emit.generate(),(ROOT/"rank.hia").read_text())
        self.assertEqual(SOURCE,digest((ROOT/"rank.hia").read_bytes()))
        m=json.loads((ROOT/"mcp.json").read_bytes())
        self.assertEqual(m["core_sha256"],CORE)
        self.assertEqual(m["elf_sha256"],ELF)
        self.assertEqual(m["assembly_sha256"],SOURCE)
        self.assertEqual(digest(json.dumps(m["work"],separators=(",",":")).encode()),m["work_sha256"])
        self.assertEqual(len(m["observations"]),6)
        for c,o in zip(m["work"]["cases"],m["observations"],strict=True):
            self.assertEqual(len(o),4)
            self.assertTrue(all(x==c["expected"]["values"] for x in o.values()))

    def test_executions(self):
        n=json.loads((ROOT/"native.json").read_bytes())
        a=json.loads((ROOT/"rea.json").read_bytes())
        x=json.loads((ROOT/"result.json").read_bytes())
        self.assertEqual(sum(n["native_calls"].values()),4455)
        for name,expected in n["scripts"].items():
            self.assertEqual(digest((ROOT/name).read_bytes()),expected)
        self.assertEqual(digest((ROOT/"rea_roundtrip.py").read_bytes()),a["source_sha256"])
        self.assertEqual(digest((ROOT/"evaluate.py").read_bytes()),x["source_sha256"])
        self.assertEqual(digest((ROOT/"native.json").read_bytes()),x["native_receipt_sha256"])
        self.assertEqual(digest((ROOT/"PROTOCOL.md").read_bytes()),x["protocol_sha256"])
        self.assertEqual(Counter(a["tools"]),dict(rea_inspect_model=5,rea_read_model=5,
                        weight_artifact_patch=2,weight_artifact_restore=2))
        for label,o in n["outcomes"].items():
            self.assertEqual(o["candidate_sha256"],a["records"][label]["candidate_sha256"])
            self.assertEqual(o["source_sha256"],o["restored_sha256"])
            self.assertEqual(o["restored_sha256"],a["records"][label]["restored_sha256"])
            self.assertEqual(o["reject_mask"],int(label=="wrong"))
        self.assertEqual(x["arms"]["repair"],x["arms"]["gd_unit"])
        for law in x["quality"].values():
            self.assertEqual(law["repair"],law["clean"])

    def test_projection(self):
        # Deterministic miniature sign pattern and a canonical F64 tensor.
        q=[0]*144
        b=[(i%48)*f if i%8 else 0 for f in [2,7,-1] for i in range(48)]
        edits=patch_args(Path("readout.safetensors"),block(q),block([bits(x*H) for x in b]))
        self.assertEqual(len(edits["edits"]),126)
        self.assertEqual(edits["expected_sha256"],digest(view(block(q))))
        self.assertTrue(all(x["index"]%8 for x in edits["edits"]))


if __name__=="__main__":
    unittest.main()
