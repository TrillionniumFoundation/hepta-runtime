"""New I/O/summary behavior only; no saved worlds and no polynomial DP."""
from pathlib import Path
from fractions import Fraction as F
import io, os, struct, tempfile, unittest, zipfile
import saved_contract as c
from evaluate_once import summarize

def npy(descr,shape,payload):
    h=repr({'descr':descr,'fortran_order':False,'shape':shape}).encode('latin1')+b'\n'
    return b'\x93NUMPY\x01\x00'+len(h).to_bytes(2,'little')+h+payload

def archive(actions,masks,descriptor='<i8',embedded_masks=True):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w') as z:
        z.writestr('actions.npy',npy(descriptor,(2,),struct.pack('<qq',*actions)))
        if embedded_masks:z.writestr('legal_masks.npy',npy('|b1',(2,6),bytes(masks)))
        for k in ('q','belief','logit','mass','bank'):z.writestr(k+'.npy',b'not decoded; exact file pin binds all bytes')
    return b.getvalue()

class Contract(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.masks=[[True,False,False,False,True,True],[True,True,False,False,False,False]]
        self.words=[int(x) for row in self.masks for x in row]
    def tearDown(self):self.tmp.cleanup()
    def put(self,raw,name='a.npz'):
        p=self.root/name;p.write_bytes(raw);return c.pin_of(p)
    def test_valid_complete_bound_actions(self):
        self.assertEqual(c.saved_actions(self.put(archive([4,1],self.words)),2,self.masks),[4,1])
    def test_predeclared_legacy_world_mask_binding(self):
        pin=self.put(archive([4,1],self.words,embedded_masks=False))
        self.assertEqual(c.saved_actions(pin,2,self.masks,'legacy_six_world_masks'),[4,1])
    def test_missing_masks_cannot_silently_select_legacy(self):
        pin=self.put(archive([4,1],self.words,embedded_masks=False))
        with self.assertRaisesRegex(ValueError,'declared Actor NPZ schema'):c.saved_actions(pin,2,self.masks)
    def test_mask_mismatch_rejected(self):
        bad=[row[:] for row in self.masks];bad[0][1]=True
        with self.assertRaisesRegex(ValueError,'mask binding'):
            c.saved_actions(self.put(archive([4,1],self.words)),2,bad)
    def test_illegal_action_rejected(self):
        with self.assertRaisesRegex(ValueError,'selected action'):
            c.saved_actions(self.put(archive([2,1],self.words)),2,self.masks)
    def test_noncanonical_bool_rejected(self):
        words=self.words[:];words[0]=2
        with self.assertRaisesRegex(ValueError,'bool words'):
            c.saved_actions(self.put(archive([4,1],words)),2,self.masks)
    def test_different_endianness_rejected(self):
        with self.assertRaisesRegex(ValueError,'NPY schema'):
            c.saved_actions(self.put(archive([4,1],self.words,'>i8')),2,self.masks)
    def test_mutation_after_pin_rejected(self):
        p=self.put(b'abc','raw');Path(p['path']).write_bytes(b'abd')
        with self.assertRaisesRegex(ValueError,'SHA identity'):c.read_pin(p)
    def test_hardlink_rejected(self):
        p=self.put(b'abc','raw');os.link(p['path'],self.root/'alias')
        with self.assertRaisesRegex(ValueError,'single-link'):c.read_pin(p)
    def test_fraction_encoding_rejected(self):
        self.assertEqual(c.fraction_string('-3/20'),F(-3,20))
        with self.assertRaisesRegex(ValueError,'canonical'):c.fraction_string('2/4')
        with self.assertRaisesRegex(ValueError,'Fraction string'):c.fraction_string(.5)
    def test_unresolved_not_safety(self):
        s=summarize([{'status':'IDENTICALLY_ZERO'},{'status':'UNRESOLVED'}])
        self.assertEqual(s['overall'],'UNRESOLVED')
        self.assertEqual(s['strictly_positive_uniform_lower_bound_certificates'],0)
    def test_negative_witness_priority_and_exact_value(self):
        s=summarize([{'status':'UNRESOLVED'},{'status':'NEGATIVE_WITNESS','value':F(-3,20)}])
        self.assertEqual(s['overall'],'NEGATIVE_WITNESS')
        self.assertEqual(s['most_negative_found_dyadic_value'],F(-3,20))
    def test_zero_lower_bound_does_not_prove_strict_gain(self):
        s=summarize([{'status':'PROVEN_NONNEGATIVE','lower_bound':F(0)},
                     {'status':'PROVEN_NONNEGATIVE','lower_bound':F(1,100)}])
        self.assertEqual(s['strictly_positive_uniform_lower_bound_certificates'],1)

if __name__=='__main__':unittest.main(verbosity=2)
