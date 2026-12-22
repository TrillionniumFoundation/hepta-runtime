"""A bounded isolated HEAD transaction; disk HEAD is authoritative after rename."""
import os
from common import need,read_regular,loads,encoded,sha

class Slot:
    def __init__(self,writer,factory,parent,candidate,journal):
        self.writer=writer;self.factory=factory;self.parent=parent;self.candidate=candidate
        self.journal=journal;self.path=writer.root/'HEAD.json';self.head=None;self.known={}

    def initialize(self):
        self.writer.put('generation-0.safetensors',self.parent)
        self.head=self.factory(0,self.parent,None,None);self.known[0]=self.head
        self.writer.obj('HEAD.json',self.head)

    def read_live(self):
        current=loads(read_regular(self.path,65536))
        need(type(current) is dict and type(current.get('generation')) is int,'disk HEAD shape')
        g=current['generation']
        need(g in self.known and current==self.known[g],'unknown or altered on-disk HEAD')
        need(current['artifact']=='generation-'+str(g)+'.safetensors','bounded HEAD artifact')
        body=read_regular(self.writer.root/current['artifact'],65536)
        need(body==(self.candidate if g==1 else self.parent),'on-disk HEAD artifact differs')
        return current,body

    def immutable(self,name,raw,recover):
        path=self.writer.root/name
        if recover and path.exists():
            need(read_regular(path,65536)==raw,'incomplete or changed local recovery artifact')
        else:self.writer.put(name,raw)

    def advance(self,number,raw,native_receipt_sha,recover=False):
        need(self.head is not None and number==self.head['generation']+1 and number in (1,2),'generation order')
        before=read_regular(self.path,65536);need(loads(before)==self.head,'HEAD CAS mismatch')
        current,_body=self.read_live();need(current==self.head,'live HEAD differs from expected predecessor')
        need(raw==(self.candidate if number==1 else self.parent),'generation parameter body')
        proposed=self.factory(number,raw,native_receipt_sha,sha(before))
        # A prior local write may have failed after creating the immutable target.
        # Reuse only an exact target previously registered by this same Slot object.
        if recover and number in self.known:
            update=self.known[number]
            need(update['predecessor_head_sha256']==sha(before),'recovery predecessor drift')
        else:update=proposed;self.known[number]=update
        self.immutable(update['artifact'],raw,recover)
        temp='HEAD-'+str(number)+'.pending';self.immutable(temp,encoded(update),recover)
        need(read_regular(self.path,65536)==before,'HEAD changed before atomic replace')
        os.replace(self.writer.root/temp,self.path)
        self.head=update  # Also read disk in finally: a signal can interrupt even this assignment.
        self.writer.fsync_root()
        need(self.read_live()[0]==update,'HEAD post-fsync readback')
        self.journal('slot_transition',generation=number,artifact_sha256=sha(raw),head_sha256=sha(encoded(update)))

    def restore_if_candidate(self,native_receipt_sha=None):
        current,_body=self.read_live();self.head=current
        if current['generation']!=1:return False
        self.advance(2,self.parent,native_receipt_sha,recover=True)
        need(self.read_live()[1]==self.parent,'full parent recovery')
        return True

    def final_parent(self):
        current,body=self.read_live()
        need(body==self.parent,'actual on-disk active artifact is not full parent')
        return current,body
