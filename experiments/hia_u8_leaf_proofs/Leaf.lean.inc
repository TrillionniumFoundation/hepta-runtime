-- Copyright 2026 TrillionniumFoundation
-- SPDX-License-Identifier: Apache-2.0
-- Append to ByteBlock.lean and AppleFrame.lean.inc.
namespace HIA.ByteBlock
set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

abbrev W := BitVec 32
def reg32 (x : X) : W := x.setWidth 32
def widen (x : W) : X := x.setWidth 64
def regAdd (x y : X) : X := widen (reg32 x + reg32 y)
def regMul (x y : X) : X := widen (reg32 x * reg32 y)
def regShl (x : X) (n : Nat) : X := widen (reg32 x <<< n)
def immW (n : Nat) : X := widen (BitVec.ofNat 32 n)

theorem lo32 (x : X) : (reg32 x).setWidth 8 = low x := by simp [reg32,low]
theorem lo64 (a : W) : low (widen a) = a.setWidth 8 := by simp [low,widen]
theorem loImm (a : Nat) : low (immW a) = BitVec.ofNat 8 a := by
  rw [immW,lo64]
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_setWidth,BitVec.toNat_ofNat]
  omega
theorem loAdd (x y : X) : low (regAdd x y) = low x + low y := by
  rw [regAdd,lo64,BitVec.setWidth_add _ _ (by decide),lo32,lo32]
theorem loMul (x y : X) : low (regMul x y) = low x * low y := by
  rw [regMul,lo64,BitVec.setWidth_mul _ _ (by decide),lo32,lo32]

theorem loShift (x : X) (k : Nat) (bound : k < 8) :
    low (regShl x k) = low x * BitVec.ofNat 8 (2^k) := by
  have mul : regShl x k = regMul x (immW (2^k)) := by
    unfold regShl regMul
    apply congrArg widen
    have val : reg32 (immW (2^k)) = BitVec.ofNat 32 (2^k) := by
      rw [reg32,immW,widen,BitVec.setWidth_setWidth_of_le _ (by decide)]
      rfl
    rw [val]
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_shiftLeft,Nat.shiftLeft_eq,BitVec.toNat_mul,BitVec.toNat_ofNat]
    have power : 2^k < 2^32 := by
      exact (show ∀ i : Fin 8, (2:Nat)^i.val < 2^32 from by decide +kernel) ⟨k,bound⟩
    rw [Nat.mod_eq_of_lt power]
  rw [mul,loMul,loImm]

theorem byteLit (n : Nat) (h : n < 256) : immW n = ext (BitVec.ofNat 8 n) := by
  apply BitVec.eq_of_toNat_eq
  simp [immW,widen,ext]
  omega

def maskedW (x : X) := widen (reg32 x &&& 255)
theorem maskW (x : X) : maskedW x = ext (low x) := by
  unfold maskedW
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have select : (255 : W).getLsbD i = decide (i < 8) :=
    (show ∀ j : Fin 64, (255 : W).getLsbD j.val = decide (j.val < 8)
     from by decide +kernel) ⟨i,hi⟩
  simp only [widen,reg32,ext,low,BitVec.getLsbD_setWidth,BitVec.getLsbD_and,select]
  by_cases h : i < 8
  · have small : i < 32 := by omega
    simp [h,small,hi]
  · simp [h]

inductive LeafIns where
  | mov0 (b : Nat)
  | mov8 (m : Nat)
  | add0 (b : Nat)
  | add8 (b : Nat)
  | shadd (k : Nat)
  | mul8 | square | mask8 | mask0 | ret
  deriving DecidableEq

def leafEnc : LeafIns → Nat
  | .mov0 b => 0x52800000 + b * 32
  | .mov8 m => 0x52800008 + m * 32
  | .add0 b => 0x11000008 + b * 1024
  | .add8 b => 0x11000108 + b * 1024
  | .shadd k => 0x0b000008 + k * 1024
  | .mul8 => 0x1b007d08
  | .square => 0x1b007c08
  | .mask8 => 0x12001d00
  | .mask0 => 0x12001c00
  | .ret => 0xd65f03c0

def leafDec (w : Nat) : Option LeafIns :=
  match w with
  | 0x1b007d08 => some .mul8
  | 0x1b007c08 => some .square
  | 0x12001d00 => some .mask8
  | 0x12001c00 => some .mask0
  | 0xd65f03c0 => some .ret
  | _ =>
    let m := w / 32 % 256
    let b := w / 1024 % 256
    let k := b % 8
    if w = 0x52800000 + m*32 then some (.mov0 m)
    else if w = 0x52800008 + m*32 then some (.mov8 m)
    else if w = 0x11000008 + b*1024 then some (.add0 b)
    else if w = 0x11000108 + b*1024 then some (.add8 b)
    else if w = 0x0b000008 + k*1024 then some (.shadd k)
    else none

def fitsLeaf : LeafIns → Prop
  | .mov0 b | .mov8 b | .add0 b | .add8 b => b < 256
  | .shadd k => k < 8
  | _ => True

theorem exactLeaf (i : LeafIns) (h : fitsLeaf i) : leafDec (leafEnc i) = some i := by
  cases i with
  | mov0 b =>
    exact (show ∀ j : Fin 256, leafDec (leafEnc (.mov0 j.val)) = some (.mov0 j.val)
           from by decide +kernel) ⟨b,h⟩
  | mov8 b =>
    exact (show ∀ j : Fin 256, leafDec (leafEnc (.mov8 j.val)) = some (.mov8 j.val)
           from by decide +kernel) ⟨b,h⟩
  | add0 b =>
    exact (show ∀ j : Fin 256, leafDec (leafEnc (.add0 j.val)) = some (.add0 j.val)
           from by decide +kernel) ⟨b,h⟩
  | add8 b =>
    exact (show ∀ j : Fin 256, leafDec (leafEnc (.add8 j.val)) = some (.add8 j.val)
           from by decide +kernel) ⟨b,h⟩
  | shadd k =>
    exact (show ∀ j : Fin 8, leafDec (leafEnc (.shadd j.val)) = some (.shadd j.val)
           from by decide +kernel) ⟨k,h⟩
  | _ => rfl

def write8 (s : State) (x : X) : State := {s with other := update s.other 8 x}

def leafStep (s : State) : LeafIns → State
  | .mov0 b => {s with x0 := immW b}
  | .mov8 m => write8 s (immW m)
  | .add0 b => write8 s (regAdd s.x0 (immW b))
  | .add8 b => write8 s (regAdd (s.other 8) (immW b))
  | .shadd k => write8 s (regAdd s.x0 (regShl s.x0 k))
  | .mul8 => write8 s (regMul (s.other 8) s.x0)
  | .square => write8 s (regMul s.x0 s.x0)
  | .mask8 => {s with x0 := maskedW (s.other 8)}
  | .mask0 => {s with x0 := maskedW s.x0}
  | .ret => {s with returned := some s.lr}

def leafExecute (s : State) (words : List Nat) : Option State :=
  (words.mapM leafDec).map fun xs => xs.foldl leafStep s

theorem leafDecoded (xs : List LeafIns) (s : State) (h : ∀ i ∈ xs, fitsLeaf i) :
    leafExecute s (xs.map leafEnc) = some (xs.foldl leafStep s) := by
  have dec : (xs.map leafEnc).mapM leafDec = some xs := by
    induction xs with
    | nil => rfl
    | cons a more ih =>
      have first := exactLeaf a (h _ (by simp))
      have rest := ih (fun i hi => h i (by simp [hi]))
      simp [List.mapM_cons,first,rest]
  simp [leafExecute,dec]

inductive LeafPlan where
  | constant (b : Nat)
  | identity
  | plus (b : Nat)
  | square (b : Nat)
  | shift (k b : Nat)
  | product (m b : Nat)

def bias (b : Nat) : List LeafIns :=
  if b = 0 then [.mask8,.ret] else [.add8 b,.mask8,.ret]

def leafSeq (apple : Bool) : LeafPlan → List LeafIns
  | .constant b => [.mov0 b,.ret]
  | .identity => if apple then [.ret] else [.mask0,.ret]
  | .plus b => [.add0 b,.mask8,.ret]
  | .square b => .square :: bias b
  | .shift k b => .shadd k :: bias b
  | .product m b => .mov8 m :: .mul8 :: bias b

def leafSpec : LeafPlan → B → B
  | .constant b, _ => BitVec.ofNat 8 b
  | .identity, x => x
  | .plus b, x => x + BitVec.ofNat 8 b
  | .square b, x => x * x + BitVec.ofNat 8 b
  | .shift k b, x => x * BitVec.ofNat 8 (1 + 2^k) + BitVec.ofNat 8 b
  | .product m b, x => BitVec.ofNat 8 m * x + BitVec.ofNat 8 b

def leafOK : LeafPlan → Bool
  | .constant b | .plus b | .square b => decide (b < 256)
  | .identity => true
  | .shift k b => decide (k < 8 ∧ b < 256)
  | .product m b => decide (m < 256 ∧ b < 256)

theorem seqGood (p : LeafPlan) (apple : Bool) (ok : leafOK p = true) :
    ∀ i ∈ leafSeq apple p, fitsLeaf i := by
  cases p <;> simp only [leafOK,decide_eq_true_eq] at ok <;>
    simp only [leafSeq,bias] <;> (try split) <;>
    simp [fitsLeaf] <;> first | exact ok | exact ok.1

def leafAccepts (apple : Bool) (words : List Nat) (p : LeafPlan) : Bool :=
  leafOK p && words == (leafSeq apple p).map leafEnc

-- A zero-extended Apple u8 argument constrains W0, never X0[63:32].
def callDomain (apple : Bool) (s : State) : Prop :=
  apple = true → reg32 s.x0 = reg32 (ext (low s.x0))

def leafPost (apple : Bool) (s t : State) (value : B) : Prop :=
  reg32 t.x0 = reg32 (ext value) ∧ (apple = false → t.x0 = ext value) ∧
  t.returned = some s.lr ∧ t.lr = s.lr ∧ t.sp = s.sp ∧ t.mem = s.mem ∧
  t.x1 = s.x1 ∧ ∀ i, i ≠ 8 → t.other i = s.other i

def leafRealizes (apple : Bool) (words : List Nat) (f : B → B) : Prop :=
  ∀ s, callDomain apple s → ∃ t, leafExecute s words = some t ∧ leafPost apple s t (f (low s.x0))

theorem afterBias (s : State) (b : Nat) :
    (bias b).foldl leafStep s =
    {s with x0 := ext (low (s.other 8) + BitVec.ofNat 8 b),
            other := if b = 0 then s.other else update s.other 8 (regAdd (s.other 8) (immW b)),
            returned := some s.lr} := by
  by_cases h : b = 0 <;> simp [bias,h,leafStep,maskW,write8,update,loAdd,loImm]

theorem shifted (x : X) (k : Nat) (h : k < 8) :
    low (regAdd x (regShl x k)) = low x * BitVec.ofNat 8 (1 + 2^k) := by
  rw [loAdd,loShift x k h,BitVec.ofNat_add,BitVec.mul_add]
  simp

theorem runPlan (s : State) (p : LeafPlan) (apple : Bool)
    (ok : leafOK p = true) (call : callDomain apple s) :
    leafPost apple s ((leafSeq apple p).foldl leafStep s) (leafSpec p (low s.x0)) := by
  cases p with
  | constant b =>
    have range : b < 256 := by simpa [leafOK] using ok
    simp [leafPost,leafSeq,leafSpec,leafStep,maskW,byteLit b range]
  | identity =>
    cases apple with
    | false => simp [leafPost,leafSeq,leafSpec,leafStep,maskW]
    | true => simp [leafPost,leafSeq,leafSpec,leafStep,maskW,call rfl]
  | plus b =>
    simp [leafPost,leafSeq,leafSpec,leafStep,maskW,write8,loAdd,loImm,update]
    intro i h
    simp [h]
  | square b =>
    simp [leafPost,leafSeq,leafSpec,leafStep,maskW,write8,afterBias,loMul,update]
    intro i h
    by_cases e : b = 0 <;> simp [e,h,update]
  | shift k b =>
    have range : k < 8 ∧ b < 256 := by simpa [leafOK] using ok
    simp [leafPost,leafSeq,leafSpec,leafStep,maskW,write8,afterBias,shifted _ _ range.1,update]
    intro i h
    by_cases e : b = 0 <;> simp [e,h,update]
  | product m b =>
    simp [leafPost,leafSeq,leafSpec,leafStep,maskW,write8,afterBias,loMul,loImm,update]
    intro i h
    by_cases e : b = 0 <;> simp [e,h,update]

theorem leafSound {apple : Bool} {words : List Nat} {p : LeafPlan}
    (ok : leafAccepts apple words p = true) : leafRealizes apple words (leafSpec p) := by
  simp only [leafAccepts,Bool.and_eq_true,beq_iff_eq] at ok
  obtain ⟨fits,rfl⟩ := ok
  intro s domain
  exact ⟨_,leafDecoded _ s (seqGood p apple fits),runPlan s p apple fits domain⟩

def leafBound (apple : Bool) (words : List Nat) (p : LeafPlan) (table : List Nat) : Prop :=
  leafRealizes apple words (leafSpec p) ∧ bytes (leafSpec p) = table

-- Compare on the SAME initial machine state. X1 and X8 are volatile.
-- Scratch stack bytes observed after the baseline returns are not a result.
def matchesLeaf (apple : Bool) (base words : List Nat) (f : B → B) : Prop :=
  ∀ s : State, callDomain apple s → ∃ t u,
    (if apple then appleExecute s base else execute s base) = some t ∧
    leafExecute s words = some u ∧ leafPost apple s u (f (low s.x0)) ∧
    t.returned = u.returned ∧ t.lr = u.lr ∧ t.sp = u.sp ∧
    reg32 t.x0 = reg32 u.x0 ∧ (apple = false → t.x0 = u.x0) ∧
    ∀ i, i ≠ 8 → t.other i = u.other i

theorem leafRelation {apple : Bool} {words : List Nat} {p : LeafPlan} {table : List Nat}
    {ops : List Op} {r : Nat}
    (cand : leafBound apple words p table) (base : bytes (spec ops r) = table) :
    leafRealizes apple words (spec ops r) := by
  rw [funext ((byteTable _ _).mp (base.trans cand.2.symm))]
  exact cand.1

theorem compareLinux {base words : List Nat} {p : LeafPlan} {table : List Nat}
    {ops : List Op} {r : Nat}
    (first : bound base ops r table) (second : leafBound false words p table) :
    matchesLeaf false base words (spec ops r) := by
  intro s domain
  obtain ⟨t,e,back,lr,sp,regs,v,_⟩ := first.1 s
  obtain ⟨u,leaf,post⟩ := leafRelation second first.2 s domain
  have witness := post
  obtain ⟨w,x,f,l,k,_,_,others⟩ := post
  refine ⟨t,u,e,leaf,witness,back.trans f.symm,lr.trans l.symm,sp.trans k.symm,?_,?_,?_⟩
  · exact (congrArg reg32 v).trans w.symm
  · intro _
    exact v.trans (x rfl).symm
  · intro i hi
    exact (congrFun regs i).trans (others i hi).symm

theorem compareApple {base words : List Nat} {p : LeafPlan} {table : List Nat}
    {ops : List Op} {r : Nat}
    (first : appleBound base ops r table) (second : leafBound true words p table) :
    matchesLeaf true base words (spec ops r) := by
  intro s domain
  obtain ⟨_,t,_,_,e,back,lr,_,sp,regs,v,_⟩ := first.1 s
  obtain ⟨u,leaf,post⟩ := leafRelation second first.2 s domain
  have witness := post
  obtain ⟨w,_,f,l,k,_,_,others⟩ := post
  refine ⟨t,u,e,leaf,witness,back.trans f.symm,lr.trans l.symm,sp.trans k.symm,?_,?_,?_⟩
  · exact (congrArg reg32 v).trans w.symm
  · intro bad
    cases bad
  · intro i hi
    exact (congrFun regs i).trans (others i hi).symm

-- A naked RET cannot replace the masked identity on all X0 arguments.
theorem identityBoundary (s : State) (dirty : s.x0 = 256) :
    ¬ callDomain true s ∧
    leafExecute s [0xd65f03c0] = some {s with returned := some s.lr} ∧
    reg32 s.x0 ≠ reg32 (ext (low s.x0)) := by
  have mismatch : reg32 s.x0 ≠ reg32 (ext (low s.x0)) := by rw [dirty]; decide
  exact ⟨fun d => mismatch (d rfl),rfl,mismatch⟩

-- Word-level examples for shapes not all represented by the captured objects.
example : leafAccepts false [0x52801fe0,0xd65f03c0] (.constant 255) = true := by decide +kernel
example : leafAccepts false [0x1103fc08,0x12001d00,0xd65f03c0] (.plus 255) = true := by
  decide +kernel
example : leafAccepts true [0x0b001c08,0x1103fd08,0x12001d00,0xd65f03c0] (.shift 7 255) =
    true := by decide +kernel
example : leafAccepts true [0x1b007c08,0x1103fd08,0x12001d00,0xd65f03c0] (.square 255) =
    true := by decide +kernel
example : leafAccepts false [0x52801fe8,0x1b007d08,0x1103fd08,0x12001d00,0xd65f03c0]
    (.product 255 255) = true := by decide +kernel

#print axioms leafSound
#print axioms compareLinux
#print axioms compareApple

end HIA.ByteBlock
