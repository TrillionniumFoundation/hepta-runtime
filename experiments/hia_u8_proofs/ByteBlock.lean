-- Copyright 2026 TrillionniumFoundation
-- SPDX-License-Identifier: Apache-2.0
import Std

namespace HIA.ByteBlock

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

abbrev B := BitVec 8
abbrev X := BitVec 64
def low (x : X) : B := x.setWidth 8
def ext (x : B) : X := x.setWidth 64
theorem small (x : B) : low (ext x) = x := by simp [low, ext]
theorem cutAdd (a b : X) : low (a+b) = low a + low b :=
  BitVec.setWidth_add _ _ (by decide)
theorem cutMul (a b : X) : low (a*b) = low a * low b :=
  BitVec.setWidth_mul _ _ (by decide)
theorem cutSub (a b : X) : low (a-b) = low a - low b := by
  apply BitVec.eq_of_toNat_eq
  simp only [low, BitVec.toNat_setWidth, BitVec.toNat_sub]
  have bound := b.isLt
  omega

-- The three MOVK instructions clear bits 16..63 of the MOVZ result.
theorem litBound : ∀ i : Fin 256,
     (((BitVec.ofNat 64 i.val &&& 0xffffffff0000ffff) &&& 0xffff0000ffffffff)
       &&& 0x0000ffffffffffff) = ext (BitVec.ofNat 8 i.val) := by decide +kernel

def allInputs (f g : B → B) : Bool :=
  (List.range 256).all fun i => f (BitVec.ofNat 8 i) == g (BitVec.ofNat 8 i)

theorem tableIff (f g : B → B) : allInputs f g = true ↔ ∀ x, f x = g x := by
  constructor
  · intro h x
    have hh := List.all_eq_true.mp h x.toNat (List.mem_range.mpr x.isLt)
    simpa using hh
  · intro h
    apply List.all_eq_true.mpr
    intro i _
    simp [h]

-- Frame offsets are relative to the adjusted SP. Word cells are eight bytes.
def offset (i : Nat) := 1024 + 16*i

theorem layout (i : Nat) (h : i ≤ 32) :
    8 ≤ offset i ∧ offset i % 8 = 0 ∧ offset i + 8 ≤ 4096 := by
  unfold offset
  omega

theorem disjoint (i j : Nat) (h : i < j) : offset i + 8 ≤ offset j := by
  unfold offset
  omega

inductive Bin where
  | add | sub | mul
  deriving DecidableEq

inductive Op where
  | lit (value : Nat)
  | bin (which : Bin) (a b : Nat)
  deriving DecidableEq

def alu {n : Nat} (which : Bin) (a b : BitVec n) : BitVec n :=
  match which with
  | .add => a + b
  | .sub => a - b
  | .mul => a * b

theorem cut (k : Bin) (x y : X) : low (alu k x y) = alu k (low x) (low y) := by
  cases k
  · exact cutAdd x y
  · exact cutSub x y
  · exact cutMul x y

-- n is the next free slot. Slot zero is the masked argument.
def permitted (n : Nat) : Op → Bool
  | .lit v => decide (v < 256)
  | .bin _ i j => decide (i < n ∧ j < n)

def inScope (n : Nat) : List Op → Nat → Bool
  | [], r => decide (r < n)
  | op :: more, r => permitted n op && inScope (n+1) more r

abbrev Env := Nat → B

def value (e : Env) : Op → B
  | .lit v => BitVec.ofNat 8 v
  | .bin k i j => alu k (e i) (e j)

def update {α : Type} (e : Nat → α) (n : Nat) (v : α) : Nat → α :=
  fun i => if i = n then v else e i

def eval (n : Nat) (e : Env) : List Op → Nat → B
  | [], r => e r
  | op :: more, r => eval (n+1) (update e n (value e op)) more r

def spec (ops : List Op) (r : Nat) (x : B) : B :=
  eval 1 (fun _ => x) ops r

-- Restricted decoder. No fall-through semantics for unrecognized words.
inductive Ins where
  | alloc | save | mask | restore | free | ret
  | clear16 | clear32 | clear48
  | movz (k : Nat)
  | load0 (i : Nat)
  | load1 (i : Nat)
  | store (i : Nat)
  | math (k : Bin)
  deriving DecidableEq

def encode : Ins → Nat
  | .alloc => 0xd14007ff
  | .save => 0xf90003fe
  | .mask => 0xd3401c00
  | .restore => 0xf94003fe
  | .free => 0x914007ff
  | .ret => 0xd65f03c0
  | .clear16 => 0xf2a00000
  | .clear32 => 0xf2c00000
  | .clear48 => 0xf2e00000
  | .movz k => 0xd2800000 + k * 32
  | .load0 i => 0xf94003e0 + offset i / 8 * 1024
  | .load1 i => 0xf94003e1 + offset i / 8 * 1024
  | .store i => 0xf90003e0 + offset i / 8 * 1024
  | .math .add => 0x8b010000
  | .math .sub => 0xcb010000
  | .math .mul => 0x9b017c00

def decode (w : Nat) : Option Ins :=
  match w with
  | 0xd14007ff => some .alloc
  | 0xf90003fe => some .save
  | 0xd3401c00 => some .mask
  | 0xf94003fe => some .restore
  | 0x914007ff => some .free
  | 0xd65f03c0 => some .ret
  | 0xf2a00000 => some .clear16
  | 0xf2c00000 => some .clear32
  | 0xf2e00000 => some .clear48
  | 0x8b010000 => some (.math .add)
  | 0xcb010000 => some (.math .sub)
  | 0x9b017c00 => some (.math .mul)
  | _ =>
    let load := (w - 0xf94203e0) / 2048
    let store := (w - 0xf90203e0) / 2048
    let val := (w - 0xd2800000) / 32
    if load ≤ 32 ∧ w = 0xf94203e0 + load*2048 then some (.load0 load)
    else if load ≤ 32 ∧ w = 0xf94203e1 + load*2048 then some (.load1 load)
    else if store ≤ 32 ∧ w = 0xf90203e0 + store*2048 then some (.store store)
    else if val < 256 ∧ w = 0xd2800000 + val*32 then some (.movz val)
    else none

def admissible : Ins → Prop
  | .movz v => v < 256
  | .load0 i | .load1 i | .store i => i ≤ 32
  | _ => True

theorem decodeEncode (i : Ins) (h : admissible i) : decode (encode i) = some i := by
  cases i with
  | movz k =>
    exact (show ∀ j : Fin 256, decode (encode (.movz j.val)) = some (.movz j.val)
           from by decide +kernel) ⟨k,h⟩
  | load0 k =>
    exact (show ∀ j : Fin 33, decode (encode (.load0 j.val)) = some (.load0 j.val)
           from by decide +kernel) ⟨k,Nat.lt_succ_of_le h⟩
  | load1 k =>
    exact (show ∀ j : Fin 33, decode (encode (.load1 j.val)) = some (.load1 j.val)
           from by decide +kernel) ⟨k,Nat.lt_succ_of_le h⟩
  | store k =>
    exact (show ∀ j : Fin 33, decode (encode (.store j.val)) = some (.store j.val)
           from by decide +kernel) ⟨k,Nat.lt_succ_of_le h⟩
  | math k => cases k <;> rfl
  | _ => rfl

-- Private frame indexed by byte offset of each 64-bit cell. Register fields
-- not named in the templates are collected in other and never change.
structure State where
  x0 : X
  x1 : X
  lr : X
  sp : X
  mem : Nat → X
  other : Nat → X
  returned : Option X

def step (s : State) : Ins → State
  | .alloc => {s with sp := s.sp - 4096}
  | .save => {s with mem := update s.mem 0 s.lr}
  | .mask => {s with x0 := ext (low s.x0)}
  | .restore => {s with lr := s.mem 0}
  | .free => {s with sp := s.sp + 4096}
  | .ret => {s with returned := some s.lr}
  | .clear16 => {s with x0 := s.x0 &&& 0xffffffff0000ffff}
  | .clear32 => {s with x0 := s.x0 &&& 0xffff0000ffffffff}
  | .clear48 => {s with x0 := s.x0 &&& 0x0000ffffffffffff}
  | .movz k => {s with x0 := BitVec.ofNat 64 k}
  | .load0 i => {s with x0 := s.mem (offset i)}
  | .load1 i => {s with x1 := s.mem (offset i)}
  | .store i => {s with mem := update s.mem (offset i) s.x0}
  | .math k => {s with x0 := alu k s.x0 s.x1}

def execute (s : State) (words : List Nat) : Option State :=
  (words.mapM decode).map fun ins => ins.foldl step s

def good (xs : List Ins) : Prop := ∀ i ∈ xs, admissible i

theorem executeEncoded (xs : List Ins) (s : State) (h : good xs) :
    execute s (xs.map encode) = some (xs.foldl step s) := by
  have dec : (xs.map encode).mapM decode = some xs := by
    induction xs with
    | nil => rfl
    | cons a more ih =>
      have first := decodeEncode a (h _ (by simp))
      have rest := ih (fun i hi => h i (by simp [hi]))
      simp [List.mapM_cons,first,rest]
  simp [execute,dec]

def beginCode : List Ins := [.alloc,.save,.mask,.store 0]
def finishCode (r : Nat) : List Ins := [.load0 r,.restore,.free,.ret]
def chunk (n : Nat) : Op → List Ins
  | .lit v => [.movz v,.clear16,.clear32,.clear48,.store n]
  | .bin k i j => [.load0 i,.load1 j,.math k,.mask,.store n]

def tailCode (n : Nat) : List Op → Nat → List Ins
  | [], r => finishCode r
  | op :: more, r => chunk n op ++ tailCode (n+1) more r

def code (ops : List Op) (r : Nat) : List Ins := beginCode ++ tailCode 1 ops r

def accepts (words : List Nat) (ops : List Op) (r : Nat) : Bool :=
  decide (ops.length ≤ 32) && inScope 1 ops r && words == (code ops r).map encode

theorem goodTail (ops : List Op) (n r : Nat) (size : n + ops.length ≤ 33)
    (scope : inScope n ops r = true) : good (tailCode n ops r) := by
  induction ops generalizing n with
  | nil =>
    have rr : r < n := by simpa [inScope] using scope
    have bound : r ≤ 32 := by simp at size; omega
    simp [good,tailCode,finishCode,admissible,bound]
  | cons op more ih =>
    simp only [List.length_cons] at size
    have nd : n ≤ 32 := by omega
    have h : permitted n op = true ∧ inScope (n+1) more r = true := by
      simpa [inScope] using scope
    have rest := ih (n+1) (by omega) h.2
    intro i hi
    rcases List.mem_append.mp hi with lhs | rhs
    · have valid := h.1
      cases op with
      | lit v =>
        have lim : v < 256 := by simpa [permitted] using valid
        simp [chunk] at lhs
        rcases lhs with rfl | rfl | rfl | rfl | rfl <;> simp [admissible,lim,nd]
      | bin k a b =>
        simp [permitted] at valid
        have al : a ≤ 32 := by omega
        have bl : b ≤ 32 := by omega
        simp [chunk] at lhs
        rcases lhs with rfl | rfl | rfl | rfl | rfl <;> simp [admissible,al,bl,nd]
    · exact rest i rhs

def agree (e : Env) (s : State) (n : Nat) := ∀ i, i < n → s.mem (offset i) = ext (e i)

theorem chunkResult (e : Env) (s : State) (n : Nat) (op : Op)
    (scope : permitted n op = true) (h : agree e s n) :
    let t := (chunk n op).foldl step s
    t.sp = s.sp ∧ t.other = s.other ∧ t.mem = update s.mem (offset n) (ext (value e op)) := by
  cases op with
  | lit v =>
    have lim : v < 256 := by simpa [permitted] using scope
    have t := litBound ⟨v,lim⟩
    simpa [chunk,step,value] using congrArg (update s.mem (offset n)) t
  | bin k i j =>
    have ok : i < n ∧ j < n := by simpa [permitted] using scope
    simp [chunk,step,value,h i ok.1,h j ok.2,cut,small]

theorem nextAgreement (e : Env) (s : State) (n : Nat) (op : Op)
    (scope : permitted n op = true) (h : agree e s n) :
    agree (update e n (value e op)) ((chunk n op).foldl step s) (n+1) := by
  intro i hi
  rw [(chunkResult e s n op scope h).2.2]
  by_cases index : i = n
  · simp [update,index]
  · have apart : offset i ≠ offset n := by unfold offset; omega
    simp [update,apart,index,h i (by omega)]

-- Cells that are neither the LR save nor any of the 33 scalar slots.
def outside (loc : Nat) := loc ≠ 0 ∧ ∀ i, i ≤ 32 → loc ≠ offset i

theorem tailResult (ops : List Op) (r n : Nat) (s : State) (e : Env)
    (size : n + ops.length ≤ 33) (scope : inScope n ops r = true) (h : agree e s n) :
    let t := (tailCode n ops r).foldl step s
    t.x0 = ext (eval n e ops r) ∧ t.lr = s.mem 0 ∧ t.returned = some (s.mem 0) ∧
    t.sp = s.sp + 4096 ∧ t.other = s.other ∧
    ∀ p, outside p → t.mem p = s.mem p := by
  induction ops generalizing s n e with
  | nil =>
    have rr : r < n := by simpa [inScope] using scope
    simp [tailCode,finishCode,step,eval,h r rr]
  | cons op more ih =>
    simp only [List.length_cons] at size
    have valid : permitted n op = true ∧ inScope (n+1) more r = true := by
      simpa [inScope] using scope
    let u := (chunk n op).foldl step s
    obtain ⟨sp,other,mem⟩ := chunkResult e s n op valid.1 h
    have old : u.mem 0 = s.mem 0 := by
      unfold u
      rw [mem]
      have different : 0 ≠ offset n := by unfold offset; omega
      simp [update,different]
    obtain ⟨a,b,c,d,f,g⟩ := ih (n+1) u (update e n (value e op)) (by omega)
      valid.2 (nextAgreement e s n op valid.1 h)
    simp only [tailCode,List.foldl_append,eval]
    refine ⟨a,b.trans old,c.trans (congrArg some old),d.trans ?_,f.trans other,?_⟩
    · exact congrArg (fun x : X => x + 4096) sp
    · intro p hp
      apply Eq.trans (g p hp)
      unfold u
      rw [mem]
      simp [update,hp.2 n (by omega)]

def realizes (words : List Nat) (f : B → B) : Prop :=
  ∀ s : State, ∃ t, execute s words = some t ∧ t.returned = some s.lr ∧
    t.lr = s.lr ∧ t.sp = s.sp ∧ t.other = s.other ∧ t.x0 = ext (f (low s.x0)) ∧
    ∀ p, outside p → t.mem p = s.mem p

theorem sound {words : List Nat} {ops : List Op} {r : Nat}
    (ok : accepts words ops r = true) : realizes words (spec ops r) := by
  simp only [accepts,Bool.and_eq_true,decide_eq_true_eq,beq_iff_eq] at ok
  obtain ⟨⟨limit,sc⟩,identity⟩ := ok
  have size : 1 + ops.length ≤ 33 := by omega
  have gc : good (code ops r) := by
    intro i hi
    rcases List.mem_append.mp hi with lhs | rhs
    · simp [beginCode] at lhs
      rcases lhs with rfl | rfl | rfl | rfl <;> simp [admissible]
    · exact goodTail ops 1 r size sc i rhs
  intro s
  refine ⟨_,identity.symm ▸ executeEncoded (code ops r) s gc,?_⟩
  let u := beginCode.foldl step s
  have ha : agree (fun _ => low s.x0) u 1 := by
    intro i hi
    have hi0 : i = 0 := by omega
    simp [u,beginCode,step,update,hi0]
  obtain ⟨a,b,c,d,e,f⟩ := tailResult ops r 1 u _ size sc ha
  simp only [code,List.foldl_append]
  have saved : u.mem 0 = s.lr := by rfl
  refine ⟨c.trans (congrArg some saved),b.trans saved,d.trans ?_,e,a,?_⟩
  · exact BitVec.sub_add_cancel _ _
  · intro p hp
    apply Eq.trans (f p hp)
    simp [u,beginCode,step,update,hp.1,hp.2 0 (by decide)]

theorem checkedTable {words : List Nat} {ops : List Op} {r : Nat} {f : B → B}
    (valid : accepts words ops r = true)
    (same : allInputs (spec ops r) f = true) : realizes words f := by
  rw [← funext ((tableIff _ _).mp same)]
  exact sound valid

#print axioms sound
#print axioms checkedTable

def slotSafe (i : Nat) := 8 ≤ offset i ∧ offset i % 8 = 0 ∧ offset i + 8 ≤ 4096

def memoryBound : Ins → Prop
  | .load0 i | .load1 i | .store i => slotSafe i
  | _ => True

theorem width (n r : Nat) (ops : List Op) :
    (tailCode n ops r).length = 5 * ops.length + 4 := by
  induction ops generalizing n with
  | nil => rfl
  | cons op rest ih =>
    cases op <;> simp [tailCode,chunk,ih] <;> omega

theorem codeGood {words : List Nat} {ops : List Op} {r : Nat}
    (ok : accepts words ops r = true) :
    words.length = 8 + 5 * ops.length ∧
    (∀ w ∈ words, ∃ i, decode w = some i ∧ memoryBound i) := by
  simp only [accepts,Bool.and_eq_true,decide_eq_true_eq,beq_iff_eq] at ok
  obtain ⟨⟨limit,sc⟩,rfl⟩ := ok
  constructor
  · simp [code,beginCode,width]
    omega
  · intro w hw
    obtain ⟨i,hi,rfl⟩ := List.mem_map.mp hw
    have valid : admissible i := by
      rcases List.mem_append.mp hi with lhs | rhs
      · simp [beginCode] at lhs
        rcases lhs with rfl | rfl | rfl | rfl <;> simp [admissible]
      · exact goodTail ops 1 r (by omega) sc i rhs
    refine ⟨i,decodeEncode i valid,?_⟩
    cases i with
    | load0 i | load1 i | store i => exact layout i valid
    | _ => trivial

#print axioms codeGood

-- A list of 256 observed unsigned bytes in increasing input order.
def bytes (f : B → B) : List Nat :=
  (List.range 256).map fun i => (f (BitVec.ofNat 8 i)).toNat

theorem byteTable (f g : B → B) : bytes f = bytes g ↔ ∀ x, f x = g x := by
  constructor
  · intro h x
    have hx := List.map_inj_left.mp h x.toNat (List.mem_range.mpr x.isLt)
    apply BitVec.eq_of_toNat_eq
    simpa using hx
  · intro h
    rw [funext h]

def bound (words : List Nat) (ops : List Op) (r : Nat) (observed : List Nat) : Prop :=
  realizes words (spec ops r) ∧ bytes (spec ops r) = observed

theorem fromObserved {words : List Nat} {ops : List Op} {r : Nat}
    {observed : List Nat} {target : B → B}
    (checked : bound words ops r observed) (same : observed = bytes target) :
    realizes words target := by
  rw [← funext ((byteTable _ _).mp (checked.2.trans same))]
  exact checked.1

#print axioms fromObserved

-- Once two concrete code sequences have been bound independently to
-- the same 256 outputs, either can implement the other's source plan.
theorem sameTable {first second : List Nat} {p q : List Op} {r s : Nat} {observed : List Nat}
    (a : bound first p r observed) (b : bound second q s observed) :
    realizes second (spec p r) := fromObserved b a.2.symm

#print axioms sameTable

end HIA.ByteBlock
