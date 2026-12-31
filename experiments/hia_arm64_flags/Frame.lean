-- Copyright 2026 TrillionniumFoundation
-- SPDX-License-Identifier: Apache-2.0
import Std

namespace RegFrame

abbrev W := BitVec 32
abbrev X := BitVec 64
structure Flags where
  z : Bool
  c : Bool

structure State where
  x : Nat → X
  nz : Flags
  sp : X
  mem : X → BitVec 8

def reg (s : State) (i : Nat) : W := if i = 31 then 0 else (s.x i).setWidth 32

def put (s : State) (i : Nat) (v : W) : State :=
  {s with x := fun j => if j = i then v.zeroExtend 64 else s.x j}

def choose (f : Flags) (k : Nat) : Bool :=
  match k with
  | 0 => f.z
  | 1 => !f.z
  | 2 => f.c
  | 3 => !f.c
  | 8 => f.c && !f.z
  | _ => !f.c || f.z

-- The six existing unsigned predicates can observe only Z and C.
def unsignedCond (k : Nat) : Bool :=
  k == 0 || k == 1 || k == 2 || k == 3 || k == 8 || k == 9

def withFlags (s : State) (f : Flags) : State := {s with nz := f}

def sumFlags (x y : W) : Flags :=
  ⟨(x + y) == 0, decide (2^32 ≤ x.toNat + y.toNat)⟩

def condFlags (old : Flags) (k imm : Nat) (x y : W) : Flags :=
  if choose old k then ⟨x == y, !x.ult y⟩
  else ⟨imm / 4 % 2 == 1, imm / 2 % 2 == 1⟩

inductive Op where
  | alu (d a b c : Nat) (fn : W → W → W → W)
  | sel (d a b cond : Nat)
  | set (mode a b : Nat) (fn : W → W → Flags)
  | adds (d a b : Nat)
  | satHs (d a : Nat)
  | ccmp (a b k imm : Nat)

def step (s : State) : Op → State
  | .alu d a b c f => put s d (f (reg s a) (reg s b) (reg s c))
  | .sel d a b k => put s d (if choose s.nz k then reg s a else reg s b)
  | .set _ a b f => {s with nz := f (reg s a) (reg s b)}
  | .adds d a b => withFlags (put s d (reg s a + reg s b)) (sumFlags (reg s a) (reg s b))
  | .satHs d a => put s d (if s.nz.c then 0xffffffff else reg s a)
  | .ccmp a b k imm => withFlags s (condFlags s.nz k imm (reg s a) (reg s b))

-- Flag levels 0, 1, 2 permit no reads, EQ/NE, and all six conditions.
structure Scope where
  defined : List Nat
  level : Nat

def ok (t : Scope) (i : Nat) : Bool := i == 31 || t.defined.contains i

def allow (t : Scope) : Op → Bool
  | .alu d a b c _ => d < 10 && ok t a && ok t b && ok t c
  | .sel d a b k => d < 10 && ok t a && ok t b && t.level > 0 &&
      (k < 2 || (t.level == 2 && (k == 2 || k == 3 || k == 8 || k == 9)))
  | .set _ a b _ => ok t a && ok t b
  | .adds d a b => d < 10 && ok t a && ok t b
  | .satHs d a => d < 10 && ok t a && decide (t.level = 2)
  | .ccmp a b k imm =>
    (unsignedCond k && imm < 16) && ok t a && ok t b && decide (t.level = 2)

def advance (t : Scope) : Op → Scope
  | .alu d _ _ _ _ | .sel d _ _ _ => {t with defined := d :: t.defined}
  | .set mode _ _ _ => {t with level := mode}
  | .adds d _ _ => ⟨d :: t.defined, 2⟩
  | .satHs d _ => {t with defined := d :: t.defined}
  | .ccmp _ _ _ _ => {t with level := 2}

def agree (t : Scope) (s u : State) : Prop :=
  (∀ i, ok t i = true → reg s i = reg u i) ∧ (t.level > 0 → s.nz = u.nz)

def keeps (s u : State) : Prop :=
  (∀ j, 10 ≤ j → u.x j = s.x j) ∧ u.sp = s.sp ∧ u.mem = s.mem

theorem keepWrite (s : State) (d : Nat) (v : W) (h : d < 10) :
    keeps s (put s d v) := by
  refine ⟨?_,rfl,rfl⟩
  intro j hj
  simp [put, show j ≠ d by omega]

theorem keepAdd (s : State) (d a b : Nat) (h : d < 10) :
    keeps s (step s (.adds d a b)) :=
  keepWrite s d (reg s a + reg s b) h

theorem preserve {t : Scope} (s : State) (i : Op) (valid : allow t i = true) :
    keeps s (step s i) := by
  cases i <;> simp only [allow,Bool.and_eq_true,decide_eq_true_eq] at valid
  · exact keepWrite s _ _ valid.1.1.1
  · exact keepWrite s _ _ valid.1.1.1.1
  · exact ⟨fun _ _ => rfl,rfl,rfl⟩
  · exact keepAdd s _ _ _ valid.1.1
  · exact keepWrite s _ _ valid.1.1
  · exact ⟨fun _ _ => rfl,rfl,rfl⟩

theorem sameWrite {s u : State} {t : Scope} (d : Nat) (v : W) (h : agree t s u) :
    agree {t with defined := d :: t.defined} (put s d v) (put u d v) := by
  refine ⟨?_,h.2⟩
  intro j hj
  by_cases he : j = d
  · subst j
    simp [reg,put]
  have known : ok t j = true := by
    simpa [ok,he] using hj
  simpa [reg,put,he] using h.1 j known

-- Changing Z/C together does not change the observed register values.
theorem sameFlags {s u : State} {t : Scope} (f : Flags) (h : agree t s u) :
    agree {t with level := 2} (withFlags s f) (withFlags u f) :=
  ⟨h.1,fun _ => rfl⟩

theorem transfer {t : Scope} {s u : State} (i : Op)
    (valid : allow t i = true) (h : agree t s u) :
    agree (advance t i) (step s i) (step u i) := by
  cases i with
  | alu d a b c f =>
    simp only [allow,Bool.and_eq_true] at valid
    simp only [step,advance,h.1 a valid.1.1.2,h.1 b valid.1.2,h.1 c valid.2]
    exact sameWrite d _ h
  | sel d a b k =>
    simp only [allow,Bool.and_eq_true,decide_eq_true_eq] at valid
    simp only [step,advance,h.1 a valid.1.1.1.2,h.1 b valid.1.1.2,h.2 valid.1.2]
    exact sameWrite d _ h
  | set mode a b f =>
    simp only [allow,Bool.and_eq_true] at valid
    refine ⟨h.1,fun _ => ?_⟩
    simp [step,h.1 a valid.1,h.1 b valid.2]
  | adds d a b =>
    simp only [allow,Bool.and_eq_true] at valid
    simp only [step,advance,h.1 a valid.1.2,h.1 b valid.2]
    exact sameFlags (sumFlags (reg u a) (reg u b)) (sameWrite d (reg u a + reg u b) h)
  | satHs d a =>
    simp only [allow,Bool.and_eq_true,decide_eq_true_eq] at valid
    have level : t.level = 2 := valid.2
    have full : t.level > 0 := by rw [level]; decide
    simp only [step,advance,h.1 a valid.1.2,h.2 full]
    exact sameWrite d _ h
  | ccmp a b k imm =>
    simp only [allow,Bool.and_eq_true,decide_eq_true_eq] at valid
    have level : t.level = 2 := valid.2
    have full : t.level > 0 := by rw [level]; decide
    simp only [step,advance,h.1 a valid.1.1.2,h.1 b valid.1.2,h.2 full]
    exact sameFlags (condFlags u.nz k imm (reg u a) (reg u b)) h

-- Bit fields of the final little-endian A64 text words, independent of plan spelling.
def ret : Nat := 0xd65f03c0

def decode (w : Nat) : Option Op :=
  let d := w % 32
  let a := w / 32 % 32
  let b := w / 65536 % 32
  let k := w / 1024 % 32
  let imm := BitVec.ofNat 32 (w / 1024 % 4096)
  let half := BitVec.ofNat 32 (w / 32 % 65536) <<< (16 * (w / 2097152 % 2))
  let fixed := w &&& 0xffe0fc00
  let pair := w &&& 0xffe08000
  let wide := w &&& 0xffc00000
  if w ≥ 2^32 then none
  else if wide == 0x52800000 then some (.alu d 31 31 31 fun _ _ _ => half)
  else if wide == 0x12800000 then some (.alu d 31 31 31 fun _ _ _ => ~~~half)
  else if w &&& 0xffe00000 == 0x72a00000 then
    some (.alu d d 31 31 fun x _ _ => (x &&& 65535) ||| half)
  else if wide == 0x11000000 && a != 31 then some (.alu d a 31 31 fun x _ _ => x + imm)
  else if wide == 0x51000000 && a != 31 then some (.alu d a 31 31 fun x _ _ => x - imm)
  else if pair == 0x53000000 && b == (k+1)%32 then
    some (.alu d a 31 31 fun x _ _ => x <<< (31-k))
  else if pair == 0x0b000000 then some (.alu d a b 31 fun x y _ => x + (y <<< k))
  else if pair == 0x4b000000 then some (.alu d a b 31 fun x y _ => x - (y <<< k))
  else if pair == 0x1b000000 then some (.alu d a b k fun x y z => x * y + z)
  else if fixed == 0x0a000000 then some (.alu d a b 31 fun x y _ => x &&& y)
  else if fixed == 0x2a000000 then some (.alu d a b 31 fun x y _ => x ||| y)
  else if fixed == 0x4a000000 then some (.alu d a b 31 fun x y _ => x ^^^ y)
  else if fixed == 0x0a200000 then some (.alu d a b 31 fun x y _ => x &&& ~~~y)
  else if fixed == 0x2a200000 then some (.alu d a b 31 fun x y _ => x ||| ~~~y)
  else if fixed == 0x4a200000 then some (.alu d a b 31 fun x y _ => x ^^^ ~~~y)
  else if fixed == 0x1ac02000 then some (.alu d a b 31 fun x y _ => x <<< (y &&& 31).toNat)
  else if fixed == 0x1ac02400 then some (.alu d a b 31 fun x y _ => x >>> (y &&& 31).toNat)
  else if fixed == 0x1ac02800 then
    some (.alu d a b 31 fun x y _ => x.sshiftRight (y &&& 31).toNat)
  else if fixed == 0x1ac02c00 then
    some (.alu d a b 31 fun x y _ => x.rotateRight (y &&& 31).toNat)
  else if w &&& 0xfffffc1f == 0x7200001f then
    some (.set 1 a 31 fun x _ => ⟨(x &&& 1) == 0, false⟩)
  else if w &&& 0xffe0fc1f == 0x6b00001f then
    some (.set 2 a b fun x y => ⟨x == y, !x.ult y⟩)
  else if w &&& 0xffe00c00 == 0x1a800000 then some (.sel d a b (w / 4096 % 16))
  -- ADDS with LSL #0 only. For CSINV both Rm = WZR and cond = LO are fixed.
  else if fixed == 0x2b000000 then some (.adds d a b)
  else if w &&& 0xfffffc00 == 0x5a9f3000 then some (.satHs d a)
  -- CCMP register form. Bit 4 must be zero. The four NZCV bits are independent.
  else if w &&& 0xffe00c10 == 0x7a400000 && unsignedCond (w / 4096 % 16) then
    some (.ccmp a b (w / 4096 % 16) (w % 16))
  else none

def run (s : State) : List Nat → Option (State × X)
  | [] => none
  | w :: ws =>
    if w = ret then (if ws.isEmpty then some (s,s.x 30) else none)
    else match decode w with
      | none => none
      | some i => run (step s i) ws

def check (t : Scope) : List Nat → Bool
  | [] => false
  | w :: ws =>
    if w = ret then ws.isEmpty && ok t 0
    else match decode w with
      | none => false
      | some i => allow t i && check (advance t i) ws

def initial (arity : Nat) : Scope := ⟨List.range arity,0⟩

def accept (n : Nat) (words : List Nat) : Bool :=
  1 ≤ n && n ≤ 6 && words.length ≤ 257 && check (initial n) words

def returns (ws : List Nat) (s u : State) : Prop :=
  ∃ a b, run s ws = some (a,s.x 30) ∧ run u ws = some (b,u.x 30) ∧
    keeps s a ∧ keeps u b ∧ reg a 0 = reg b 0

theorem chain {a b c : State} (h : keeps a b) (k : keeps b c) : keeps a c :=
  ⟨fun j hj => (k.1 j hj).trans (h.1 j hj), k.2.1.trans h.2.1, k.2.2.trans h.2.2⟩

theorem walk (ws : List Nat) {t : Scope} {s u : State}
    (valid : check t ws = true) (same : agree t s u) : returns ws s u := by
  induction ws generalizing t s u with
  | nil => simp [check] at valid
  | cons w ws ih =>
    by_cases h : w = ret
    · subst w
      cases ws with
      | nil =>
        have known : ok t 0 = true := by simpa [check] using valid
        exact ⟨s,u,by simp [run],by simp [run],⟨fun _ _ => rfl,rfl,rfl⟩,
               ⟨fun _ _ => rfl,rfl,rfl⟩,same.1 0 known⟩
      | cons => simp [check] at valid
    cases e : decode w with
    | none => simp [check,h,e] at valid
    | some op =>
      have hv : allow t op = true ∧ check (advance t op) ws = true := by
        simpa [check,h,e] using valid
      have p := preserve s op hv.1
      have q := preserve u op hv.1
      obtain ⟨a,b,ha,hb,ka,kb,g⟩ := ih hv.2 (transfer op hv.1 same)
      refine ⟨a,b,?_,?_,chain p ka,chain q kb,g⟩
      · simpa [run,h,e,p.1 30 (by decide)] using ha
      · simpa [run,h,e,q.1 30 (by decide)] using hb

def contract (n : Nat) (words : List Nat) : Prop :=
  ∀ s u : State, (∀ i, i < n → reg s i = reg u i) → returns words s u

theorem sound {n : Nat} {words : List Nat} (h : accept n words = true) :
    contract n words := by
  intro s u he
  apply walk words (Bool.and_eq_true _ _ |>.mp h).2
  constructor
  · intro i hi
    by_cases e : i = 31
    · simp [reg,e]
    · apply he
      simpa [ok,initial,e] using hi
  · simp [initial]

-- Decoding and scope checks on actual instruction words. These examples do
-- not supply premises to sound. Only checked words reach the contract.
theorem saturatingPair :
    contract 2 [0x2b010000, 0x5a9f3000, ret] :=
  sound (by decide +kernel)

theorem chainedCompare :
    contract 2 [0x2b010002, 0x7a418046, 0x5a9f3040, ret] :=
  sound (by decide +kernel)

example : accept 2 [0x6b01001f, 0x7a410000, 0x7a411002, 0x7a412004,
                    0x7a413008, 0x7a41800f, 0x7a419001, ret] = true := by decide +kernel

-- Missing flags, Z-only flags, and undefined sources.
example : accept 1 [0x5a9f3000, ret] = false := by decide +kernel
example : accept 2 [0x7a410000, ret] = false := by decide +kernel
example : accept 1 [0x7200001f, 0x5a9f3000, ret] = false := by decide +kernel
example : accept 2 [0x7200001f, 0x7a410000, ret] = false := by decide +kernel
example : accept 1 [0x2b010000, ret] = false := by decide +kernel
example : accept 2 [0x2b010002, 0x5a9f3060, ret] = false := by decide +kernel
example : accept 2 [0x2b010002, 0x7a430000, ret] = false := by decide +kernel

-- Shift, destination, unused bits, other CSINV and unsupported conditions.
example : accept 2 [0x2b010400, ret] = false := by decide +kernel
example : accept 2 [0x2b01000a, ret] = false := by decide +kernel
example : accept 2 [0x2b010000, 0x5a9f300a, ret] = false := by decide +kernel
example : accept 2 [0x2b010000, 0x5a813000, ret] = false := by decide +kernel
example : accept 2 [0x2b010000, 0x5a9f2000, ret] = false := by decide +kernel
example : accept 2 [0x2b010000, 0x7a410010, ret] = false := by decide +kernel
example : accept 2 [0x2b010000, 0x7a410800, ret] = false := by decide +kernel
example : accept 2 [0x2b010000, 0x7a414000, ret] = false := by decide +kernel
example : accept 2 [0x2b010000, 0x7a41e000, ret] = false := by decide +kernel

private def pairResult (x y : W) : W :=
  let s : State := ⟨fun i => if i = 0 then x.zeroExtend 64 else y.zeroExtend 64,
                    ⟨false,false⟩,0,fun _ => 0⟩
  reg (step (step s (.adds 0 0 1)) (.satHs 0 0)) 0

-- Arithmetic and fallback witnesses in the Z/C model.
example : pairResult 2 3 = 5 := by decide +kernel
example : pairResult 0xffffffff 1 = 0xffffffff := by decide +kernel
example : pairResult 0xffffffff 2 = 0xffffffff := by decide +kernel
example : (sumFlags 0xffffffff 1).z = true := by decide +kernel
example : (sumFlags 0xffffffff 2).z = false := by decide +kernel
example : (sumFlags 0x7fffffff 1).c = false := by decide +kernel
example : (condFlags ⟨true,false⟩ 0 0 3 3).z = true := by decide +kernel
example : (condFlags ⟨true,false⟩ 0 15 1 3).c = false := by decide +kernel
example : (condFlags ⟨false,false⟩ 0 4 1 3).z = true := by decide +kernel
example : (condFlags ⟨false,false⟩ 0 2 1 3).c = true := by decide +kernel
example : (condFlags ⟨false,false⟩ 0 9 3 3).z = false := by decide +kernel
example : (condFlags ⟨false,false⟩ 0 9 3 3).c = false := by decide +kernel

end RegFrame

#print axioms RegFrame.sound
