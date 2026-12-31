-- Copyright 2026 TrillionniumFoundation
-- SPDX-License-Identifier: Apache-2.0
-- Append to ByteBlock.lean (Std only).
namespace HIA.ByteBlock
set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

-- EAX writes clear the upper 32 bits. AL writes preserve bits 8..63.
def write32 (x : X) : X := (x.setWidth 32).setWidth 64
def writeAL (x : X) (b : B) : X := (x &&& 0xffffffffffffff00) ||| ext b
-- Copy bit 7 or 31 to every more significant bit.
def sx8 (n : Nat) : X :=
  let b := BitVec.ofNat 8 n
  ext b ||| (if b.msb then 0xffffffffffffff00 else 0)

def sx32 (x : X) : X :=
  write32 x ||| (if x.getLsbD 31 then 0xffffffff00000000 else 0)

theorem low32 (x : X) : low (write32 x) = low x := by simp [low,write32]

theorem alLow (x : X) (b : B) : low (writeAL x b) = b := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have off : (0xffffffffffffff00 : X).getLsbD i = false :=
    (show ∀ j : Fin 8, (0xffffffffffffff00 : X).getLsbD j.val = false
      from by decide +kernel) ⟨i,hi⟩
  simp only [low,writeAL,ext,BitVec.getLsbD_setWidth,BitVec.getLsbD_or,
             BitVec.getLsbD_and,off]
  have wide : i < 64 := by omega
  simp [hi,wide]

theorem zeroAL (b : B) : writeAL 0 b = ext b := by simp [writeAL]

theorem lowFill (x mask : X) (sign : Bool)
    (h : ∀ i : Fin 8, mask.getLsbD i.val = false) :
    low (x ||| (if sign then mask else 0)) = low x := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have off : mask.getLsbD i = false := h ⟨i,hi⟩
  cases sign <;> simp only [low,BitVec.getLsbD_setWidth,BitVec.getLsbD_or]
  · simp
  · simp only [if_true,off,Bool.or_false]

theorem signedLow8 (b : Nat) : low (sx8 b) = BitVec.ofNat 8 b := by
  simp only [sx8,lowFill _ 0xffffffffffffff00 _ (by decide +kernel),small]

theorem signedLow32 (x : X) : low (sx32 x) = low x := by
  rw [sx32,lowFill _ _ _ (by decide +kernel),low32]

inductive Scale where
  | two | four | eight

def factor : Scale → Nat
  | .two => 2
  | .four => 4
  | .eight => 8

-- SIB base and index are both RDI (7) or both RCX (1).
def sib (win : Bool) : Scale → Nat
  | .two => if win then 0x49 else 0x7f
  | .four => if win then 0x89 else 0xbf
  | .eight => if win then 0xc9 else 0xff

inductive Cmd where
  | clear | copy | zx | lowAL | square
  | movAL (b : Nat)
  | addAL (b : Nat)
  | lea (d : Nat)
  | scaled (k : Scale)
  | displaced (k : Scale) (d : Nat)
  | imul (m : Nat)

def enc (win : Bool) : Cmd → List Nat
  | .clear => [0x31,0xc0]
  | .copy => [0x89,if win then 0xc8 else 0xf8]
  | .zx => if win then [0x0f,0xb6,0xc1] else [0x40,0x0f,0xb6,0xc7]
  | .lowAL => [0x0f,0xb6,0xc0]
  | .square => [0x0f,0xaf,0xc0]
  | .movAL b => [0xb0,b]
  | .addAL b => [0x04,b]
  | .lea d => [0x8d,if win then 0x41 else 0x47,d]
  | .scaled k => [0x8d,4,sib win k]
  | .displaced k d => [0x8d,0x44,sib win k,d]
  | .imul m => [0x6b,if win then 0xc1 else 0xc7,m]

def scaleOf (win : Bool) (b : Nat) : Option Scale :=
  if b = (if win then 73 else 127) then some .two
  else if b = (if win then 137 else 191) then some .four
  else if b = (if win then 201 else 255) then some .eight
  else none

-- Prefix parser. RET is deliberately not a body instruction.
def nextCmd (win : Bool) : List Nat → Option (Cmd × List Nat)
  | 0x31 :: 0xc0 :: xs => some (.clear,xs)
  | 0x89 :: r :: xs => if r = (if win then 200 else 248) then some (.copy,xs) else none
  | 0x0f :: 0xb6 :: 0xc1 :: xs => if win then some (.zx,xs) else none
  | 0x40 :: 0x0f :: 0xb6 :: 0xc7 :: xs => if win then none else some (.zx,xs)
  | 0x0f :: 0xb6 :: 0xc0 :: xs => some (.lowAL,xs)
  | 0x0f :: 0xaf :: 0xc0 :: xs => some (.square,xs)
  | 0xb0 :: b :: xs => some (.movAL b,xs)
  | 4 :: b :: xs => some (.addAL b,xs)
  | 0x8d :: 4 :: s :: xs => (scaleOf win s).map fun k => (.scaled k,xs)
  | 0x8d :: 0x44 :: s :: d :: xs => (scaleOf win s).map fun k => (.displaced k d,xs)
  | 0x8d :: r :: d :: xs => if r = (if win then 65 else 71) then some (.lea d,xs) else none
  | 0x6b :: r :: m :: xs => if r = (if win then 193 else 199) then some (.imul m,xs) else none
  | _ => none

theorem splitCmd (win : Bool) (c : Cmd) (tail : List Nat) :
    nextCmd win (enc win c ++ tail) = some (c,tail) := by
  cases c with
  | scaled k => cases k <;> cases win <;> rfl
  | displaced k d => cases k <;> cases win <;> rfl
  | _ => cases win <;> rfl

def body (win : Bool) : List Cmd → List Nat
  | [] => [0xc3]
  | cmd :: cs => enc win cmd ++ body win cs

def parseBody (win : Bool) : Nat → List Nat → Option (List Cmd)
  | 0, bs => if bs = [0xc3] then some [] else none
  | n+1, bs =>
    match nextCmd win bs with
    | some (cmd,rest) => (parseBody win n rest).map (cmd :: ·)
    | none => if bs = [0xc3] then some [] else none

theorem parseExact (win : Bool) (cmds : List Cmd) (n : Nat) (h : cmds.length ≤ n) :
    parseBody win n (body win cmds) = some cmds := by
  induction cmds generalizing n with
  | nil => cases n <;> rfl
  | cons c cs ih =>
    cases n with
    | zero => simp at h
    | succ n =>
      have small : cs.length ≤ n := Nat.le_of_succ_le_succ h
      simp only [body,parseBody,splitCmd,ih _ small]
      rfl

-- Only RAX is changed by ordinary instructions. RSP and the saved return
-- address are explicit. Condition flags are volatile and never consumed.
structure XState where
  rax : X
  rdi : X
  rcx : X
  rsp : X
  other : Nat → X
  mem : X → X
  returned : Option X

def arg (win : Bool) (s : XState) := if win then s.rcx else s.rdi

def scaledAddr (x : X) (k : Scale) := x + x * BitVec.ofNat 64 (factor k)
def compute (x a : X) : Cmd → X
  | .clear => 0
  | .copy => write32 x
  | .zx => ext (low x)
  | .lowAL => ext (low a)
  | .square => write32 (sx32 a * sx32 a)
  | .movAL b => writeAL a (BitVec.ofNat 8 b)
  | .addAL b => writeAL a (low a + BitVec.ofNat 8 b)
  | .lea d => write32 (x + sx8 d)
  | .scaled k => write32 (scaledAddr x k)
  | .displaced k d => write32 (scaledAddr x k + sx8 d)
  | .imul m => write32 (sx32 x * sx8 m)

def finish (s : XState) (a : X) : XState :=
  {s with rax := a, rsp := s.rsp + 8, returned := some (s.mem s.rsp)}

def xExecute (win : Bool) (bs : List Nat) (s : XState) : Option XState :=
  (parseBody win 4 bs).map fun cmds => finish s (cmds.foldl (compute (arg win s)) s.rax)

theorem scaleValue (x : X) (k : Scale) :
    low (scaledAddr x k) = low x * BitVec.ofNat 8 (1 + factor k) := by
  have little : low (BitVec.ofNat 64 (factor k)) = BitVec.ofNat 8 (factor k) := by cases k <;> rfl
  rw [scaledAddr,cutAdd,cutMul,little,BitVec.ofNat_add,BitVec.mul_add]
  simp

inductive XPlan where
  | constant (b : Nat)
  | unit (d : Nat)
  | scale (k : Scale) (d : Nat)
  | product (m b : Nat)
  | squared (b : Nat)

def biasAL (b : Nat) : List Cmd :=
  if b = 0 then [.lowAL] else [.addAL b,.lowAL]

def xCode : XPlan → List Cmd
  | .constant b => if b = 0 then [.clear] else [.clear,.movAL b]
  | .unit d => if d = 0 then [.zx] else [.lea d,.lowAL]
  | .scale k d => if d = 0 then [.scaled k,.lowAL] else [.displaced k d,.lowAL]
  | .product m b => .imul m :: biasAL b
  | .squared b => .copy :: .square :: biasAL b

def xSpec (p : XPlan) (x : B) : B :=
  match p with
  | .constant b => BitVec.ofNat 8 b
  | .unit d => x + BitVec.ofNat 8 d
  | .scale k d => x * BitVec.ofNat 8 (1 + factor k) + BitVec.ofNat 8 d
  | .product m b => x * BitVec.ofNat 8 m + BitVec.ofNat 8 b
  | .squared b => x * x + BitVec.ofNat 8 b

def canonicalX : XPlan → Bool
  | .constant b | .unit b | .scale _ b | .squared b => decide (b < 256)
  | .product m b => decide (m < 256 ∧ b < 256 ∧ m ≠ 0 ∧ m ≠ 1 ∧ m ≠ 3 ∧ m ≠ 5 ∧ m ≠ 9)

theorem fourInstructions (p : XPlan) : (xCode p).length ≤ 4 := by
  cases p <;> simp only [xCode,biasAL] <;> split <;> simp

theorem alResult (x a : X) (b : Nat) :
    (biasAL b).foldl (compute x) a = ext (low a + BitVec.ofNat 8 b) := by
  by_cases h : b = 0 <;> simp [biasAL,h,compute,alLow]

theorem xCorrect (p : XPlan) (x a : X) :
    (xCode p).foldl (compute x) a = ext (xSpec p (low x)) := by
  cases p with
  | constant b =>
    by_cases h : b = 0
    · subst b
      rfl
    · rw [xCode,if_neg h]
      exact zeroAL _
  | unit d =>
    by_cases h : d = 0 <;> simp [xCode,xSpec,compute,h,low32,cutAdd,signedLow8]
  | scale k d =>
    by_cases h : d = 0 <;> simp [xCode,xSpec,compute,h,low32,cutAdd,scaleValue,signedLow8]
  | product m b =>
    simp [xCode,xSpec,compute,alResult,low32,cutMul,signedLow32,signedLow8]
  | squared b =>
    simp [xCode,xSpec,compute,alResult,low32,cutMul,signedLow32]

def acceptsX (win : Bool) (bs : List Nat) (p : XPlan) : Bool :=
  canonicalX p && bs.all (fun b => decide (b < 256)) &&
    decide (3 ≤ bs.length ∧ bs.length ≤ 11) && bs == body win (xCode p)

def xReturns (win : Bool) (bs : List Nat) (f : B → B) : Prop :=
  ∀ s : XState, ∃ t, xExecute win bs s = some t ∧
    t.rax = ext (f (low (arg win s))) ∧ t.rsp = s.rsp + 8 ∧
    t.returned = some (s.mem s.rsp) ∧ t.mem = s.mem ∧
    t.rdi = s.rdi ∧ t.rcx = s.rcx ∧ t.other = s.other

theorem xSound {win : Bool} {bs : List Nat} {p : XPlan}
    (ok : acceptsX win bs p = true) : xReturns win bs (xSpec p) := by
  simp only [acceptsX,Bool.and_eq_true,beq_iff_eq] at ok
  intro s
  refine ⟨finish s (ext (xSpec p (low (arg win s)))),?_,rfl,rfl,rfl,rfl,rfl,rfl,rfl⟩
  rw [ok.2,xExecute,parseExact _ _ _ (fourInstructions p)]
  simp only [Option.map,xCorrect]

def sourceOK (ops : List Op) (r : Nat) : Bool :=
  decide (ops.length ≤ 32) && inScope 1 ops r

-- Both the decoded leaf and the sequential SSA evaluator must produce
-- the very same ordered table of 256 bytes from the actual request.
def xCertificate (win : Bool) (bs : List Nat) (p : XPlan)
    (ops : List Op) (r : Nat) (table : List Nat) : Prop :=
  acceptsX win bs p = true ∧ sourceOK ops r = true ∧
    bytes (xSpec p) = table ∧ bytes (spec ops r) = table

theorem xBridge {win : Bool} {bs : List Nat} {p : XPlan} {ops : List Op}
    {r : Nat} {table : List Nat} (h : xCertificate win bs p ops r table) :
    xReturns win bs (spec ops r) := by
  obtain ⟨accepted,_,plan,source⟩ := h
  rw [funext ((byteTable _ _).mp (source.trans plan.symm))]
  exact xSound accepted

#print axioms xSound
#print axioms xBridge

end HIA.ByteBlock
