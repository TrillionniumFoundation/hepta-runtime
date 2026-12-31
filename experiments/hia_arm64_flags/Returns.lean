-- Copyright 2026 TrillionniumFoundation
-- SPDX-License-Identifier: Apache-2.0
import Frame

namespace RegFrame.Value

set_option maxRecDepth 4096
set_option maxHeartbeats 2500000

-- The words and arities come from the five bound little-endian text sections.
def mixWords : List Nat :=
  [0x1b017c02, 0x4a010003, 0x6b01001f, 0x1a833040, 0xd65f03c0]
def loopWords : List Nat :=
  [0x7200005f, 0x1a801020, 0xd65f03c0]
def logicWords : List Nat :=
  [0x0a220066, 0x2a0400c6, 0x4a0500c7, 0x0b010008, 0x1b077d08, 0x4b030109, 0x6b01001f, 0x1a860126, 0x6b02003f, 0x1a871107, 0x6b05009f, 0x7a4080a0, 0x7a433042, 0x1a8630e0, 0xd65f03c0]
def lateWords : List Nat :=
  [0x2b010000, 0x5a9f3000, 0xd65f03c0]
def editWords : List Nat :=
  [0x0b004000, 0x0b010000, 0xd65f03c0]

def result (words : List Nat) (s : State) : Option W :=
  (run s words).map (fun p => reg p.1 0)

def realizes (n : Nat) (words : List Nat) (source : State → W) : Prop :=
  accept n words = true ∧
    ∀ s : State, ∃ u, run s words = some (u,s.x 30) ∧ keeps s u ∧ reg u 0 = source s

private theorem finish {n : Nat} {words : List Nat} {source : State → W}
    (valid : accept n words = true)
    (eqn : ∀ s : State, result words s = some (source s)) :
    realizes n words source := by
  refine ⟨valid, ?_⟩
  intro s
  obtain ⟨u,_,hu,_,preserved,_,_⟩ := sound valid s s (fun _ _ => rfl)
  refine ⟨u,hu,preserved,?_⟩
  simpa only [result,hu,Option.map,Option.some.injEq] using eqn s

private theorem atPut (s : State) (i j : Nat) (v : W) (hj : j ≠ 31) :
    reg (put s i v) j = if j = i then v else reg s j := by
  by_cases e : j = i
  · subst i
    simp [reg,put,hj]
  · simp [reg,put,hj,e]

private theorem atFlags (s : State) (i : Nat) (f : Flags) :
    reg {s with nz := f} i = reg s i := rfl

private theorem atZero (s : State) : reg s 31 = 0 := rfl

private theorem carry (a b : W) :
    (a+b).ult a = decide (2^32 ≤ a.toNat+b.toNat) := by
  have ha := a.isLt
  have hb := b.isLt
  rw [Bool.eq_iff_iff]
  simp only [BitVec.ult_eq_decide, BitVec.toNat_add, decide_eq_true_eq]
  omega

def mixSource (s : State) : W :=
  let a := reg s 0
  let b := reg s 1
  if a.ult b then a*b else b ^^^ a

theorem mix : realizes 2 mixWords mixSource := by
  apply finish (by decide +kernel)
  intro s
  change some (reg
    (step (step (step (step s (.alu 2 0 1 31 (fun x y z => x*y+z)))
        (.alu 3 0 1 31 (fun x y _ => x ^^^ y)))
        (.set 2 0 1 (fun x y => ⟨x == y, !x.ult y⟩)))
        (.sel 0 2 3 3)) 0) = _
  simp [mixSource,step,atPut,atFlags,atZero,choose,BitVec.xor_comm]

def satSource (s : State) : W :=
  let a := reg s 0
  let sum := a + reg s 1
  if sum.ult a then 0xffffffff else sum

theorem saturate : realizes 2 lateWords satSource := by
  apply finish (by decide +kernel)
  intro s
  change some (reg (step (step s (.adds 0 0 1)) (.satHs 0 0)) 0) = _
  simp [satSource,step,atPut,atFlags,withFlags,sumFlags,carry]

def editSource (s : State) : W := reg s 0 * 65537 + reg s 1

private theorem combineTerms (x p : Nat) :
    (x + x*p % 2^32) % 2^32 = x * (1+p) % 2^32 := by
  rw [Nat.add_mod_mod,Nat.mul_add,Nat.mul_one]

private theorem factor (v : W) : v + (v <<< 16) = v * 65537 := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_add,BitVec.toNat_shiftLeft,Nat.shiftLeft_eq,BitVec.toNat_mul]
  exact (combineTerms v.toNat (2^16)).trans
    (congrArg (fun n => v.toNat * n % 2^32)
      (show 1 + 2^16 = (65537 : W).toNat by decide +kernel))

theorem edit : realizes 2 editWords editSource := by
  apply finish (by decide +kernel)
  intro s
  change some (reg (step (step s (.alu 0 0 0 31 (fun x y _ => x + (y <<< 16))))
    (.alu 0 0 1 31 (fun x y _ => x + (y <<< 0)))) 0) = _
  simp [step,atPut,atZero,editSource,factor]

-- The two edge arguments change together. k=0 discards the eagerly evaluated
-- wrapped subtraction. For k>0, the subtraction coincides with Nat recursion.
def swap : Nat → W → W → W
  | 0, x, _ => x
  | n+1, x, y => swap n y x

theorem swapStep (k a b : W) (nz : k ≠ 0) :
    swap k.toNat a b = swap (k-1).toNat b a := by
  have hk := k.isLt
  have pos : k.toNat ≠ 0 := fun he => nz (BitVec.eq_of_toNat_eq he)
  have drop : k.toNat = (k-1).toNat + 1 := by
    simp [BitVec.toNat_sub]
    omega
  rw [drop,swap]

theorem swapEquation (k x y : W) :
    swap k.toNat x y = if k != 0 then swap (k-1).toNat y x else x := by
  by_cases zero : k = 0
  · subst k
    rfl
  · rw [if_pos (show (k != 0) = true by exact bne_iff_ne.mpr zero)]
    exact swapStep k x y zero

private theorem parity (k : Nat) (x y : W) :
    swap k x y = if k%2 = 0 then x else y := by
  induction k generalizing x y with
  | zero => rfl
  | succ k ih =>
    rw [swap,ih]
    split <;> split <;> first | rfl | omega

private theorem bitOne (n : W) :
    ((n &&& 31).toNat % 2 = 0) ↔ n &&& 1 = 0 := by
  rw [BitVec.toNat_eq (x := n &&& 1),BitVec.toNat_and,BitVec.toNat_and]
  change (n.toNat &&& (2^5-1)) % 2 = 0 ↔ n.toNat &&& (2^1-1) = 0
  rw [Nat.and_two_pow_sub_one_eq_mod,Nat.and_two_pow_sub_one_eq_mod]
  omega

def loopSource (s : State) : W :=
  swap ((reg s 2 &&& 31).toNat) (reg s 0) (reg s 1)

theorem exchange : realizes 3 loopWords loopSource := by
  apply finish (by decide +kernel)
  intro s
  change some (reg
    (step (step s (.set 1 2 31 (fun x _ => ⟨(x &&& 1) == 0,false⟩)))
      (.sel 0 1 0 1)) 0) = _
  simp only [loopSource,parity,bitOne]
  simp [step,atPut,atFlags,choose]

-- The branch and simultaneous block arguments follow the Core, including
-- compare.le d e, the operand swap, and the flag on each out edge.
def logicSource (s : State) : W :=
  let a := reg s 0
  let b := reg s 1
  let c := reg s 2
  let d := reg s 3
  let e := reg s 4
  let f := reg s 5
  let lt := c.ult d
  let le := !e.ult d
  let gt := f.ult e
  let ge := !f.ult a
  let neither := !((lt || le) && (gt && ge))
  let flags := (d &&& ~~~c) ||| e
  let altered := flags ^^^ f
  let product := (a + b) * altered
  let normal := if b != c then product else altered
  let special := if a == b then product - d else flags
  if neither then (if lt then normal else special)
  else (if gt then special else normal)

-- Normalize HI with unsigned ordering. Only four Boolean inputs remain,
-- independently of how products and masks were computed.
private theorem route (a c d e f normal special : W) :
    let first := condFlags ⟨e == f, !e.ult f⟩ 8 0 f a
    let second := condFlags first 3 2 c d
    (if choose second 3 then normal else special) =
    (if !((c.ult d || !e.ult d) && (f.ult e && !f.ult a)) then
       (if c.ult d then normal else special)
     else (if f.ult e then special else normal)) := by
  have hi : (!e.ult f && !(e == f)) = f.ult e := by
    rw [Bool.eq_iff_iff]
    simp [BitVec.ult_eq_decide,BitVec.toNat_eq]
    omega
  simp only [condFlags,choose,hi]
  cases c.ult d <;> cases e.ult d <;> cases f.ult e <;> cases f.ult a <;> rfl

theorem logic : realizes 6 logicWords logicSource := by
  apply finish (by decide +kernel)
  intro s
  let s1 := step s (.alu 6 3 2 31 (fun x y _ => x &&& ~~~y))
  let s2 := step s1 (.alu 6 6 4 31 (fun x y _ => x ||| y))
  let s3 := step s2 (.alu 7 6 5 31 (fun x y _ => x ^^^ y))
  let s4 := step s3 (.alu 8 0 1 31 (fun x y _ => x + (y <<< 0)))
  let s5 := step s4 (.alu 8 8 7 31 (fun x y z => x * y + z))
  let s6 := step s5 (.alu 9 8 3 31 (fun x y _ => x - (y <<< 0)))
  let cmp := fun i j => Op.set 2 i j (fun x y => ⟨x == y, !x.ult y⟩)
  let s7 := step (step s6 (cmp 0 1)) (.sel 6 9 6 0)
  let s8 := step (step s7 (cmp 1 2)) (.sel 7 8 7 1)
  let s9 := step s8 (cmp 4 5)
  let s10 := step s9 (.ccmp 5 0 8 0)
  let s11 := step s10 (.ccmp 2 3 3 2)
  change some (reg (step s11 (.sel 0 7 6 3)) 0) = _
  let flags := (reg s 3 &&& ~~~reg s 2) ||| reg s 4
  let altered := flags ^^^ reg s 5
  let product := (reg s 0 + reg s 1) * altered
  let normal := if reg s 1 != reg s 2 then product else altered
  let special := if reg s 0 == reg s 1 then product - reg s 3 else flags
  simpa [normal,special,flags,altered,product,s11,s10,s9,s8,s7,s6,s5,s4,s3,s2,s1,cmp,step,atPut,atFlags,atZero,
    withFlags,condFlags,choose,logicSource] using
    route (reg s 0) (reg s 2) (reg s 3) (reg s 4) (reg s 5) normal special

end RegFrame.Value

#print axioms RegFrame.Value.mix
#print axioms RegFrame.Value.saturate
#print axioms RegFrame.Value.edit
#print axioms RegFrame.Value.swapStep
#print axioms RegFrame.Value.swapEquation
#print axioms RegFrame.Value.exchange
#print axioms RegFrame.Value.logic
