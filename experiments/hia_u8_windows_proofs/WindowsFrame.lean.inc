-- Copyright 2026 TrillionniumFoundation
-- SPDX-License-Identifier: Apache-2.0
-- Append after ByteBlock.lean and AppleFrame.lean.inc.
namespace HIA.ByteBlock
set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

-- All offsets are relative to the bottom of the entire 4112-byte frame.
-- STP FP,LR,[SP,#-16]! / MOV FP,SP / SUB SP,SP,#4096 / STR XZR,[SP].
def winEnter (s : State) : State :=
  let top := s.sp - 16
  let saved := update (update s.mem 4096 (s.other 29)) 4104 s.lr
  {s with sp := top - 4096, mem := update saved 0 0, other := update s.other 29 top}

-- MOV SP,FP / LDP FP,LR,[SP],#16 / RET. Addressing the pair uses live FP.
def winLeave (s : State) : State :=
  let top := s.other 29
  let p := (top - s.sp).toNat
  {s with sp := top + 16, other := update s.other 29 (s.mem p),
          lr := s.mem (p+8), returned := some (s.mem (p+8))}

def winEnd : List Nat := [0x910003bf, 0xa8c17bfd, 0xd65f03c0]

def winFrame (ws : List Nat) : List Nat :=
  0xa9bf7bfd :: 0x910003fd :: 0xd14007ff :: 0xf90003ff :: (ws ++ winEnd)

def winPeel (ws : List Nat) : List Nat :=
  (ws.drop 4).take ((ws.drop 4).length - 3)

def winExecute (s : State) (ws : List Nat) : Option State :=
  if winFrame (winPeel ws) = ws then
    (execute (winEnter s) (winPeel ws)).map winLeave
  else none

theorem peelWinFrame (ws : List Nat) : winPeel (winFrame ws) = ws := by
  change (ws ++ winEnd).take ((ws ++ winEnd).length - 3) = ws
  have width : winEnd.length = 3 := rfl
  have split : (ws ++ winEnd).length - 3 = ws.length := by simp [width]
  rw [split,List.take_left]

def winWords (ops : List Op) (r : Nat) : List Nat :=
  winFrame ((middle ops r).map encode)

def winAccepts (words : List Nat) (ops : List Op) (r : Nat) : Bool :=
  decide (ops.length ≤ 32) && inScope 1 ops r && words == winWords ops r

theorem winSlot (i : Nat) (lim : i ≤ 32) :
    offset i + 8 ≤ 4096 := by
  unfold offset
  omega

def winLive (s t : State) : Prop :=
  t.sp = (s.sp - 16) - 4096 ∧ t.other 29 = s.sp - 16 ∧
    t.mem 0 = 0 ∧ t.mem 4096 = s.other 29 ∧ t.mem 4104 = s.lr

def winRealizes (words : List Nat) (f : B → B) : Prop :=
  ∀ s : State, ∃ z t, execute (winEnter s) (winPeel words) = some z ∧ winLive s z ∧
    winExecute s words = some t ∧ t.returned = some s.lr ∧ t.lr = s.lr ∧
    t.other 29 = s.other 29 ∧ t.sp = s.sp ∧ t.other = s.other ∧
    t.x0 = ext (f (low s.x0)) ∧
    ∀ p, p ≠ 0 → p ≠ 4096 → p ≠ 4104 → noSlot p → t.mem p = s.mem p

theorem winSound {words : List Nat} {ops : List Op} {r : Nat}
    (ok : winAccepts words ops r = true) : winRealizes words (spec ops r) := by
  simp only [winAccepts,Bool.and_eq_true,decide_eq_true_eq,beq_iff_eq] at ok
  obtain ⟨⟨limit,sc⟩,identity⟩ := ok
  have size : 1 + ops.length ≤ 33 := by omega
  intro s
  let u := step (step (winEnter s) .mask) (.store 0)
  let t := (appleTail 1 ops r).foldl step u
  have ha : agree (fun _ => low s.x0) u 1 := by
    intro i hi
    have hi0 : i = 0 := by omega
    simp [u,step,update,hi0,winEnter]
  obtain ⟨a,b,c,d⟩ := middleInvariant ops r 1 u _ size sc ha
  have fp : t.mem 4096 = s.other 29 := by
    apply Eq.trans (d 4096 ?_)
    · rfl
    · intro i hi
      have := winSlot i hi
      omega
  have lr : t.mem 4104 = s.lr := by
    apply Eq.trans (d 4104 ?_)
    · rfl
    · intro i hi
      have := winSlot i hi
      omega
  have probe : t.mem 0 = 0 := by
    apply Eq.trans (d 0 ?_)
    · rfl
    · intro i _
      have := pairSpace i
      omega
  have stack : t.sp = (s.sp - 16) - 4096 := b
  have keep : t.other = update s.other 29 (s.sp - 16) := c
  have live : t.other 29 = s.sp - 16 := by simp [keep,update]
  have address : (t.other 29 - t.sp).toNat = 4096 := by
    have subSelf (x y : X) : x - (x - y) = y := by
      calc
        x - (x - y) = ((x-y)+y) - (x-y) := by rw [BitVec.sub_add_cancel]
        _ = y := by rw [BitVec.add_comm,BitVec.add_sub_cancel]
    rw [stack,live,subSelf]
    rfl
  have regs : (winLeave t).other = s.other := by
    funext i
    simp only [winLeave,address,fp]
    rw [keep]
    by_cases which : i = 29 <;> simp [update,which]
  have active : winLive s t := ⟨stack,live,probe,fp,lr⟩
  have mid : execute (winEnter s) (winPeel words) = some t := by
    rw [identity,winWords,peelWinFrame,executeEncoded _ _ (appleMiddleGood ops r size sc)]
    rfl
  refine ⟨t,winLeave t,mid,active,?_,?_,?_,congrFun regs 29,?_,regs,a,?_⟩
  · have f : winFrame (winPeel words) = words := by rw [identity,winWords,peelWinFrame]
    rw [winExecute,if_pos f,mid]
    rfl
  · simp only [winLeave,address]
    exact congrArg some lr
  · simp only [winLeave,address]
    exact lr
  · simp only [winLeave,live,BitVec.sub_add_cancel]
  · intro p p0 p1 p2 hp
    apply Eq.trans (d p hp)
    simp [u,step,winEnter,update,p0,p1,p2,hp 0 (by decide)]

def winBound (words : List Nat) (ops : List Op) (r : Nat) (observed : List Nat) : Prop :=
  winRealizes words (spec ops r) ∧ bytes (spec ops r) = observed

theorem winSameTable {a b : List Nat} {p q : List Op} {r s : Nat} {table : List Nat}
    (first : winBound a p r table) (second : winBound b q s table) :
    winRealizes b (spec p r) := by
  rw [funext ((byteTable _ _).mp (first.2.trans second.2.symm))]
  exact second.1

#print axioms winSound
#print axioms winSameTable

end HIA.ByteBlock
