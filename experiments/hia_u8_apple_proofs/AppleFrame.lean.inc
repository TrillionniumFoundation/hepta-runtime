-- Copyright 2026 TrillionniumFoundation
-- SPDX-License-Identifier: Apache-2.0
-- Append to ByteBlock.lean. State.other 29 represents X29.
namespace HIA.ByteBlock
set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

-- SUB SP,SP,#4096. STP X29,X30,[SP]. ADD X29,SP,#0.
def appleEnter (s : State) : State :=
  let frame := s.sp - 4096
  {s with sp := frame, mem := update (update s.mem 0 (s.other 29)) 8 s.lr,
          other := update s.other 29 frame}

-- LDP X29,X30,[SP]. ADD SP,SP,#4096. RET X30.
def appleLeave (s : State) : State :=
  {s with sp := s.sp + 4096, lr := s.mem 8, other := update s.other 29 (s.mem 0),
          returned := some (s.mem 8)}

def appleAfter : List Nat := [0xa9407bfd, 0x914007ff, 0xd65f03c0]

def framed (ws : List Nat) : List Nat :=
  0xd14007ff :: 0xa9007bfd :: 0x910003fd :: (ws ++ appleAfter)

def peel (ws : List Nat) : List Nat :=
  (ws.drop 3).take ((ws.drop 3).length - 3)

def appleExecute (s : State) (ws : List Nat) : Option State :=
  if framed (peel ws) = ws then
    (execute (appleEnter s) (peel ws)).map appleLeave
  else none

theorem peelFramed (ws : List Nat) : peel (framed ws) = ws := by
  change (ws ++ appleAfter).take ((ws ++ appleAfter).length - 3) = ws
  have width : appleAfter.length = 3 := rfl
  have split : (ws ++ appleAfter).length - 3 = ws.length := by simp [width]
  rw [split,List.take_left]

def appleTail (n : Nat) : List Op → Nat → List Ins
  | [], r => [.load0 r]
  | op :: more, r => chunk n op ++ appleTail (n+1) more r

def middle (ops : List Op) (r : Nat) : List Ins :=
  .mask :: .store 0 :: appleTail 1 ops r

def appleWords (ops : List Op) (r : Nat) : List Nat :=
  framed ((middle ops r).map encode)

def appleAccepts (words : List Nat) (ops : List Op) (r : Nat) : Bool :=
  decide (ops.length ≤ 32) && inScope 1 ops r && words == appleWords ops r

theorem appleFactor (ops : List Op) (n r : Nat) :
    tailCode n ops r = appleTail n ops r ++ [.restore,.free,.ret] := by
  induction ops generalizing n with
  | nil => rfl
  | cons op more ih => simp [tailCode,appleTail,ih]

theorem appleMiddleGood (ops : List Op) (r : Nat)
    (size : 1 + ops.length ≤ 33) (scope : inScope 1 ops r = true) :
    good (middle ops r) := by
  intro i hi
  simp only [middle,List.mem_cons] at hi
  rcases hi with rfl | rfl | h
  · trivial
  · exact show 0 ≤ 32 by decide
  · apply goodTail ops 1 r size scope
    rw [appleFactor]
    exact List.mem_append_left _ h

theorem appleDecode (s : State) (ops : List Op) (r : Nat)
    (size : 1 + ops.length ≤ 33) (scope : inScope 1 ops r = true) :
    appleExecute s (appleWords ops r) =
      some (appleLeave ((middle ops r).foldl step (appleEnter s))) := by
  have safe := appleMiddleGood ops r size scope
  rw [appleWords,appleExecute,peelFramed,if_pos rfl]
  rw [executeEncoded _ _ safe]
  rfl

def noSlot (p : Nat) := ∀ i, i ≤ 32 → p ≠ offset i

theorem pairSpace (i : Nat) : 16 ≤ offset i := by
  unfold offset
  omega

theorem middleInvariant (ops : List Op) (r n : Nat) (s : State) (e : Env)
    (size : n + ops.length ≤ 33) (scope : inScope n ops r = true) (h : agree e s n) :
    let t := (appleTail n ops r).foldl step s
    t.x0 = ext (eval n e ops r) ∧ t.sp = s.sp ∧ t.other = s.other ∧
    ∀ p, noSlot p → t.mem p = s.mem p := by
  induction ops generalizing s n e with
  | nil =>
    have rr : r < n := by simpa [inScope] using scope
    simp [appleTail,step,eval,h r rr]
  | cons op more ih =>
    simp only [List.length_cons] at size
    have valid : permitted n op = true ∧ inScope (n+1) more r = true := by
      simpa [inScope] using scope
    let u := (chunk n op).foldl step s
    obtain ⟨sp,other,mem⟩ := chunkResult e s n op valid.1 h
    obtain ⟨a,b,c,d⟩ := ih (n+1) u (update e n (value e op)) (by omega)
      valid.2 (nextAgreement e s n op valid.1 h)
    simp only [appleTail,List.foldl_append,eval]
    refine ⟨a,b.trans sp,c.trans other,?_⟩
    intro p hp
    apply Eq.trans (d p hp)
    unfold u
    rw [mem]
    simp [update,hp n (by omega)]

-- In the active frame the two link fields are live before the return,
-- in addition to the final caller-state postcondition below.
def frameLive (s t : State) : Prop :=
  t.sp = s.sp - 4096 ∧ t.other 29 = t.sp ∧ t.mem 0 = s.other 29 ∧ t.mem 8 = s.lr

def appleRealizes (words : List Nat) (f : B → B) : Prop :=
  ∀ s : State, ∃ z t, execute (appleEnter s) (peel words) = some z ∧ frameLive s z ∧
    appleExecute s words = some t ∧ t.returned = some s.lr ∧
    t.lr = s.lr ∧ t.other 29 = s.other 29 ∧ t.sp = s.sp ∧ t.other = s.other ∧
    t.x0 = ext (f (low s.x0)) ∧
    ∀ p, p ≠ 0 → p ≠ 8 → noSlot p → t.mem p = s.mem p

theorem appleSound {words : List Nat} {ops : List Op} {r : Nat}
    (ok : appleAccepts words ops r = true) : appleRealizes words (spec ops r) := by
  simp only [appleAccepts,Bool.and_eq_true,decide_eq_true_eq,beq_iff_eq] at ok
  obtain ⟨⟨limit,sc⟩,identity⟩ := ok
  have size : 1 + ops.length ≤ 33 := by omega
  intro s
  let u := step (step (appleEnter s) .mask) (.store 0)
  let t := (appleTail 1 ops r).foldl step u
  have ha : agree (fun _ => low s.x0) u 1 := by
    intro i hi
    have hi0 : i = 0 := by omega
    simp [u,step,update,hi0,appleEnter]
  obtain ⟨a,b,c,d⟩ := middleInvariant ops r 1 u _ size sc ha
  have fp : t.mem 0 = s.other 29 := by
    apply Eq.trans (d 0 ?_)
    · rfl
    · intro i _
      have := pairSpace i
      omega
  have lr : t.mem 8 = s.lr := by
    apply Eq.trans (d 8 ?_)
    · rfl
    · intro i _
      have := pairSpace i
      omega
  have stack : t.sp = s.sp - 4096 := b
  have activeFP : t.other = update s.other 29 t.sp := by
    rw [stack]
    exact c
  have regs : (appleLeave t).other = s.other := by
    funext i
    by_cases which : i = 29 <;> simp [appleLeave,activeFP,update,which,fp]
  have active : frameLive s t :=
    ⟨stack,by simp [activeFP,update],fp,lr⟩
  have mid : execute (appleEnter s) (peel words) = some t := by
    rw [identity,appleWords,peelFramed,executeEncoded _ _ (appleMiddleGood ops r size sc)]
    rfl
  refine ⟨t,appleLeave t,mid,active,?_,?_,lr,congrFun regs 29,?_,regs,a,?_⟩
  · rw [identity,appleDecode _ _ _ size sc]
    rfl
  · exact congrArg some lr
  · simp only [appleLeave,stack,BitVec.sub_add_cancel]
  · intro p p0 p8 hp
    apply Eq.trans (d p hp)
    simp [u,step,appleEnter,update,p0,p8,hp 0 (by decide)]

def appleBound (words : List Nat) (ops : List Op) (r : Nat) (observed : List Nat) : Prop :=
  appleRealizes words (spec ops r) ∧ bytes (spec ops r) = observed

theorem appleSameTable {a b : List Nat} {p q : List Op} {r s : Nat} {table : List Nat}
    (first : appleBound a p r table) (second : appleBound b q s table) :
    appleRealizes b (spec p r) := by
  rw [funext ((byteTable _ _).mp (first.2.trans second.2.symm))]
  exact second.1

#print axioms appleSound
#print axioms appleSameTable

end HIA.ByteBlock
