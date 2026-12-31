-- Copyright 2026 TrillionniumFoundation
-- SPDX-License-Identifier: Apache-2.0
-- After ByteBlock.lean, AppleFrame, WindowsFrame and Leaf.
namespace HIA.ByteBlock
set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

inductive CrossOS where
  | android
  | windows

-- Android uses the paired FP/LR frame without the Apple W0 restriction.
-- Both targets use a leaf ending in a W0 write, including identity.
def baseBound (os : CrossOS) (base : List Nat) (ops : List Op)
    (r : Nat) (table : List Nat) : Prop :=
  match os with
  | .android => appleBound base ops r table
  | .windows => winBound base ops r table

def baseExec (os : CrossOS) (s : State) (base : List Nat) :=
  match os with
  | .android => appleExecute s base
  | .windows => winExecute s base

def frameMid (os : CrossOS) (s : State) (base : List Nat) :=
  match os with
  | .android => execute (appleEnter s) (peel base)
  | .windows => execute (winEnter s) (winPeel base)

def liveOn (os : CrossOS) (s z : State) : Prop :=
  match os with
  | .android => frameLive s z
  | .windows => winLive s z

theorem actualBaseline {os : CrossOS} {base table : List Nat} {ops : List Op} {r : Nat}
    (ok : baseBound os base ops r table) :
    bytes (spec ops r) = table ∧
    ∀ s : State, ∃ z t, frameMid os s base = some z ∧ liveOn os s z ∧
      baseExec os s base = some t ∧ t.returned = some s.lr ∧ t.lr = s.lr ∧
      t.sp = s.sp ∧ t.other = s.other ∧ t.x0 = ext (spec ops r (low s.x0)) := by
  cases os with
  | android =>
    change appleBound base ops r table at ok
    refine ⟨ok.2,?_⟩
    intro s
    obtain ⟨z,t,m,h,e,a,l,_,p,g,v,_⟩ := ok.1 s
    exact ⟨z,t,m,h,e,a,l,p,g,v⟩
  | windows =>
    change winBound base ops r table at ok
    refine ⟨ok.2,?_⟩
    intro s
    obtain ⟨z,t,m,h,e,a,l,_,p,g,v,_⟩ := ok.1 s
    exact ⟨z,t,m,h,e,a,l,p,g,v⟩

-- No assumption about any upper bits of the incoming X0.
def crossMatches (os : CrossOS) (base leaf : List Nat) (f : B → B) : Prop :=
  ∀ s : State, ∃ z t u, frameMid os s base = some z ∧ liveOn os s z ∧
    baseExec os s base = some t ∧ leafExecute s leaf = some u ∧
    leafPost false s u (f (low s.x0)) ∧
    t.x0 = u.x0 ∧ u.x0 = ext (f (low s.x0)) ∧
    t.returned = u.returned ∧ t.lr = u.lr ∧ t.sp = u.sp ∧
    ∀ i, i ≠ 8 → t.other i = u.other i

theorem compareCross {os : CrossOS} {base leaf table : List Nat}
    {ops : List Op} {r : Nat} {p : LeafPlan}
    (first : baseBound os base ops r table) (second : leafBound false leaf p table) :
    crossMatches os base leaf (spec ops r) := by
  intro s
  obtain ⟨valid,run⟩ := actualBaseline first
  obtain ⟨z,t,m,h,e,a,l,stack,g,v⟩ := run s
  have any : callDomain false s := by intro bad; cases bad
  obtain ⟨u,w,post⟩ := leafRelation second valid s any
  have hold := post
  obtain ⟨_,x,f,lr,k,_,_,other⟩ := post
  refine ⟨z,t,u,m,h,e,w,hold,v.trans (x rfl).symm,x rfl,
          a.trans f.symm,l.trans lr.symm,stack.trans k.symm,?_⟩
  intro i hi
  exact (congrFun g i).trans (other i hi).symm

#print axioms compareCross
end HIA.ByteBlock
