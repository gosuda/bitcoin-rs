namespace Storage.SchemaEpoch9

inductive Marker where
  | absent
  | malformed
  | canonical (epoch : Nat)
  | noncanonicalNumber (epoch : Nat)
  deriving DecidableEq

def Marker.epoch : Marker → Nat
  | .canonical n | .noncanonicalNumber n => n
  | .absent | .malformed => 0

inductive Images where
  | copy
  | replay
  | convert
  deriving DecidableEq

structure Plan where
  target : Nat
  rewriteBlocks : Bool
  recodeUndoFrom : Nat
  rewriteCoins : Bool
  images : Images

def route : Nat → Option Plan
  | 2 => some ⟨3, false, 0, false, .copy⟩
  | 3 => some ⟨9, true, 1, false, .replay⟩
  | 4 | 5 => some ⟨9, true, 1, true, .convert⟩
  | 6 => some ⟨9, true, 2, true, .convert⟩
  | 7 => some ⟨9, false, 2, true, .convert⟩
  | 8 => some ⟨9, false, 0, true, .convert⟩
  | 9 => some ⟨9, false, 0, false, .convert⟩
  | _ => none

-- RCV-09
theorem supported_routes (source target : Nat) :
    (route source).map Plan.target = some target ↔
      (source = 2 ∧ target = 3) ∨ (3 ≤ source ∧ source ≤ 9 ∧ target = 9) := by
  unfold route
  split <;> simp <;> grind

inductive Roots where
  | disjoint
  | same
  | underSource
  | underTarget
  deriving DecidableEq

inductive Request where
  | node (marker : Marker) (fresh : Bool)
  | convert (marker : Marker) (targetsEmpty : Bool) (roots : Roots)

-- A decoded legacy row carries a second txid inside the value. The epoch 9
-- digest takes (key, outputs) rows, with no txid in the value.
structure LegacyCoin where
  key : Nat
  embeddedTxid : Nat
  outputs : List Nat

abbrev CoinDigest := List (Nat × List Nat) → Nat

inductive FamilyKind where
  | copied
  | undo
  | coins (rows : List LegacyCoin)

structure Family where
  sourceRows : Nat
  targetRows : Nat
  sourceDigest : Nat
  targetDigest : Nat
  kind : FamilyKind

def Family.matchesCopy (p : Plan) (digest : CoinDigest) (f : Family) : Bool :=
  f.targetRows == f.sourceRows &&
    match f.kind with
    | .copied => f.targetDigest == f.sourceDigest
    | .undo => f.targetDigest == f.sourceDigest || p.recodeUndoFrom != 0
    | .coins rows =>
      if p.rewriteCoins then
        f.sourceRows == rows.length &&
          (rows.all (fun c => c.embeddedTxid == c.key) &&
            f.targetDigest == digest (rows.map fun c => (c.key, c.outputs)))
      else f.targetDigest == f.sourceDigest

def Family.Correct (p : Plan) (digest : CoinDigest) (f : Family) : Prop :=
  f.targetRows = f.sourceRows ∧
    match f.kind with
    | .copied => f.targetDigest = f.sourceDigest
    | .undo => f.targetDigest = f.sourceDigest ∨ p.recodeUndoFrom ≠ 0
    | .coins rows =>
      if p.rewriteCoins then
        f.sourceRows = rows.length ∧ (∀ c ∈ rows, c.embeddedTxid = c.key) ∧
          f.targetDigest = digest (rows.map fun c => (c.key, c.outputs))
      else f.targetDigest = f.sourceDigest

-- RCV-09, RCV-10
theorem Family.matchesCopy_iff (p : Plan) (digest : CoinDigest) (f : Family) :
    f.matchesCopy p digest = true ↔ f.Correct p digest := by
  cases k : f.kind with
  | copied => simp [Family.matchesCopy, Family.Correct, k]
  | undo => simp [Family.matchesCopy, Family.Correct, k]
  | coins _ => cases h : p.rewriteCoins <;> simp [Family.matchesCopy, Family.Correct, k, h]

structure Evidence where
  checkpointComplete : Bool
  families : List Family
  coinDigest : CoinDigest
  routeVerified : Plan → Bool
  scratchRemoved : Bool
  filesSynced : Bool
  tempSynced : Bool
  renamed : Bool
  directorySynced : Bool
  reportFlushed : Bool

def Evidence.verify (e : Evidence) (p : Plan) : Bool :=
  (p.images != .replay || e.checkpointComplete) &&
    e.families.all (Family.matchesCopy p e.coinDigest) && e.routeVerified p

def Verified (e : Evidence) (p : Plan) : Prop :=
  (p.images = .replay → e.checkpointComplete = true) ∧ e.routeVerified p = true ∧
    ∀ f ∈ e.families, f.Correct p e.coinDigest

-- RCV-09, RCV-10
theorem verify_iff (e : Evidence) (p : Plan) : e.verify p = true ↔ Verified e p := by
  simp only [Evidence.verify, Verified, List.all_eq_true, Family.matchesCopy_iff,
    Bool.and_eq_true, Bool.or_eq_true, bne_iff_ne]
  grind

inductive Phase where
  | start
  | refused
  | opened
  | copy (plan : Plan)
  | verified (plan : Plan)
  | ready (target : Nat)
  | temp (target : Nat)
  | visible (target : Nat)
  | synced (target : Nat)
  | success (target : Nat)
  | aborted
  | uncertain (target : Nat)
  | reportFailed (target : Nat)

def admit : Request → Phase
  | .node m fresh =>
    if m = .canonical 9 then .opened
    else if m = .absent ∧ fresh = true then .ready 9 else .refused
  | .convert m empty roots =>
    if empty = true ∧ roots = .disjoint then
      match route m.epoch with
      | some p => .copy p
      | none => .refused
    else .refused

-- RCV-09
theorem node_refusal (m : Marker) (fresh : Bool) :
    admit (.node m fresh) = .refused ↔
      m ≠ .canonical 9 ∧ (m ≠ .absent ∨ fresh = false) := by
  simp only [admit]
  split <;> grind

-- RCV-09
theorem converter_refusal (m : Marker) (empty : Bool) (roots : Roots) :
    admit (.convert m empty roots) = .refused ↔
      empty = false ∨ roots ≠ .disjoint ∨ m.epoch < 2 ∨ 9 < m.epoch := by
  have unsupported : route m.epoch = none ↔ m.epoch < 2 ∨ 9 < m.epoch := by
    unfold route
    split <;> grind
  simp only [admit]
  grind

def Request.needsReport : Request → Bool
  | .node .. => false
  | .convert .. => true

def step (r : Request) (e : Evidence) : Phase → Phase
  | .start => admit r
  | .copy p => if e.verify p then .verified p else .aborted
  | .verified p => if e.scratchRemoved && e.filesSynced then .ready p.target else .aborted
  | .ready t => if e.tempSynced then .temp t else .aborted
  | .temp t => if e.renamed then .visible t else .aborted
  | .visible t => if e.directorySynced then .synced t else .uncertain t
  | .synced t => if r.needsReport && !e.reportFlushed then .reportFailed t else .success t
  | terminal => terminal

def run (r : Request) (e : Evidence) : Nat → Phase
  | 0 => .start
  | n + 1 => step r e (run r e n)

-- RCV-09
theorem refusal_stops_before_copy (r : Request) (e : Evidence) (h : admit r = .refused)
    (n : Nat) : run r e (n + 1) = .refused := by
  induction n with
  | zero => exact h
  | succ _ ih => rw [run, ih]; rfl

-- RCV-09
theorem retired_nodes_refused (epoch : Nat) (retired : epoch < 9) (fresh : Bool)
    (e : Evidence) (n : Nat) :
    run (.node (.canonical epoch) fresh) e (n + 1) = .refused := by
  apply refusal_stops_before_copy
  rw [node_refusal]
  grind

def Eligible (r : Request) (p : Plan) : Prop :=
  ∃ m, r = .convert m true .disjoint ∧ route m.epoch = some p

def Prepared (r : Request) (e : Evidence) (t : Nat) : Prop :=
  (r = .node .absent true ∧ t = 9) ∨
    ∃ p, Eligible r p ∧ Verified e p ∧ e.scratchRemoved = true ∧ e.filesSynced = true ∧ p.target = t

def Published (r : Request) (e : Evidence) (t : Nat) : Prop :=
  Prepared r e t ∧ e.tempSynced = true ∧ e.renamed = true

-- RCV-09, RCV-10
theorem epoch8_publication (m : Marker) (empty : Bool) (roots : Roots) (e : Evidence) (t : Nat)
    (epoch : m.epoch = 8) (h : Published (.convert m empty roots) e t) :
    empty = true ∧ roots = .disjoint ∧ t = 9 ∧
      Verified e ⟨9, false, 0, true, .convert⟩ := by
  rcases h.1 with ⟨bad, _⟩ | ⟨p, ⟨source, req, hr⟩, hv, _, _, ht⟩
  · cases bad
  · cases req
    rw [epoch] at hr
    simp [route] at hr
    subst p
    exact ⟨rfl, rfl, ht.symm, hv⟩

def invariant (r : Request) (e : Evidence) : Phase → Prop
  | .start | .refused | .aborted => True
  | .opened => ∃ fresh, r = .node (.canonical 9) fresh
  | .copy p => Eligible r p
  | .verified p => Eligible r p ∧ Verified e p
  | .ready t => Prepared r e t
  | .temp t => Prepared r e t ∧ e.tempSynced = true
  | .visible t => Published r e t
  | .uncertain t => Published r e t ∧ e.directorySynced = false
  | .synced t => Published r e t ∧ e.directorySynced = true
  | .reportFailed t => Published r e t ∧ e.directorySynced = true ∧
      r.needsReport = true ∧ e.reportFlushed = false
  | .success t => Published r e t ∧ e.directorySynced = true ∧
      (r.needsReport = true → e.reportFlushed = true)

-- RCV-09
theorem admission_safe (r : Request) (e : Evidence) : invariant r e (admit r) := by
  cases r with
  | node m fresh =>
    simp only [admit]
    split
    · exact ⟨fresh, by grind⟩
    · split
      · exact Or.inl ⟨by grind, rfl⟩
      · trivial
  | convert m empty roots =>
    simp only [admit]
    split
    · split
      · exact ⟨m, by grind, by assumption⟩
      · trivial
    · trivial

-- RCV-09, RCV-10
theorem invariant_step (r : Request) (e : Evidence) (s : Phase) (h : invariant r e s) :
    invariant r e (step r e s) := by
  cases s with
  | start => exact admission_safe r e
  | copy p =>
    simp only [step]
    split
    · exact ⟨h, (verify_iff e p).mp (by assumption)⟩
    · trivial
  | verified p =>
    simp only [step, Bool.and_eq_true]
    split
    · rename_i ready
      exact Or.inr ⟨p, h.1, h.2, ready.1, ready.2, rfl⟩
    · trivial
  | ready t =>
    simp only [step]
    split
    · exact ⟨h, by assumption⟩
    · trivial
  | temp t =>
    simp only [step]
    split
    · exact ⟨h.1, h.2, by assumption⟩
    · trivial
  | visible t =>
    simp only [step]
    split <;> exact ⟨h, by grind⟩
  | synced t =>
    simp only [step, Bool.and_eq_true]
    split <;> exact ⟨h.1, h.2, by grind⟩
  | _ => exact h

-- RCV-09, RCV-10
theorem trace_invariant (r : Request) (e : Evidence) (n : Nat) : invariant r e (run r e n) := by
  induction n with
  | zero => trivial
  | succ n ih => exact invariant_step r e (run r e n) ih

-- RCV-09, RCV-10
theorem success_requires_sync (r : Request) (e : Evidence) (n t : Nat)
    (h : run r e n = .success t) :
    Published r e t ∧ e.directorySynced = true ∧ (r.needsReport = true → e.reportFlushed = true) := by
  have safe := trace_invariant r e n
  rw [h] at safe
  exact safe

-- RCV-09, RCV-10
theorem conversion_completes (m : Marker) (p : Plan) (e : Evidence)
    (hr : route m.epoch = some p) (hv : Verified e p)
    (hio : e.scratchRemoved = true ∧ e.filesSynced = true ∧ e.tempSynced = true ∧
      e.renamed = true ∧ e.directorySynced = true ∧ e.reportFlushed = true) :
    run (.convert m true .disjoint) e 7 = .success p.target := by
  obtain ⟨hs, hf, ht, hrn, hd, hw⟩ := hio
  simp [run, step, admit, hr, (verify_iff e p).mpr hv, hs, hf, ht, hrn, hd, hw]

end Storage.SchemaEpoch9
