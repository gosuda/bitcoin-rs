namespace Storage.Schema

inductive Marker where
  | absent
  | malformed
  | canonical (epoch : Nat)
  | noncanonicalNumber (epoch : Nat)
  deriving DecidableEq

def Marker.epoch : Marker → Nat
  | .canonical n => n
  | .noncanonicalNumber _ | .absent | .malformed => 0

structure Plan where
  target : Nat
  compactHead : Bool
  deriving DecidableEq

def route : Nat → Option Plan
  | 9 => some ⟨1, true⟩
  | 1 => some ⟨1, false⟩
  | _ => none

-- RCV-09
theorem supported_routes (source target : Nat) :
    (route source).map Plan.target = some target ↔
      (source = 1 ∨ source = 9) ∧ target = 1 := by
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

inductive Column where
  | txConfirmed | txMempool | blockHeaders | funding | spending | coinstats | blockTree
  | utxoMeta | blockBodies | undoData | scriptLive | coins | poolLedger | idxMeta | txDir
  | scriptDict | scriptPost | spendDir | scriptStats | filters
  deriving DecidableEq

def Column.index : Column → Nat
  | .txConfirmed => 0 | .txMempool => 1 | .blockHeaders => 2 | .funding => 3
  | .spending => 4 | .coinstats => 5 | .blockTree => 6 | .utxoMeta => 7
  | .blockBodies => 8 | .undoData => 9 | .scriptLive => 10 | .coins => 11
  | .poolLedger => 12 | .idxMeta => 13 | .txDir => 14 | .scriptDict => 15
  | .scriptPost => 16 | .spendDir => 17 | .scriptStats => 18 | .filters => 19

structure DurableHeadEvidence where
  payloadDigest : Nat
  frameValid : Bool
  reservedZeroTail : Bool

structure Family where
  column : Column
  sourceRows : Nat
  targetRows : Nat
  sourceDigest : Nat
  targetDigest : Nat

structure Evidence where
  families : List Family
  heads : List DurableHeadEvidence
  compactedHeadDigest : Option Nat
  expectedHeadDigest : List Nat → Nat
  blockFilesCopied : Bool
  routeVerified : Plan → Bool
  scratchRemoved : Bool
  filesSynced : Bool
  tempSynced : Bool
  renamed : Bool
  directorySynced : Bool
  reportFlushed : Bool

def Family.matchesCopy (f : Family) : Bool :=
  f.targetRows == f.sourceRows && f.targetDigest == f.sourceDigest

def Family.Correct (f : Family) : Prop :=
  f.targetRows = f.sourceRows ∧ f.targetDigest = f.sourceDigest

-- RCV-09, RCV-10
theorem family_matchesCopy_iff (f : Family) :
    f.matchesCopy = true ↔ f.Correct := by
  simp [Family.matchesCopy, Family.Correct]

def Family.completeEntries (fs : List Family) : Bool :=
  fs.map (fun f => f.column.index) == List.range 20

def Family.CompleteEntries (fs : List Family) : Prop :=
  fs.map (fun f => f.column.index) = List.range 20

-- RCV-09, RCV-10
theorem family_completeEntries_iff (fs : List Family) :
    Family.completeEntries fs = true ↔ Family.CompleteEntries fs := by
  simp [Family.completeEntries, Family.CompleteEntries]

def Evidence.headValid (e : Evidence) (p : Plan) : Bool :=
  e.heads.all DurableHeadEvidence.frameValid &&
    if p.compactHead then
      e.heads.all DurableHeadEvidence.reservedZeroTail &&
        e.compactedHeadDigest == some (e.expectedHeadDigest (e.heads.map DurableHeadEvidence.payloadDigest))
    else true

def HeadVerified (e : Evidence) (p : Plan) : Prop :=
  (∀ h ∈ e.heads, h.frameValid = true) ∧
    (p.compactHead = true →
      (∀ h ∈ e.heads, h.reservedZeroTail = true) ∧
        e.compactedHeadDigest = some (e.expectedHeadDigest (e.heads.map DurableHeadEvidence.payloadDigest)))

-- RCV-09, RCV-10
theorem headValid_iff (e : Evidence) (p : Plan) :
    e.headValid p = true ↔ HeadVerified e p := by
  simp only [Evidence.headValid, HeadVerified, List.all_eq_true, Bool.and_eq_true]
  split <;> grind

def Evidence.verify (e : Evidence) (p : Plan) : Bool :=
  e.headValid p && e.blockFilesCopied &&
    Family.completeEntries e.families && e.families.all Family.matchesCopy && e.routeVerified p

def Verified (e : Evidence) (p : Plan) : Prop :=
  HeadVerified e p ∧ e.blockFilesCopied = true ∧
    Family.CompleteEntries e.families ∧ (∀ f ∈ e.families, f.Correct) ∧ e.routeVerified p = true

-- RCV-09, RCV-10
theorem verify_iff (e : Evidence) (p : Plan) : e.verify p = true ↔ Verified e p := by
  simp only [Evidence.verify, Verified, headValid_iff, List.all_eq_true,
    family_completeEntries_iff, family_matchesCopy_iff, Bool.and_eq_true]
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

def admission : Request → Phase
  | .node m fresh =>
    if m = .canonical 1 then .opened
    else if m = .absent ∧ fresh = true then .ready 1 else .refused
  | .convert m empty roots =>
    if empty = true ∧ roots = .disjoint then
      match route m.epoch with
      | some p => .copy p
      | none => .refused
    else .refused

-- RCV-09
theorem node_refusal (m : Marker) (fresh : Bool) :
    admission (.node m fresh) = .refused ↔
      m ≠ .canonical 1 ∧ (m ≠ .absent ∨ fresh = false) := by
  simp only [admission]
  split <;> grind

-- RCV-09
theorem converter_refusal (m : Marker) (empty : Bool) (roots : Roots) :
    admission (.convert m empty roots) = .refused ↔
      empty = false ∨ roots ≠ .disjoint ∨ (m.epoch ≠ 1 ∧ m.epoch ≠ 9) := by
  have unsupported : route m.epoch = none ↔ m.epoch ≠ 1 ∧ m.epoch ≠ 9 := by
    unfold route
    split <;> grind
  simp only [admission]
  grind

def Request.needsReport : Request → Bool
  | .node .. => false
  | .convert .. => true

def step (r : Request) (e : Evidence) : Phase → Phase
  | .start => admission r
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
theorem refusal_stops_before_copy (r : Request) (e : Evidence) (h : admission r = .refused)
    (n : Nat) : run r e (n + 1) = .refused := by
  induction n with
  | zero => exact h
  | succ _ ih => rw [run, ih]; rfl

-- RCV-09
theorem non_v1_nodes_refused (epoch : Nat) (nonCurrent : epoch ≠ 1) (fresh : Bool)
    (e : Evidence) (n : Nat) :
    run (.node (.canonical epoch) fresh) e (n + 1) = .refused := by
  apply refusal_stops_before_copy
  rw [node_refusal]
  grind

def Eligible (r : Request) (p : Plan) : Prop :=
  ∃ m, r = .convert m true .disjoint ∧ route m.epoch = some p

def Prepared (r : Request) (e : Evidence) (t : Nat) : Prop :=
  (r = .node .absent true ∧ t = 1) ∨
    ∃ p, Eligible r p ∧ Verified e p ∧ e.scratchRemoved = true ∧ e.filesSynced = true ∧ p.target = t

def Published (r : Request) (e : Evidence) (t : Nat) : Prop :=
  Prepared r e t ∧ e.tempSynced = true ∧ e.renamed = true

-- RCV-09, RCV-10
theorem epoch9_publication (m : Marker) (empty : Bool) (roots : Roots) (e : Evidence) (t : Nat)
    (epoch : m.epoch = 9) (h : Published (.convert m empty roots) e t) :
    empty = true ∧ roots = .disjoint ∧ t = 1 ∧
      Verified e ⟨1, true⟩ := by
  rcases h.1 with ⟨bad, _⟩ | ⟨p, ⟨_, req, hr⟩, hv, _, _, ht⟩
  · cases bad
  · cases req
    rw [epoch] at hr
    simp [route] at hr
    subst p
    exact ⟨rfl, rfl, ht.symm, hv⟩

def invariant (r : Request) (e : Evidence) : Phase → Prop
  | .start | .refused | .aborted => True
  | .opened => ∃ fresh, r = .node (.canonical 1) fresh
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
theorem admission_safe (r : Request) (e : Evidence) : invariant r e (admission r) := by
  cases r with
  | node m fresh =>
    simp only [admission]
    split
    · exact ⟨fresh, by grind⟩
    · split
      · exact Or.inl ⟨by grind, rfl⟩
      · trivial
  | convert m empty roots =>
    simp only [admission]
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
  simp [run, step, admission, hr, (verify_iff e p).mpr hv, hs, hf, ht, hrn, hd, hw]

private def allColumns : List Column :=
  [.txConfirmed, .txMempool, .blockHeaders, .funding, .spending, .coinstats, .blockTree,
    .utxoMeta, .blockBodies, .undoData, .scriptLive, .coins, .poolLedger, .idxMeta, .txDir,
    .scriptDict, .scriptPost, .spendDir, .scriptStats, .filters]

private def readyEvidence (heads : List DurableHeadEvidence) (compacted : Option Nat) : Evidence :=
  { families := allColumns.map fun column => ⟨column, 3, 3, 11, 11⟩
    heads := heads
    compactedHeadDigest := compacted
    expectedHeadDigest := fun xs => xs.foldl (· + ·) 0
    blockFilesCopied := true
    routeVerified := fun _ => true
    scratchRemoved := true
    filesSynced := true
    tempSynced := true
    renamed := true
    directorySynced := true
    reportFlushed := true }

-- RCV-09, RCV-10
theorem durable_head_compaction_guards :
    let valid9 := readyEvidence [⟨7, true, true⟩, ⟨5, true, true⟩] (some 12)
    let dirtyTail := readyEvidence [⟨7, true, false⟩, ⟨5, true, true⟩] (some 12)
    let badDigest := readyEvidence [⟨7, true, true⟩, ⟨5, true, true⟩] (some 99)
    let badFrame := readyEvidence [⟨7, false, true⟩, ⟨5, true, true⟩] (some 12)
    let missingFamily := { valid9 with families := valid9.families.tail }
    let duplicateFamily := { valid9 with families := valid9.families.head?.toList ++ valid9.families }
    run (.convert (.canonical 9) true .disjoint) valid9 7 = .success 1 ∧
      run (.convert (.canonical 9) true .disjoint) missingFamily 7 = .aborted ∧
      run (.convert (.canonical 9) true .disjoint) duplicateFamily 7 = .aborted ∧
      run (.convert (.canonical 9) true .disjoint) dirtyTail 7 = .aborted ∧
      run (.convert (.canonical 9) true .disjoint) badDigest 7 = .aborted ∧
      run (.convert (.canonical 9) true .disjoint) badFrame 7 = .aborted ∧
      run (.convert (.canonical 1) true .disjoint) dirtyTail 7 = .success 1 ∧
      run (.convert (.canonical 1) true .disjoint) badFrame 7 = .aborted ∧
      run (.convert (.canonical 8) true .disjoint) valid9 7 = .refused := by
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

end Storage.Schema
