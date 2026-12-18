/-
Safety invariants of the NodeBudget accounting model.
Rust reference model: crates/node/src/budget_model.rs (all eight owners).
Rust implementation: crates/node/src/budget.rs.

Anchors: Tony Hoare, John Carmack, Dieter Rams.

Models single-budget accounting across all retained allocation owners,
reservation before allocation, foreground capacity reservation, ingress
refusal under exhaustion without consensus invalidation, release on completion,
and the MDBX zero-cache reporting exception.

Design model only: specifies the state machine and invariant safety.
Not an implementation refinement proof or physical durability proof.
-/

namespace NodeBudget

def totalBudget : Nat := 8
def foregroundReserve : Nat := 1
def stagedBudget : Nat := 8
def receiveCap : Nat := min 1 (stagedBudget / 8)
def imageCap : Nat := stagedBudget - receiveCap
def imageForegroundReserve : Nat := min foregroundReserve (imageCap - receiveCap)
def imageIngressCap : Nat := imageCap - imageForegroundReserve

structure State where
  coinCache : Nat
  engineCache : Nat
  factsQueue : Nat
  indexBuilder : Nat
  stagedImages : Nat
  queryViews : Nat
  peerOutbound : Nat
  peerReceive : Nat
  reservedCoinCache : Nat
  reservedEngineCache : Nat
  reservedFactsQueue : Nat
  reservedIndexBuilder : Nat
  reservedStagedImages : Nat
  reservedQueryViews : Nat
  reservedPeerOutbound : Nat
  reservedPeerReceive : Nat
  ingressRefused : Bool
  consensusInvalid : Bool
  isMdbx : Bool
deriving DecidableEq

def totalCharges (s : State) : Nat :=
  s.coinCache + s.engineCache + s.factsQueue + s.indexBuilder + s.stagedImages + s.queryViews +
  s.peerOutbound + s.peerReceive

def totalReserved (s : State) : Nat :=
  s.reservedCoinCache + s.reservedEngineCache + s.reservedFactsQueue +
  s.reservedIndexBuilder + s.reservedStagedImages + s.reservedQueryViews +
  s.reservedPeerOutbound + s.reservedPeerReceive

def totalCommitted (s : State) : Nat :=
  totalCharges s + totalReserved s

def receiveCommitted (s : State) : Nat :=
  s.peerReceive + s.reservedPeerReceive

def nonReceiveCommitted (s : State) : Nat :=
  s.coinCache + s.engineCache + s.factsQueue + s.indexBuilder + s.stagedImages + s.queryViews +
  s.peerOutbound + s.reservedCoinCache + s.reservedEngineCache + s.reservedFactsQueue +
  s.reservedIndexBuilder + s.reservedStagedImages + s.reservedQueryViews + s.reservedPeerOutbound

def backgroundCommitted (s : State) : Nat :=
  s.factsQueue + s.indexBuilder + s.queryViews +
  s.reservedFactsQueue + s.reservedIndexBuilder + s.reservedQueryViews

private abbrev backgroundFits (s : State) (amt : Nat) : Prop :=
  backgroundCommitted s + amt ≤ totalBudget - foregroundReserve ∧
  nonReceiveCommitted s + amt ≤ totalBudget - receiveCap

def init (isMdbx : Bool) : State :=
  { coinCache := 0,
    engineCache := 0,
    factsQueue := 0,
    indexBuilder := 0,
    stagedImages := 0,
    queryViews := 0,
    peerOutbound := 0,
    peerReceive := 0,
    reservedCoinCache := 0,
    reservedEngineCache := 0,
    reservedFactsQueue := 0,
    reservedIndexBuilder := 0,
    reservedStagedImages := 0,
    reservedQueryViews := 0,
    reservedPeerOutbound := 0,
    reservedPeerReceive := 0,
    ingressRefused := false,
    consensusInvalid := false,
    isMdbx := isMdbx }

inductive Action
  | reserveIngress (amt : Nat)
  | refuseIngress (amt : Nat)
  | allocateIngress (amt : Nat)
  | applyBlock (amt : Nat)
  | reserveStagedExecution (amt : Nat)
  | allocateStagedExecution (amt : Nat)
  | releaseStagedExecution (amt : Nat)
  | reserveFactsQueue (amt : Nat)
  | allocateFactsQueue (amt : Nat)
  | releaseFactsQueue (amt : Nat)
  | reserveIndexBuilder (amt : Nat)
  | allocateIndexBuilder (amt : Nat)
  | releaseIndexBuilder (amt : Nat)
  | reserveQueryViews (amt : Nat)
  | allocateQueryViews (amt : Nat)
  | releaseQueryViews (amt : Nat)
  | reserveCoinCache (amt : Nat)
  | allocateCoinCache (amt : Nat)
  | releaseCoinCache (amt : Nat)
  | growEngineCache (amt : Nat)
  | shrinkEngineCache (amt : Nat)
  | reservePeerOutbound (amt : Nat)
  | allocatePeerOutbound (amt : Nat)
  | releasePeerOutbound (amt : Nat)
  | reservePeerReceive (amt : Nat)
  | allocatePeerReceive (amt : Nat)
  | releasePeerReceive (amt : Nat)
  | stutter

def step (s : State) : Action → State
  | .reserveIngress amt =>
    if totalCommitted s + amt ≤ totalBudget ∧
       nonReceiveCommitted s + amt ≤ totalBudget - receiveCap ∧
       s.stagedImages + s.reservedStagedImages + amt ≤ imageIngressCap then
      { s with reservedStagedImages := s.reservedStagedImages + amt }
    else s
  | .reserveStagedExecution amt =>
    if totalCommitted s + amt ≤ totalBudget ∧
       nonReceiveCommitted s + amt ≤ totalBudget - receiveCap ∧
       s.stagedImages + s.reservedStagedImages + amt ≤ imageCap then
      { s with reservedStagedImages := s.reservedStagedImages + amt }
    else s
  | .refuseIngress amt =>
    if totalBudget < totalCommitted s + amt ∨
       totalBudget - receiveCap < nonReceiveCommitted s + amt ∨
       imageIngressCap < s.stagedImages + s.reservedStagedImages + amt then
      { s with ingressRefused := true }
    else s
  | .allocateIngress amt | .allocateStagedExecution amt =>
    if amt ≤ s.reservedStagedImages then
      { s with reservedStagedImages := s.reservedStagedImages - amt,
               stagedImages := s.stagedImages + amt }
    else s
  | .applyBlock amt | .releaseStagedExecution amt =>
    if amt ≤ s.stagedImages then
      { s with stagedImages := s.stagedImages - amt }
    else s
  | .reserveFactsQueue amt =>
    if backgroundFits s amt then
      { s with reservedFactsQueue := s.reservedFactsQueue + amt }
    else s
  | .allocateFactsQueue amt =>
    if amt ≤ s.reservedFactsQueue then
      { s with reservedFactsQueue := s.reservedFactsQueue - amt,
               factsQueue := s.factsQueue + amt }
    else s
  | .releaseFactsQueue amt =>
    if amt ≤ s.factsQueue then
      { s with factsQueue := s.factsQueue - amt }
    else s
  | .reserveIndexBuilder amt =>
    if backgroundFits s amt then
      { s with reservedIndexBuilder := s.reservedIndexBuilder + amt }
    else s
  | .allocateIndexBuilder amt =>
    if amt ≤ s.reservedIndexBuilder then
      { s with reservedIndexBuilder := s.reservedIndexBuilder - amt,
               indexBuilder := s.indexBuilder + amt }
    else s
  | .releaseIndexBuilder amt =>
    if amt ≤ s.indexBuilder then
      { s with indexBuilder := s.indexBuilder - amt }
    else s
  | .reserveQueryViews amt =>
    if backgroundFits s amt then
      { s with reservedQueryViews := s.reservedQueryViews + amt }
    else s
  | .allocateQueryViews amt =>
    if amt ≤ s.reservedQueryViews then
      { s with reservedQueryViews := s.reservedQueryViews - amt,
               queryViews := s.queryViews + amt }
    else s
  | .releaseQueryViews amt =>
    if amt ≤ s.queryViews then
      { s with queryViews := s.queryViews - amt }
    else s
  | .reserveCoinCache amt =>
    if totalCommitted s + amt ≤ totalBudget ∧
       nonReceiveCommitted s + amt ≤ totalBudget - receiveCap then
      { s with reservedCoinCache := s.reservedCoinCache + amt }
    else s
  | .allocateCoinCache amt =>
    if amt ≤ s.reservedCoinCache then
      { s with reservedCoinCache := s.reservedCoinCache - amt,
               coinCache := s.coinCache + amt }
    else s
  | .releaseCoinCache amt =>
    if amt ≤ s.coinCache then
      { s with coinCache := s.coinCache - amt }
    else s
  | .growEngineCache amt =>
    if ¬s.isMdbx ∧ totalCommitted s + amt ≤ totalBudget ∧
       nonReceiveCommitted s + amt ≤ totalBudget - receiveCap then
      { s with engineCache := s.engineCache + amt }
    else s
  | .shrinkEngineCache amt =>
    if ¬s.isMdbx ∧ amt ≤ s.engineCache then
      { s with engineCache := s.engineCache - amt }
    else s
  | .reservePeerOutbound amt =>
    if totalCommitted s + amt ≤ totalBudget ∧
       nonReceiveCommitted s + amt ≤ totalBudget - receiveCap then
      { s with reservedPeerOutbound := s.reservedPeerOutbound + amt }
    else s
  | .allocatePeerOutbound amt =>
    if amt ≤ s.reservedPeerOutbound then
      { s with reservedPeerOutbound := s.reservedPeerOutbound - amt,
               peerOutbound := s.peerOutbound + amt }
    else s
  | .releasePeerOutbound amt =>
    if amt ≤ s.peerOutbound then
      { s with peerOutbound := s.peerOutbound - amt }
    else s
  | .reservePeerReceive amt =>
    if totalCommitted s + amt ≤ totalBudget ∧ receiveCommitted s + amt ≤ receiveCap then
      { s with reservedPeerReceive := s.reservedPeerReceive + amt }
    else s
  | .allocatePeerReceive amt =>
    if amt ≤ s.reservedPeerReceive then
      { s with reservedPeerReceive := s.reservedPeerReceive - amt,
               peerReceive := s.peerReceive + amt }
    else s
  | .releasePeerReceive amt =>
    if amt ≤ s.peerReceive then
      { s with peerReceive := s.peerReceive - amt }
    else s
  | .stutter => s

def safety (s : State) : Prop :=
  totalCommitted s ≤ totalBudget
  ∧ backgroundCommitted s ≤ totalBudget - foregroundReserve
  ∧ ¬s.consensusInvalid
  ∧ (s.isMdbx → s.engineCache = 0 ∧ s.reservedEngineCache = 0)
  ∧ receiveCommitted s ≤ receiveCap
  ∧ nonReceiveCommitted s ≤ totalBudget - receiveCap
  ∧ s.stagedImages + s.reservedStagedImages ≤ imageCap

-- BUD-01, BUD-02, BUD-03, BUD-05, BUD-06, BUD-07
theorem safety_init (isMdbx : Bool) : safety (init isMdbx) := by
  unfold safety init totalCommitted totalCharges totalReserved backgroundCommitted receiveCommitted nonReceiveCommitted totalBudget foregroundReserve receiveCap stagedBudget imageCap
  cases isMdbx <;> decide

-- BUD-01, BUD-02, BUD-03, BUD-05, BUD-06, BUD-07
theorem safety_inductive (s : State) (a : Action) (h : safety s) :
    safety (step s a) := by
  rcases h with ⟨hTot, hBg, hInv, hMdbx, hReceive, hNonReceive, hImage⟩
  cases a
  all_goals
    dsimp only [step]
    try split
  all_goals
    dsimp [safety, totalCommitted, totalCharges, totalReserved, backgroundFits, backgroundCommitted, receiveCommitted, nonReceiveCommitted, totalBudget, foregroundReserve, receiveCap, stagedBudget, imageCap, imageForegroundReserve, imageIngressCap] at *
    refine ⟨by omega, by omega, hInv, ?_, by omega, by omega, by omega⟩
  all_goals
    first
      | exact hMdbx
      | (intro h1; exfalso; rename_i he; exact he.1 h1)

-- BUD-01, BUD-02, BUD-03, BUD-05, BUD-06, BUD-07
theorem safety_after_actions (actions : List Action) (s : State) (h : safety s) :
    safety (actions.foldl step s) := by
  induction actions generalizing s with
  | nil => exact h
  | cons a rest ih => exact ih (step s a) (safety_inductive s a h)

-- BUD-05
theorem staged_execution_restores_accounting (s : State) (amt : Nat)
    (room : nonReceiveCommitted s + amt ≤ totalBudget - receiveCap)
    (images : s.stagedImages + s.reservedStagedImages + amt ≤ imageCap)
    (safe : safety s) :
    let reserved := step s (.reserveStagedExecution amt)
    let allocated := step reserved (.allocateStagedExecution amt)
    reserved.reservedStagedImages = s.reservedStagedImages + amt ∧
    allocated.stagedImages = s.stagedImages + amt ∧
    allocated.reservedStagedImages = s.reservedStagedImages ∧
    step allocated (.releaseStagedExecution amt) = s := by
  have receive := safe.2.2.2.2.1
  have total : totalCommitted s + amt ≤ totalBudget := by
    dsimp [totalCommitted, totalCharges, totalReserved, nonReceiveCommitted, receiveCommitted,
      totalBudget, receiveCap, stagedBudget] at *
    omega
  simp [step, total, room, images, Nat.le_add_left]

-- BUD-05
theorem background_capacity_is_independent_of_receive (s : State) (amt : Nat)
    (room : nonReceiveCommitted s + amt ≤ totalBudget - receiveCap) :
    step s (.reserveFactsQueue amt) = { s with reservedFactsQueue := s.reservedFactsQueue + amt } ∧
    step s (.reserveIndexBuilder amt) = { s with reservedIndexBuilder := s.reservedIndexBuilder + amt } ∧
    step s (.reserveQueryViews amt) = { s with reservedQueryViews := s.reservedQueryViews + amt } := by
  have fits : backgroundFits s amt := by
    refine ⟨?_, room⟩
    dsimp [backgroundCommitted, nonReceiveCommitted, totalBudget, foregroundReserve, receiveCap, stagedBudget] at *
    omega
  simp only [step, ite_eq_left fits, and_self]

-- BUD-05
theorem staged_execution_uses_foreground_reserve (isMdbx : Bool) :
    let start := init isMdbx
    let reserved := step start (.reserveStagedExecution imageCap)
    let allocated := step reserved (.allocateStagedExecution imageCap)
    (step start (.reserveIngress imageCap)).reservedStagedImages = 0 ∧
    reserved.reservedStagedImages = imageCap ∧
    allocated.reservedStagedImages = 0 ∧
    allocated.stagedImages = imageCap ∧
    (step allocated (.releaseStagedExecution imageCap)).stagedImages = 0 := by
  cases isMdbx <;> decide

-- BUD-03
theorem refusal_preserves_consensus_validity (s : State) (h : safety s) :
    s.ingressRefused → ¬s.consensusInvalid := by
  intro _
  exact h.2.2.1

theorem execution_uses_foreground_reserve (mdbx : Bool) :
    let s := step (init mdbx) (.reserveIngress imageIngressCap)
    let reserved := step s (.reserveStagedExecution imageForegroundReserve)
    let allocated := step reserved (.allocateStagedExecution imageForegroundReserve)
    step s (.reserveIngress imageForegroundReserve) = s ∧
    reserved.reservedStagedImages = imageCap ∧
    allocated.stagedImages = imageForegroundReserve ∧
    step allocated (.releaseStagedExecution imageForegroundReserve) = s := by
  cases mdbx <;> decide

end NodeBudget
