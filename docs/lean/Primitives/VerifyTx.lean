namespace Primitives.VerifyTx

def scriptSize (coinbase : Bool) (length : Nat) : Prop :=
  coinbase = false ∨ (2 ≤ length ∧ length ≤ 100)

def mature (coinbase : Bool) (created height : Nat) : Prop :=
  coinbase = false ∨ (created ≤ height ∧ height - created ≥ 100)

def finalAt (lock height cutoff : Nat) (allFinal : Bool) : Prop :=
  lock = 0 ∨ allFinal = true ∨
    (lock < 500000000 ∧ lock < height) ∨ (500000000 ≤ lock ∧ lock < cutoff)

theorem coinbaseLengths (length : Nat) :
    scriptSize true length ↔ ∃ extra : Nat, extra < 99 ∧ length = 2 + extra := by
  simp only [scriptSize, Bool.true_eq_false, false_or]
  constructor
  · intro bounds
    exact ⟨length - 2, by omega, by omega⟩
  · rintro ⟨extra, h, hlen⟩
    omega

theorem firstSpend (created height : Nat) :
    mature true created height ↔ created + 100 ≤ height := by
  simp only [mature, Bool.true_eq_false, false_or]
  omega

theorem heightLock (created height lock cutoff : Nat)
    (positive : 0 < lock) (byHeight : lock < 500000000) :
    mature true created height ∧ finalAt lock height cutoff false ↔
      max (created + 100) (lock + 1) ≤ height := by
  rw [firstSpend]
  simp only [finalAt, Bool.false_eq_true, false_or, Nat.max_le]
  omega

theorem timeLock (created height lock cutoff : Nat) (byTime : 500000000 ≤ lock) :
    mature true created height ∧ finalAt lock height cutoff false ↔
      created + 100 ≤ height ∧ lock + 1 ≤ cutoff := by
  rw [firstSpend]
  simp only [finalAt, Bool.false_eq_true, false_or]
  omega

theorem allFinalStillNeedsMaturity (created height lock cutoff : Nat) :
    mature true created height ∧ finalAt lock height cutoff true ↔
      created + 100 ≤ height := by
  simp [firstSpend, finalAt]

theorem stillFinal {lock height height' cutoff cutoff' : Nat} {allFinal : Bool}
    (heightGrows : height ≤ height') (timeGrows : cutoff ≤ cutoff')
    (h : finalAt lock height cutoff allFinal) : finalAt lock height' cutoff' allFinal := by
  cases allFinal <;> simp [finalAt] at * <;> omega

end Primitives.VerifyTx
