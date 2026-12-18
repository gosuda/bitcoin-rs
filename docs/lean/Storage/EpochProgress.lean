import Storage.EpochCommit

namespace Storage.EpochCommit

structure Trace where
  atTime : Nat → State
  start : Reachable (atTime 0)
  next : ∀ n, Step (atTime n) (atTime (n + 1)) ∨ atTime (n + 1) = atTime n

def Trace.fair (run : Trace) (source target : Phase) : Prop :=
  (∃ i, ∀ j, i ≤ j → (run.atTime j).phase = source) →
    ∀ i, ∃ j, i ≤ j ∧ (run.atTime j).phase = source ∧ (run.atTime (j + 1)).phase = target

structure Fair (run : Trace) : Prop where
  write : run.fair .synced .written
  flip : run.fair .written .flipped
  publish : run.fair .flipped .idle

private theorem Trace.reachable (run : Trace) (n : Nat) : Reachable (run.atTime n) := by
  induction n with
  | zero => exact run.start
  | succ n ih =>
    rcases run.next n with move | same
    · exact .next ih move
    · rw [same]; exact ih

private theorem leave {run : Trace} {p q : Phase} {n : Nat}
    (fair : run.fair p q) (distinct : q ≠ p) (start : (run.atTime n).phase = p) :
    ∃ j, n ≤ j ∧ (run.atTime j).phase = p ∧ (run.atTime (j + 1)).phase ≠ p := by
  apply Classical.byContradiction
  intro none
  have stay : ∀ j, n ≤ j → (run.atTime j).phase = p := by
    intro j h
    induction h with
    | refl => exact start
    | @step i hi ih => exact Classical.byContradiction fun moved => none ⟨i, hi, ih, moved⟩
  obtain ⟨j, hj, before, after⟩ := fair ⟨n, stay⟩ n
  exact none ⟨j, hj, before, fun h => distinct (after.symm.trans h)⟩

private theorem advance {run : Trace} {p q : Phase} {n : Nat}
    (fair : run.fair p q) (distinct : q ≠ p) (start : (run.atTime n).phase = p)
    (exits : ∀ {s t : State}, Step s t → s.phase = p → t.phase ≠ p →
      t.phase = .idle ∨ t.phase = q) :
    ∃ k, n < k ∧ ((run.atTime k).phase = .idle ∨ (run.atTime k).phase = q) := by
  obtain ⟨j, hj, here, changed⟩ := leave fair distinct start
  have move := (run.next j).resolve_right (fun same => changed (same ▸ here))
  exact ⟨j + 1, Nat.lt_succ_of_le hj, exits move here changed⟩

private theorem eventually_idle {run : Trace} (fair : Fair run) (n : Nat)
    (synced : (run.atTime n).phase = .synced) :
    ∃ k, n < k ∧ (run.atTime k).phase = .idle := by
  obtain ⟨i, hi, idle | written⟩ := advance fair.write (by decide) synced (by
    intro s t move h changed
    cases move <;> simp_all)
  · exact ⟨i, hi, idle⟩
  obtain ⟨j, hj, idle | flipped⟩ := advance fair.flip (by decide) written (by
    intro s t move h changed
    cases move <;> simp_all)
  · exact ⟨j, Nat.lt_trans hi hj, idle⟩
  obtain ⟨k, hk, idle⟩ := advance fair.publish (by decide) flipped (by
    intro s t move h changed
    cases move <;> simp_all)
  exact ⟨k, Nat.lt_trans hi (Nat.lt_trans hj hk), idle.elim id id⟩

-- CMT-03, SYNC-05
theorem conditional_progress {run : Trace} (fair : Fair run) (n : Nat)
    (synced : (run.atTime n).phase = .synced) :
    ∃ k, n < k ∧ (run.atTime k).phase = .idle ∧
      (run.atTime k).published = (run.atTime k).head ∧
      (run.atTime k).publicRead = some (run.atTime k).head := by
  obtain ⟨k, later, idle⟩ := eventually_idle fair n synced
  have reachable := run.reachable k
  have visible := (reachable_safe reachable).visible (by rw [idle]; trivial)
  exact ⟨k, later, idle, visible.symm,
    by rw [State.publicRead, ite_eq_left idle, committed_matches_head reachable]⟩

-- CMT-03, SYNC-05
theorem stalled_writer : ∃ run : Trace, (run.atTime 0).phase = .synced ∧
    (∀ n, (run.atTime n).publicRead = none) ∧ ¬run.fair .synced .written ∧
    run.fair .written .flipped ∧ run.fair .flipped .idle := by
  have pending := Reachable.next .start (.change (.inl rfl) (some 1))
  have synced := Reachable.next pending (.sync rfl)
  refine ⟨⟨fun _ => _, synced, fun _ => .inr rfl⟩, rfl, fun _ => rfl, ?_, ?_, ?_⟩
  · intro fair
    obtain ⟨_, _, _, bad⟩ := fair ⟨0, fun _ _ => rfl⟩ 0
    contradiction
  all_goals
    rintro ⟨i, always⟩
    have bad := always i (Nat.le_refl i)
    contradiction

-- CMT-03, SYNC-05
theorem crash_before_write (v : Nat) : ∃ run : Trace, Fair run ∧
    (run.atTime 0).phase = .synced ∧ (run.atTime 0).tip = some v ∧
    (run.atTime 1).publicRead = some none := by
  have pending := Reachable.next .start (.change (.inl rfl) (some v))
  have synced := Reachable.next pending (.sync rfl)
  let before : State := ⟨.synced, some v, none, none, none, .dirty (some v), .idle⟩
  let path : Nat → State
    | 0 => before
    | _ + 1 => initial
  have next : ∀ n, Step (path n) (path (n + 1)) ∨ path (n + 1) = path n := by
    intro n
    cases n with
    | zero => exact .inl Step.crash
    | succ => exact .inr rfl
  refine ⟨⟨path, synced, next⟩, ?_, rfl, rfl, rfl⟩
  constructor
  all_goals
    rintro ⟨i, always⟩
    have bad := always (i + 1) (Nat.le_succ i)
    contradiction

end Storage.EpochCommit
