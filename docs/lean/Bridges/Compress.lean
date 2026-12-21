import Extracted.storage.BitcoinRsStorage
import Utxo.Compress

open Aeneas Aeneas.Std Aeneas.Std.WP Result ControlFlow
open bitcoin_rs_storage.utxo.compress Utxo.Compress
open bitcoin_rs_storage.bitcoin_rs_consensus.primitives.units

namespace Bridges.Compress

def MoneyLimit : Prop :=
  ∃ a v, Amount.MAX_MONEY = ok a ∧ Amount.to_sat a = ok v ∧ v.val = maxMoney

theorem limit_spec (money : MoneyLimit) :
    spec MAX_COMPRESSIBLE_AMOUNT (fun i => i.val = maxMoney) := by
  obtain ⟨a, v, ha, hv, h⟩ := money
  unfold MAX_COMPRESSIBLE_AMOUNT
  simp only [ha, hv, bind_ok, spec_ok]
  exact h

theorem compress_amount_reject
    (limit : spec MAX_COMPRESSIBLE_AMOUNT (fun m => m.val = maxMoney))
    (a : U64) (h : maxMoney < a.val) :
    spec (compress_amount a) (fun r => r = .Err (.AmountOutOfRange a)) := by
  unfold compress_amount
  apply spec_bind limit
  intro i hi
  rw [ite_eq_left (show a > i from (UScalar.lt_equiv i a).mpr (hi.symm ▸ h))]
  exact (spec_ok _).mpr rfl

theorem compress_amount_zero
    (limit : spec MAX_COMPRESSIBLE_AMOUNT (fun m => m.val = maxMoney)) :
    spec (compress_amount 0#u64) (fun r => r = .Ok 0#u64) := by
  unfold compress_amount
  apply spec_bind limit
  intro i _
  have hle : ¬ 0#u64 > i := fun h => Nat.not_lt_zero _ ((UScalar.lt_equiv _ _).mp h)
  rw [ite_eq_right hle, ite_eq_left rfl]
  exact (spec_ok _).mpr rfl

private theorem stop (m j : U64) (hc : j.val < 9 → m.val % 10 ≠ 0) :
    spec (compress_amount_loop.body m j) (fun r => r = done (m, j)) := by
  unfold compress_amount_loop.body
  apply spec_bind (UScalar.is_multiple_of.spec m 10#u64)
  intro b hb
  change (b = true) = (m.val % 10 = 0) at hb
  simp only [hb]
  by_cases hd : m.val % 10 = 0
  · have last : ¬ j < 9#u64 := fun h => hc ((UScalar.lt_equiv _ _).mp h) hd
    rw [ite_eq_left hd, ite_eq_right last, spec_ok]
  · rw [ite_eq_right hd, spec_ok]

private theorem strip (a : U64) (n e : Nat) (he : e ≤ 9) (hc : e < 9 → n % 10 ≠ 0)
    (ha : a.val = n * 10 ^ e) :
    spec (compress_amount_loop a 0#u64) (fun p => p.1.val = n ∧ p.2.val = e) := by
  unfold compress_amount_loop
  apply loop.spec_decr_nat (fun p => e - p.2.val)
    (fun p => ∃ k : Nat, p.2.val + k = e ∧ p.1.val = n * 10 ^ k)
  · rintro ⟨m, j⟩ ⟨k, hj, hm⟩
    change j.val + k = e at hj
    change m.val = n * 10 ^ k at hm
    cases k with
    | zero =>
      simp only [Nat.pow_zero, Nat.mul_one] at hm
      have hj' : j.val = e := hj
      apply spec_mono (stop m j (by rw [hm, hj']; exact hc))
      rintro _ rfl
      exact ⟨hm, hj'⟩
    | succ k =>
      unfold compress_amount_loop.body
      apply spec_bind (UScalar.is_multiple_of.spec m 10#u64)
      intro b hb
      change (b = true) = (m.val % 10 = 0) at hb
      rw [Nat.pow_succ, ← Nat.mul_assoc] at hm
      have hd : m.val % 10 = 0 := by rw [hm, Nat.mul_mod_left]
      have hjlt : j < 9#u64 := (UScalar.lt_equiv _ _).mpr (show j.val < 9 by omega)
      simp only [hb, ite_eq_left hd, ite_eq_left hjlt]
      apply spec_bind (U64.div_spec m (y := 10#u64) (by decide))
      intro q hq
      change q.val = m.val / 10 at hq
      rw [hm, Nat.mul_div_cancel _ (by decide)] at hq
      apply spec_bind (U64.add_spec (x := j) (y := 1#u64) (by
        rw [U64.max_eq]
        change j.val + 1 ≤ 18446744073709551615
        omega))
      intro j' hj'
      change j'.val = j.val + 1 at hj'
      rw [spec_ok]
      exact ⟨⟨k, show j'.val + k = e by omega, hq⟩, show e - j'.val < e - j.val by omega⟩
  · exact ⟨e, Nat.zero_add e, ha⟩

private theorem finish (x j : U64) (hx : 0 < x.val ∧ x.val ≤ maxMoney) (hj : j.val ≤ 9) :
    spec (do
      let below ← x - 1#u64
      let tens ← below * 10#u64
      let first ← 1#u64 + tens
      let code ← first + j
      ok (.Ok code : core.result.Result U64 bitcoin_rs_storage.utxo.set.UtxoError))
    (fun r => ∃ c : U64, r = .Ok c ∧ c.val = 1 + (x.val - 1) * 10 + j.val) := by
  unfold maxMoney at hx
  apply spec_bind (U64.sub_spec (x := x) (y := 1#u64) hx.1)
  rintro u ⟨hu, _⟩
  change u.val = x.val - 1 at hu
  apply spec_bind (U64.mul_spec (x := u) (y := 10#u64) (by
    rw [U64.max_eq]
    change u.val * 10 ≤ 18446744073709551615
    omega))
  intro v hv
  change v.val = u.val * 10 at hv
  apply spec_bind (U64.add_spec (x := 1#u64) (y := v) (by
    rw [U64.max_eq]
    change 1 + v.val ≤ 18446744073709551615
    omega))
  intro w hw
  change w.val = 1 + v.val at hw
  apply spec_bind (U64.add_spec (x := w) (y := j) (by rw [U64.max_eq]; omega))
  intro c hc
  exact (spec_ok _).mpr ⟨c, rfl, by rw [hc, hw, hv, hu]⟩

private theorem encode_digit (m j : U64) (bound : m.val ≤ maxMoney)
    (digit : m.val % 10 ≠ 0) (small : j.val < 9) :
    spec (do
      let d ← m % 10#u64
      let q ← m / 10#u64
      let t ← q * 9#u64
      let s ← t + d
      let u ← s - 1#u64
      let v ← u * 10#u64
      let w ← 1#u64 + v
      let c ← w + j
      ok (.Ok c : core.result.Result U64 bitcoin_rs_storage.utxo.set.UtxoError))
    (fun r => ∃ c : U64, r = .Ok c ∧ c.val = enc m.val j.val) := by
  unfold maxMoney at bound
  apply spec_bind (U64.rem_spec m (y := 10#u64) (by decide))
  intro d hmod
  change d.val = m.val % 10 at hmod
  apply spec_bind (U64.div_spec m (y := 10#u64) (by decide))
  intro q hdiv
  change q.val = m.val / 10 at hdiv
  apply spec_bind (U64.mul_spec (x := q) (y := 9#u64) (by
    rw [U64.max_eq]
    change q.val * 9 ≤ 18446744073709551615
    omega))
  intro t ht
  change t.val = q.val * 9 at ht
  apply spec_bind (U64.add_spec (x := t) (y := d) (by rw [U64.max_eq]; omega))
  intro s hs
  apply spec_mono (finish s j (by unfold maxMoney; omega) (by omega))
  rintro _ ⟨c, rfl, hcode⟩
  exact ⟨c, rfl, by rw [enc, ite_eq_left small, hcode, hs, ht, hdiv, hmod]⟩

structure Canonical (a : U64) (n e : Nat) : Prop where
  positive : 0 < n
  exponent : e ≤ 9
  digit : e < 9 → n % 10 ≠ 0
  value : a.val = n * 10 ^ e
  bound : a.val ≤ maxMoney

theorem compress_amount_canonical
    (limit : spec MAX_COMPRESSIBLE_AMOUNT (fun m => m.val = maxMoney))
    (a : U64) (n e : Nat) (form : Canonical a n e) :
    spec (compress_amount a) (fun r => ∃ c : U64, r = .Ok c ∧ c.val = enc n e) := by
  obtain ⟨hn, he, hc, ha, bound⟩ := form
  have hp : 0 < 10 ^ e := Nat.pow_pos (by decide)
  have hnmax : n ≤ maxMoney := (Nat.le_mul_of_pos_right n hp).trans (ha ▸ bound)
  have positive : a ≠ 0#u64 := by
    apply UScalar.ne_of_val_ne
    change a.val ≠ 0
    rw [ha]
    exact Nat.ne_of_gt (Nat.mul_pos hn hp)
  unfold compress_amount
  apply spec_bind limit
  intro i hi
  have hle : ¬ a > i := fun h => Nat.not_lt_of_ge bound (hi ▸ (UScalar.lt_equiv i a).mp h)
  rw [ite_eq_right hle, ite_eq_right positive]
  apply spec_bind (strip a n e he hc ha)
  rintro ⟨m, j⟩ ⟨hm, hj⟩
  change m.val = n at hm
  change j.val = e at hj
  change spec (if j < 9#u64 then _ else _) _
  split
  · rename_i h
    have small : j.val < 9 := (UScalar.lt_equiv _ _).mp h
    rw [← hm, ← hj]
    exact encode_digit m j (hm ▸ hnmax) (by rw [hm]; exact hc (hj ▸ small)) small
  · rename_i h
    have last : ¬ e < 9 := fun lt => h ((UScalar.lt_equiv _ _).mpr (hj.symm ▸ lt))
    rw [enc, ite_eq_right last, ← hm]
    exact finish m 9#u64 (by rw [hm]; exact ⟨hn, hnmax⟩) (by decide)

def Encodes (a c : Nat) : Prop :=
  dec c = a ∧ ((a = 0 ∧ c = 0) ∨
    ∃ n e, 0 < n ∧ e ≤ 9 ∧ (e < 9 → n % 10 ≠ 0) ∧ n * 10 ^ e = a ∧ c = enc n e)

-- PRJ-11
theorem compress_amount_spec (a : U64)
    (limit : spec MAX_COMPRESSIBLE_AMOUNT (fun m => m.val = maxMoney)) :
    spec (compress_amount a) (fun r =>
      if maxMoney < a.val then r = .Err (.AmountOutOfRange a)
      else ∃ c : U64, r = .Ok c ∧ Encodes a.val c.val) := by
  by_cases tooLarge : maxMoney < a.val
  · apply spec_mono (compress_amount_reject limit a tooLarge)
    intro r hr
    simpa only [ite_eq_left tooLarge] using hr
  simp only [ite_eq_right tooLarge]
  by_cases zero : a.val = 0
  · have h : a = 0#u64 := UScalar.eq_of_val_eq zero
    subst a
    apply spec_mono (compress_amount_zero limit)
    rintro _ rfl
    exact ⟨0#u64, rfl, rfl, Or.inl ⟨rfl, rfl⟩⟩
  obtain ⟨n, e, hn, he, hc, ha⟩ := decimal_form a.val 9 (Nat.pos_of_ne_zero zero)
  apply spec_mono (compress_amount_canonical limit a n e
    ⟨hn, he, hc, ha, Nat.le_of_not_lt tooLarge⟩)
  rintro _ ⟨c, rfl, hcode⟩
  exact ⟨c, rfl, by rw [hcode, dec_enc n e hn he hc, ← ha],
    Or.inr ⟨n, e, hn, he, hc, ha.symm, hcode⟩⟩

end Bridges.Compress
