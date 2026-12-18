import Extracted.storage.BitcoinRsStorage
import Utxo.Compress

open Aeneas Aeneas.Std
open bitcoin_rs_storage.utxo
open bitcoin_rs_storage.utxo.compress

namespace Utxo.Compress

private def represents (a : Nat) (p : U64 × U64) : Prop :=
  0 < p.1.val ∧ p.2.val ≤ 9 ∧ p.1.val * 10 ^ p.2.val = a

private def normal (a : Nat) (p : U64 × U64) : Prop :=
  represents a p ∧ (p.2.val < 9 → p.1.val % 10 ≠ 0)

private theorem normalize (a : U64) (ha : 0 < a.val) :
    compress_amount_loop a 0#u64 ⦃ normal a.val ⦄ := by
  unfold compress_amount_loop
  apply loop.spec_decr_nat (fun p : U64 × U64 => 9 - p.2.val) (represents a.val)
  · rintro ⟨n, e⟩ ⟨hn, he, hval⟩
    dsimp only at hn he hval
    unfold compress_amount_loop.body
    apply WP.spec_bind (core.num.U64.is_multiple_of.spec n 10#u64)
    intro b hb
    change (b = true) = (n.val % 10 = 0) at hb
    split <;> rename_i hd
    · rw [hb] at hd
      split <;> rename_i he'
      · change e.val < 9 at he'
        step as ⟨q, hq⟩
        step as ⟨f, hf⟩
        change q.val = n.val / 10 at hq
        change f.val = e.val + 1 at hf
        refine ⟨⟨?_, ?_, ?_⟩, ?_⟩
        · change 0 < q.val; omega
        · change f.val ≤ 9; omega
        · change q.val * 10 ^ f.val = a.val
          rw [hq, hf, pow_succ, ← hval, mul_comm (10 ^ e.val), ← mul_assoc,
            Nat.div_mul_cancel (Nat.dvd_of_mod_eq_zero hd)]
        · omega
      · change ¬ e.val < 9 at he'
        apply (WP.spec_ok _).mpr
        exact ⟨⟨hn, he, hval⟩, fun h => (he' h).elim⟩
    · rw [hb] at hd
      apply (WP.spec_ok _).mpr
      exact ⟨⟨hn, he, hval⟩, fun _ => hd⟩
  · simp [represents, ha]

def Encodes (a c : Nat) : Prop :=
  dec c = a ∧ ((a = 0 ∧ c = 0) ∨
    ∃ n e, 0 < n ∧ e ≤ 9 ∧ (e < 9 → n % 10 ≠ 0) ∧ n * 10 ^ e = a ∧ c = enc n e)

-- PRJ-11
theorem extracted_compress_amount (a : U64)
    (limit : MAX_COMPRESSIBLE_AMOUNT ⦃ m => m.val = maxMoney ⦄) :
    compress_amount a ⦃ r =>
      if maxMoney < a.val then r = .Err (.AmountOutOfRange a)
      else ∃ c : U64, r = .Ok c ∧ Encodes a.val c.val ⦄ := by
  unfold compress_amount
  apply WP.spec_bind limit
  intro m hm
  split <;> rename_i h
  · change m.val < a.val at h
    rw [hm] at h
    exact (WP.spec_ok _).mpr (by simp [h])
  change ¬ m.val < a.val at h
  rw [hm] at h
  split <;> rename_i hz
  · subst a
    apply (WP.spec_ok _).mpr
    simp [Encodes, dec]
  have ha : 0 < a.val := by scalar_tac
  apply WP.spec_bind (normalize a ha)
  rintro ⟨n, e⟩ ⟨⟨hn, he, hval⟩, hd⟩
  dsimp only at hn he hval hd
  have hs : n.val * 10 ^ e.val ≤ maxMoney := by omega
  have hb : n.val ≤ maxMoney := le_trans (Nat.le_mul_of_pos_right _ (Nat.pow_pos (by decide))) hs
  unfold maxMoney at hb
  have finish (c : Nat) (hc : c = enc n.val e.val) : Encodes a.val c :=
    ⟨by rw [hc, roundtrip n.val e.val hn he hd hs, hval],
      Or.inr ⟨n.val, e.val, hn, he, hd, hval, hc⟩⟩
  simp only [Aeneas.Std.uncurry]
  split <;> rename_i h'
  · change e.val < 9 at h'
    have hlast := hd h'
    step*
    refine ⟨_, rfl, finish _ ?_⟩
    rw [enc, ite_eq_left h']
    omega
  · change ¬ e.val < 9 at h'
    step*
    refine ⟨_, rfl, finish _ ?_⟩
    rw [enc, ite_eq_right h']
    omega

end Utxo.Compress
