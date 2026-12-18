import Extracted.storage.BitcoinRsStorage
import Utxo.Compress
import Bridges.Compress

open Aeneas Aeneas.Std Aeneas.Std.WP bitcoin_rs_storage
open bitcoin_rs_storage.utxo.compress Utxo.Compress
open bitcoin_rs_storage.core.option.Option.Insts.CoreOpsTry_traitTry
open bitcoin_rs_storage.Usize.Insts.CoreConvertTryFromU64TryFromIntError
open Aeneas.Std.core.ops.control_flow.ControlFlow

namespace Bridges.Decompress

private theorem mul_some (x y : U64) (h : x.val * y.val ≤ U64.max) :
    ∃ z, x.checked_mul y = some z ∧ z.val = x.val * y.val := by
  have hs := U64.checked_mul_bv_spec x y
  cases he : x.checked_mul y with
  | none => rw [he] at hs; exact False.elim (Nat.not_lt_of_ge h hs)
  | some z => rw [he] at hs; exact ⟨z, rfl, hs.2.1⟩

private theorem add_some (x y : U64) (h : x.val + y.val ≤ U64.max) :
    ∃ z, x.checked_add y = some z ∧ z.val = x.val + y.val := by
  have hs := U64.checked_add_bv_spec x y
  cases he : x.checked_add y with
  | none => rw [he] at hs; exact False.elim (Nat.not_lt_of_ge h hs)
  | some z => rw [he] at hs; exact ⟨z, rfl, hs.2.1⟩

private theorem power (i : Usize) (hi : i.val < 10) :
    ∃ v : U64, core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice U64)
      (Array.to_slice POW10) i = .ok (some v) ∧ v.val = 10 ^ i.val := by
  have get : core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice U64)
      (Array.to_slice POW10) i = .ok (POW10.val[i.val]?) := by
    simp [core.slice.Slice.get, Array.to_slice]
  rw [get]
  unfold POW10
  rw [Array.make_val]
  generalize i.val = n at *
  have cases10 : n = 0 ∨ n = 1 ∨ n = 2 ∨ n = 3 ∨ n = 4 ∨ n = 5 ∨ n = 6 ∨
      n = 7 ∨ n = 8 ∨ n = 9 := by omega
  rcases cases10 with h|h|h|h|h|h|h|h|h|h <;> subst n <;> exact ⟨_, rfl, rfl⟩

private theorem money_fits : maxMoney ≤ U64.max := by simp [maxMoney, U64.max_eq]

structure PrimitiveLaws : Prop where
  money : Compress.MoneyLimit
  cast : ∀ e : U64, e.val < 10 → ∃ i : Usize, try_from e = .ok (.Ok i) ∧ i.val = e.val
  success : ∀ i : Usize, i.val < 10 → core.result.Result.ok
    (Aeneas.Std.core.result.Result.Ok (E := core.num.error.TryFromIntError) i) = .ok (some i)
  index : ∀ i : Usize, i.val < 10 → branch (some i) = .ok (.Continue i)
  digit : ∀ v : U64, v.val ≤ maxMoney → branch (some v) = .ok (.Continue v)
  keep : ∀ v : U64, 0 < v.val → v.val ≤ maxMoney → core.bool.Bool.then_some true v = .ok (some v)

private theorem within_limit (laws : PrimitiveLaws) (v : U64) (pos : 0 < v.val) (h : v.val ≤ maxMoney) :
    spec (do
      let limit ← MAX_COMPRESSIBLE_AMOUNT
      core.bool.Bool.then_some (v <= limit) v) (fun o => o = some v) := by
  apply spec_bind (Compress.limit_spec laws.money)
  intro i hi
  have le : decide (v ≤ i) = true := decide_eq_true ((UScalar.le_equiv _ _).mpr (hi.symm ▸ h))
  simp only [le, laws.keep v pos h, spec_ok]

private theorem returned {α : Type} {m : Result α} {p : α → Prop} (h : spec m p) :
    ∃ x, m = .ok x ∧ p x := by
  cases m <;> simp_all only [spec_vis, spec_div, spec_ok]
  exact ⟨_, rfl, h⟩

private theorem fields (c : U64) (hc : c ≠ 0#u64) :
    ∃ x e n : U64, c - 1#u64 = Result.ok x ∧ x % 10#u64 = Result.ok e ∧ x / 10#u64 = Result.ok n ∧
      e.val < 10 ∧ dec c.val = (if e.val < 9 then n.val / 9 * 10 + (n.val % 9 + 1)
      else n.val + 1) * 10 ^ e.val := by
  have hn : c.val ≠ 0 := fun he => hc (UScalar.eq_of_val_eq he)
  obtain ⟨x, hx, hx', _⟩ := returned (U64.sub_spec (x := c) (y := 1#u64) (by change 1 ≤ c.val; omega))
  obtain ⟨e, he, he'⟩ := returned (U64.rem_spec x (y := 10#u64) (by decide))
  obtain ⟨n, hn', hn''⟩ := returned (U64.div_spec x (y := 10#u64) (by decide))
  change x.val = c.val - 1 at hx'
  change e.val = x.val % 10 at he'
  change n.val = x.val / 10 at hn''
  refine ⟨x, e, n, hx, he, hn', by omega, ?_⟩
  simp only [dec, ite_eq_right hn, ← hx', ← he', ← hn'']
  split
  · rfl
  · rw [show e.val = 9 by omega]

private theorem digits (n : U64) (h : n.val / 9 * 10 + (n.val % 9 + 1) ≤ maxMoney) :
    ∃ d q t j base : U64, n % 9#u64 = Result.ok d ∧ n / 9#u64 = Result.ok q ∧
      q.checked_mul 10#u64 = some t ∧ t.val ≤ maxMoney ∧ d + 1#u64 = Result.ok j ∧
      t.checked_add j = some base ∧ base.val = n.val / 9 * 10 + (n.val % 9 + 1) := by
  obtain ⟨d, hd, dv⟩ := returned (U64.rem_spec n (y := 9#u64) (by decide))
  obtain ⟨q, hq, qv⟩ := returned (U64.div_spec n (y := 9#u64) (by decide))
  change d.val = n.val % 9 at dv
  change q.val = n.val / 9 at qv
  have fits := h.trans money_fits
  obtain ⟨t, ht, tv⟩ := mul_some q 10#u64 (by change q.val * 10 ≤ U64.max; omega)
  change t.val = q.val * 10 at tv
  obtain ⟨j, hj, jv⟩ := returned (U64.add_spec (x := d) (y := 1#u64) (by change d.val + 1 ≤ U64.max; omega))
  change j.val = d.val + 1 at jv
  obtain ⟨base, hb, bv⟩ := add_some t j (by omega)
  exact ⟨d, q, t, j, base, hd, hq, ht, by omega, hj, hb, by rw [bv, tv, qv, jv, dv]⟩

theorem decompress_amount_spec (laws : PrimitiveLaws) (c : U64)
    (h : dec c.val ≤ maxMoney) :
    spec (decompress_amount c) (fun o => ∃ v : U64, o = some v ∧ v.val = dec c.val) := by
  unfold decompress_amount
  by_cases hc : c = 0#u64
  · subst c
    rw [ite_eq_left rfl, spec_ok]
    exact ⟨_, rfl, rfl⟩
  obtain ⟨x, e, n, hx, he, hn, small, form⟩ := fields c hc
  obtain ⟨i, hcast, hi⟩ := laws.cast e small
  have valid : i.val < 10 := hi.symm ▸ small
  obtain ⟨p, hget, hp⟩ := power i valid
  rw [hi] at hp
  have pbound : p.val ≤ maxMoney := by
    rw [hp]
    exact (Nat.pow_le_pow_right (by decide) (show e.val ≤ 9 by omega)).trans (by unfold maxMoney; decide)
  have bound := (Nat.le_mul_of_pos_right _ (Nat.pow_pos (by decide : 0 < 10) (n := e.val))).trans
    (form ▸ h : (if e.val < 9 then n.val / 9 * 10 + (n.val % 9 + 1) else n.val + 1) * 10 ^ e.val ≤ maxMoney)
  simp only [ite_eq_right hc, hx, he, hn, bind_ok]
  split
  case' isTrue hlt =>
    have lt : e.val < 9 := by simpa using hlt
    rw [ite_eq_left lt] at form bound
    obtain ⟨d, q, t, j, base, hd, hq, ht, tb, hj, hb, bv⟩ := digits n bound
    simp only [hd, hq, lift, ht, laws.digit t tb, hj, hb, bind_ok]
  case' isFalse hge =>
    have ge : ¬ e.val < 9 := by simpa using hge
    rw [ite_eq_right ge] at form bound
    obtain ⟨base, hb, bv⟩ := add_some n 1#u64 (bound.trans money_fits)
    change base.val = n.val + 1 at bv
    simp only [lift, hb, bind_ok]
  all_goals
    have scaled : base.val * p.val = dec c.val := by rw [bv, hp, ← form]
    obtain ⟨v, hv, vv⟩ := mul_some base p (by rw [scaled]; exact h.trans money_fits)
    rw [scaled] at vv
    simp only [laws.digit base (bv.symm ▸ bound), hcast, laws.success i valid, laws.index i valid,
      hget, laws.digit p pbound, hv, laws.digit v (vv.symm ▸ h), bind_ok]
    apply spec_mono (within_limit laws v (by rw [vv, form]; exact Nat.mul_pos (by omega) (Nat.pow_pos (by decide))) (vv.symm ▸ h))
    exact fun o ho => ⟨v, ho, vv⟩

private theorem compress_spec (laws : PrimitiveLaws) (a : U64) (bound : a.val ≤ maxMoney) :
    spec (compress_amount a) fun r => ∃ c : U64, r = .Ok c ∧ dec c.val = a.val := by
  by_cases zero : a.val = 0
  · have h : a = 0#u64 := UScalar.eq_of_val_eq zero
    subst a
    apply spec_mono (Compress.compress_amount_zero laws.money)
    rintro _ rfl
    exact ⟨0#u64, rfl, rfl⟩
  obtain ⟨n, e, hn, he, hc, ha⟩ := decimal_form a.val 9 (Nat.pos_of_ne_zero zero)
  apply spec_mono (Compress.compress_amount_canonical laws.money a n e ⟨hn, he, hc, ha, bound⟩)
  rintro _ ⟨c, rfl, hcode⟩
  exact ⟨c, rfl, by rw [hcode, dec_enc n e hn he hc, ← ha]⟩

theorem roundtrip (laws : PrimitiveLaws) (a : U64) (bound : a.val ≤ maxMoney) :
    spec (compress_amount a) fun r => ∃ c : U64, r = .Ok c ∧
      spec (decompress_amount c) fun o => o = some a := by
  apply spec_mono (compress_spec laws a bound)
  rintro _ ⟨c, rfl, hc⟩
  refine ⟨c, rfl, ?_⟩
  apply spec_mono (decompress_amount_spec laws c (hc.symm ▸ bound))
  rintro _ ⟨v, rfl, hv⟩
  exact congrArg some (UScalar.eq_of_val_eq (hv.trans hc))

end Bridges.Decompress
