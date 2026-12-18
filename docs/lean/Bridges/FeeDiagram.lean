import Extracted.mempool.BitcoinRsMempool
import Mempool.FeeDiagram

open Aeneas Aeneas.Std

namespace Mempool.FeeDiagram

abbrev RawFee := bitcoin_rs_mempool.fee_diagram.FeeWeight

structure Admissible (x : RawFee) : Prop where
  positive : 0 < x.weight.val
  weight : (x.weight.val : Int) ≤ 2147483647
  lower : I128.min ≤ x.fee.val * 2147483647
  upper : x.fee.val * 2147483647 ≤ I128.max

def ofRaw (x : RawFee) (h : Admissible x) : FeeWeight :=
  ⟨x.fee.val, x.weight.val, by exact_mod_cast h.positive⟩

private theorem product_bounds {x y : RawFee} (hx : Admissible x) (hy : Admissible y) :
    I128.min ≤ x.fee.val * (y.weight.val : Int) ∧ x.fee.val * (y.weight.val : Int) ≤ I128.max := by
  have hw : 0 ≤ (y.weight.val : Int) := Int.natCast_nonneg _
  rcases le_total 0 x.fee.val with h | h
  · exact ⟨le_trans (by rw [I128.min_eq]; decide : I128.min ≤ 0) (mul_nonneg h hw),
      le_trans (mul_le_mul_of_nonneg_left hy.weight h) hx.upper⟩
  · exact ⟨le_trans hx.lower (mul_le_mul_of_nonpos_left hy.weight h),
      le_trans (mul_nonpos_of_nonpos_of_nonneg h hw) (by rw [I128.max_eq]; decide : 0 ≤ I128.max)⟩

def CastSpec : Prop :=
  ∀ w : U32, bitcoin_rs_mempool.I128.Insts.CoreConvertFromU32.from w
    ⦃ z => z.val = (w.val : Int) ⦄

-- POL-05
theorem extracted_rate_cmp (a b : RawFee) (ha : Admissible a) (hb : Admissible b)
    (cast : CastSpec) :
    a.rate_cmp b ⦃ ord => ord = rateCmp (ofRaw a ha) (ofRaw b hb) ⦄ := by
  unfold bitcoin_rs_mempool.fee_diagram.FeeWeight.rate_cmp
  apply WP.spec_bind (cast b.weight)
  intro wb hwb
  have l := product_bounds ha hb
  rw [← hwb] at l
  apply WP.spec_bind (I128.mul_spec (x := a.fee) (y := wb) l.1 l.2)
  intro x hx
  apply WP.spec_bind (cast a.weight)
  intro wa hwa
  have r := product_bounds hb ha
  rw [← hwa] at r
  apply WP.spec_bind (I128.mul_spec (x := b.fee) (y := wa) r.1 r.2)
  intro y hy
  apply (WP.spec_ok _).mpr
  change compare x.val y.val = _
  rw [hx, hy, hwa, hwb]
  rfl

-- POL-05
theorem extracted_rate_cmp_trans (a b c : RawFee)
    (ha : Admissible a) (hb : Admissible b) (hc : Admissible c) (cast : CastSpec)
    (hab : a.rate_cmp b ⦃ x => x ≠ .gt ⦄) (hbc : b.rate_cmp c ⦃ x => x ≠ .gt ⦄) :
    a.rate_cmp c ⦃ x => x ≠ .gt ⦄ := by
  obtain ⟨_, rfl, h₁⟩ := WP.spec_exists (WP.spec_and (extracted_rate_cmp a b ha hb cast) hab)
  obtain ⟨_, rfl, h₂⟩ := WP.spec_exists (WP.spec_and (extracted_rate_cmp b c hb hc cast) hbc)
  apply WP.spec_mono (extracted_rate_cmp a c ha hc cast)
  rintro _ rfl
  exact (rateCmp_total_preorder _ _ _).2.1 h₁ h₂

end Mempool.FeeDiagram
