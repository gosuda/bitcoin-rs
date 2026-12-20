import Extracted.mempool.BitcoinRsMempool
import Mempool.FeeDiagram

namespace Bridges.Rate

open Aeneas Aeneas.Std Result WP
open bitcoin_rs_mempool.fee_diagram
open Mempool.FeeDiagram (cross rateCmp rateCmp_lt_iff rateCmp_eq_iff rateCmp_gt_iff)

def model (a : FeeWeight) (ha : 0 < a.weight.val) : Mempool.FeeDiagram.FeeWeight :=
  ⟨a.fee.val, a.weight.val, by omega⟩

def fits (a b : FeeWeight) : Prop :=
  I128.min ≤ a.fee.val * (b.weight.val : Int) ∧ a.fee.val * (b.weight.val : Int) ≤ I128.max

structure Valid (a : FeeWeight) : Prop where
  positive : 0 < a.weight.val
  weight : (a.weight.val : Int) ≤ I32.max
  low : I128.min ≤ a.fee.val * I32.max
  high : a.fee.val * I32.max ≤ I128.max

private theorem Valid.fits {a b : FeeWeight} (ha : Valid a) (hb : Valid b) : fits a b := by
  have weight := Int.natCast_nonneg b.weight.val
  rcases le_total 0 a.fee.val with pos | neg
  · exact ⟨Int.le_trans (by rw [I128.min_eq]; decide) (Int.mul_nonneg pos weight),
      Int.le_trans (Int.mul_le_mul_of_nonneg_left hb.weight pos) ha.high⟩
  · exact ⟨Int.le_trans ha.low (Int.mul_le_mul_of_nonpos_left neg hb.weight),
      Int.le_trans (Int.mul_nonpos_of_nonpos_of_nonneg neg weight)
        (by rw [I128.max_eq]; decide)⟩

def Widen : Prop :=
  ∀ w : U32, spec (bitcoin_rs_mempool.I128.Insts.CoreConvertFromU32.from w)
    (fun n => n.val = w.val)

private theorem model_order (a b : Mempool.FeeDiagram.FeeWeight) :
    compare (cross a b) (cross b a) = rateCmp a b := by
  cases h : rateCmp a b with
  | lt => exact compare_lt_iff_lt.mpr (rateCmp_lt_iff.mp h)
  | eq => exact compare_eq_iff_eq.mpr (rateCmp_eq_iff.mp h)
  | gt => exact compare_gt_iff_gt.mpr (rateCmp_gt_iff.mp h)

private theorem product {a b : FeeWeight} {w : I128} (size : fits a b)
    (hw : w.val = b.weight.val) :
    spec (a.fee * w) (fun x => x.val = a.fee.val * (b.weight.val : Int)) := by
  rw [← hw]
  exact I128.mul_spec (by rw [hw]; exact size.1) (by rw [hw]; exact size.2)

-- POL-05
theorem rate_cmp (a b : FeeWeight) (ha : 0 < a.weight.val) (hb : 0 < b.weight.val)
    (size : fits a b ∧ fits b a)
    (widen : Widen) :
    spec (a.rate_cmp b) (fun order => order = rateCmp (model a ha) (model b hb)) := by
  unfold FeeWeight.rate_cmp
  apply spec_bind (widen b.weight)
  intro wb hwb
  apply spec_bind (product size.1 hwb)
  intro left hl
  apply spec_bind (widen a.weight)
  intro wa hwa
  apply spec_bind (product size.2 hwa)
  intro right hr
  rw [spec_ok]
  change compare left.val right.val = _
  rw [hl, hr]
  exact model_order (model a ha) (model b hb)

-- POL-05
theorem compare_valid {a b : FeeWeight} (ha : Valid a) (hb : Valid b) (widen : Widen) :
    spec (a.rate_cmp b) (fun order => order = rateCmp (model a ha.positive) (model b hb.positive)) :=
  rate_cmp a b ha.positive hb.positive ⟨ha.fits hb, hb.fits ha⟩ widen

-- POL-05
theorem transitive {a b c : FeeWeight} (ha : Valid a) (hb : Valid b) (hc : Valid c)
    (widen : Widen) :
    spec (a.rate_cmp b) fun ab =>
      spec (b.rate_cmp c) fun bc =>
        spec (a.rate_cmp c) fun ac =>
          ab ≠ Ordering.gt → bc ≠ Ordering.gt → ac ≠ Ordering.gt := by
  apply spec_mono (compare_valid ha hb widen)
  rintro _ rfl
  apply spec_mono (compare_valid hb hc widen)
  rintro _ rfl
  apply spec_mono (compare_valid ha hc widen)
  rintro _ rfl
  exact (Mempool.FeeDiagram.rateCmp_total_preorder _ _ _).2.1

end Bridges.Rate
