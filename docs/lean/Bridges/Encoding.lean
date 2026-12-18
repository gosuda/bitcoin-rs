import Extracted.consensus.BitcoinRsConsensus
import Primitives.Varint

open Aeneas Aeneas.Std Aeneas.Std.WP Result
open Primitives.Varint

namespace Bridges.Encoding

private theorem bytes_eq (n w : Nat) (x : BitVec w) (hw : w = 8 * n) :
    x.toLEBytes.map (fun b => UInt8.ofNat b.toNat) = leBytes n x.toNat := by
  induction n generalizing w with
  | zero =>
    subst w
    simp [BitVec.toLEBytes, leBytes]
  | succ n ih =>
    have hw' : w = 8 * n + 8 := hw
    have hdiv : x.toNat / 2 ^ 8 < 2 ^ (w - 8) := by
      rw [Nat.div_lt_iff_lt_mul (by decide), ← Nat.pow_add, Nat.sub_add_cancel (by omega)]
      exact x.isLt
    rw [BitVec.toLEBytes, ite_eq_left (by omega), List.map_cons, leBytes,
      ih _ _ (by omega), BitVec.toNat_setWidth, BitVec.toNat_setWidth,
      BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hdiv]
    rfl

def byte (b : Std.U8) := UInt8.ofNat b.val

private theorem payload_eq (v : Std.U64) :
    (core.num.U64.to_le_bytes v).val.map byte = leBytes 8 v.val := by
  rw [core.num.U64.to_le_bytes, Std.Array.from_val, List.map_map]
  exact bytes_eq 8 64 v.bv rfl

def selected (out : Std.Array Std.U8 9#usize) (n : Nat) : List UInt8 :=
  (out.val.map byte).take n

private theorem readByte (v : Std.U64) (i : Std.Usize) (hi : i.val < 8) :
    spec ((core.num.U64.to_le_bytes v).index_usize i)
      (fun x => byte x = (leBytes 8 v.val)[i.val]!) := by
  have h : i.val < (core.num.U64.to_le_bytes v).val.length := by
    rw [Std.Array.property]
    exact hi
  apply spec_mono (Std.Array.index_usize_spec _ _ h)
  intro x hx
  rw [hx, ← payload_eq, List.getElem!_eq_getElem?_getD, List.getElem?_map,
    List.getElem?_eq_getElem h]
  rfl

private theorem writeByte (out : Std.Array Std.U8 9#usize) (j : Std.Usize)
    (x : Std.U8) (hj : j.val < 9) :
    spec (out.update j x) (fun buf =>
      selected buf (j.val + 1) = selected out j.val ++ [byte x]) := by
  apply spec_mono (Std.Array.update_spec _ _ _ (by rw [Std.Array.length, Std.Array.property]; exact hj))
  intro buf hbuf
  rw [hbuf, selected, selected, Std.Array.set, Std.Array.from_val, List.map_set,
    List.take_succ_eq_append_getElem (by
      rw [List.length_set, List.length_map, Std.Array.property]
      exact hj), List.getElem_set_self, List.take_set,
    List.set_eq_of_length_le (by rw [List.length_take]; exact Nat.min_le_left _ _)]

private theorem copyByte {α : Type} {v : Std.U64} {out : Std.Array Std.U8 9#usize}
    {i j : Std.Usize} {k : Std.Array Std.U8 9#usize → Result α} {p : α → Prop}
    {written : List UInt8} (hi : i.val < 8) (hj : j.val < 9)
    (hprefix : selected out j.val = written)
    (next : ∀ buf, selected buf (j.val + 1) =
        written ++ [(leBytes 8 v.val)[i.val]!] → spec (k buf) p) :
    spec (Std.bind ((core.num.U64.to_le_bytes v).index_usize i)
      (fun x => Std.bind (out.update j x) k)) p := by
  apply spec_bind (readByte v i hi)
  intro x hx
  apply spec_bind (writeByte out j x hj)
  intro buf hb
  exact next buf (by rw [hb, hx, hprefix])

theorem encode_into_spec (v : Std.U64) (out : Std.Array Std.U8 9#usize) :
    spec (bitcoin_rs_consensus.primitives.varint.encode_into v out) (fun result =>
      result.1.val = (encode v.val).length ∧ selected result.2 result.1.val = encode v.val) := by
  unfold bitcoin_rs_consensus.primitives.varint.encode_into encode
  unfold Std.lift
  apply spec_bind (Pₘ := fun x => x = core.num.U64.to_le_bytes v) ((spec_ok _).mpr rfl)
  rintro _ rfl
  by_cases h1 : v ≤ 252#u64
  · have hv : v.val ≤ 252 := h1
    rw [ite_eq_left h1, ite_eq_left hv]
    refine copyByte (by decide) (by decide) rfl ?_
    intro buf hb
    rw [spec_ok]
    refine ⟨rfl, ?_⟩
    erw [hb]
    change [UInt8.ofNat (v.val % 256)] = [UInt8.ofNat v.val]
    rw [Nat.mod_eq_of_lt (by omega)]
  rw [ite_eq_right h1, ite_eq_right (show ¬v.val ≤ 252 from h1)]
  by_cases h2 : v ≤ 65535#u64
  case' pos => rw [ite_eq_left h2, ite_eq_left (show v.val ≤ 65535 from h2)]
  case' neg =>
    rw [ite_eq_right h2, ite_eq_right (show ¬v.val ≤ 65535 from h2)]
    by_cases h3 : v ≤ 4294967295#u64
    case' pos => rw [ite_eq_left h3, ite_eq_left (show v.val ≤ 4294967295 from h3)]
    case' neg => rw [ite_eq_right h3, ite_eq_right (show ¬v.val ≤ 4294967295 from h3)]
  all_goals
    refine spec_bind (writeByte _ _ _ (by decide)) ?_
    intro _ hprefix
    repeat
      refine copyByte (by decide) (by decide) hprefix ?_
      intro _ hprefix
    rw [spec_ok]
    exact ⟨rfl, hprefix⟩

theorem selected_bytes_decode (v : Std.U64) (out : Std.Array Std.U8 9#usize) :
    spec (bitcoin_rs_consensus.primitives.varint.encode_into v out) fun result =>
      decode (selected result.2 result.1.val) = some (v.val, result.1.val) := by
  apply spec_mono (encode_into_spec v out)
  rintro result ⟨hlen, hbytes⟩
  rw [hbytes, hlen]
  exact decode_encode v.val v.hmax

end Bridges.Encoding
