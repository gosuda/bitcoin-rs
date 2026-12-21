import Extracted.consensus.BitcoinRsConsensus
import Primitives.Varint

open Aeneas Aeneas.Std
open bitcoin_rs_consensus.primitives.varint (encode_into)
open Primitives.Varint

namespace Bridges.Encoding

private theorem leBytes_eq (k w : Nat) (x : BitVec w) (h : w = 8 * k) :
    x.toLEBytes.map (fun b => UInt8.ofNat b.toNat) = leBytes k x.toNat := by
  induction k generalizing w with
  | zero => simp [h, BitVec.toLEBytes, leBytes]
  | succ k ih =>
    have hw : 0 < w := by omega
    rw [BitVec.toLEBytes, ite_eq_left hw, List.map_cons, ih _ _ (by omega)]
    simp only [leBytes, BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
    rw [Nat.mod_eq_of_lt (show x.toNat / 2 ^ 8 < 2 ^ (w - 8) by
      rw [Nat.div_lt_iff_lt_mul (by decide), ← pow_add, Nat.sub_add_cancel (by omega : 8 ≤ w)]
      exact x.isLt)]
    rfl

abbrev Buffer := Aeneas.Std.Array U8 9#usize

def byte (b : Std.U8) := UInt8.ofNat b.val

def asBytes (b : Buffer) : Bytes := b.val.map (fun v => UInt8.ofNat v.val)

def selected (out : Buffer) (n : Nat) : List UInt8 :=
  (out.val.map byte).take n

private theorem byte_at (x : U64) (v : Aeneas.Std.Array U8 8#usize)
    (hv : v.val = List.map (@UScalar.mk .U8) x.bv.toLEBytes)
    (i : Nat) (hi : i < v.val.length) :
    UInt8.ofNat (v.val[i]).val = (leBytes 8 x.val)[i]'(by
      rw [Aeneas.Std.Array.length_eq] at hi
      rw [leBytes_length]
      exact hi) := by
  have h : v.val.map (fun b => UInt8.ofNat b.val) = leBytes 8 x.val := by
    rw [hv, List.map_map]
    exact leBytes_eq 8 _ x.bv rfl
  simp only [← h, List.getElem_map]

private theorem unpack (xs : List UInt8) (h : xs.length = 9) :
    ∃ a b c d e f g i j, xs = [a,b,c,d,e,f,g,i,j] := by
  simp only [List.length_eq_succ_iff, List.length_eq_zero_iff] at h
  rcases h with ⟨a, _, rfl, b, _, rfl, c, _, rfl, d, _, rfl, e, _, rfl,
    f, _, rfl, g, _, rfl, i, _, rfl, j, _, rfl, rfl⟩
  exact ⟨_, _, _, _, _, _, _, _, _, rfl⟩

-- P2P-01
theorem encode_into_spec (value : U64) (out : Buffer) :
    encode_into value out ⦃ p =>
      p.1.val = (encode value.val).length ∧
      asBytes p.2 = encode value.val ++ (asBytes out).drop p.1.val ⦄ := by
  obtain ⟨a,b,c,d,e,f,g,i,j,ho⟩ := unpack (asBytes out) (by simp [asBytes])
  unfold asBytes at ho
  unfold encode_into
  step
  split <;> rename_i h
  · step*
    change value.val ≤ 252 at h
    subst_vars
    simp [asBytes, encode, h, Aeneas.Std.Array.set_val_eq, byte_at value payload payload_post,
      leBytes, Nat.mod_eq_of_lt (show value.val < 256 by omega), ho]
  change ¬ value.val ≤ 252 at h
  split <;> rename_i h'
  · step*
    change value.val ≤ 65535 at h'
    subst_vars
    simp [asBytes, encode, h, h', Aeneas.Std.Array.set_val_eq, byte_at value payload payload_post,
      leBytes, ho]
  change ¬ value.val ≤ 65535 at h'
  split <;> rename_i h''
  · step*
    change value.val ≤ 4294967295 at h''
    subst_vars
    simp [asBytes, encode, h, h', h'', Aeneas.Std.Array.set_val_eq, byte_at value payload payload_post,
      leBytes, ho]
  · step*
    change ¬ value.val ≤ 4294967295 at h''
    subst_vars
    simp [asBytes, encode, h, h', h'', Aeneas.Std.Array.set_val_eq, byte_at value payload payload_post,
      leBytes, ho]

open Aeneas.Std.WP Result

-- P2P-01
theorem encoded_prefix (v : U64) (out : Buffer) :
    spec (encode_into v out) (fun result =>
      result.1.val = (encode v.val).length ∧ selected result.2 result.1.val = encode v.val) := by
  apply WP.spec_mono (encode_into_spec v out)
  rintro result ⟨hlen, hbytes⟩
  refine ⟨hlen, ?_⟩
  change (asBytes result.2).take result.1.val = encode v.val
  rw [hbytes, hlen, List.take_left]

-- P2P-01
theorem selected_bytes_decode (v : Std.U64) (out : Std.Array Std.U8 9#usize) :
    spec (encode_into v out) fun result =>
      decode (selected result.2 result.1.val) = some (v.val, result.1.val) := by
  apply WP.spec_mono (encoded_prefix v out)
  rintro result ⟨hlen, hbytes⟩
  rw [hbytes, hlen]
  exact decode_encode v.val v.bv.isLt

end Bridges.Encoding
