import Extracted.consensus.BitcoinRsConsensus
import Primitives.Varint
import Bridges.Encoding

open Aeneas Aeneas.Std Aeneas.Std.WP
open bitcoin_rs_consensus.primitives.varint

namespace Bridges.Decoding

private theorem read_array_spec (n : Usize) (tag : U8) (rest : Slice U8) (available : Usize)
    (hn : n.val + 1 ≤ Usize.max) :
    spec (read_array n tag rest available) fun r =>
      match r with
      | .Err _ => rest.length < n.val
      | .Ok a => n.val ≤ rest.length ∧ a.val = rest.val.take n.val := by
  unfold read_array
  dsimp only
  split
  · rename_i h
    apply spec_bind (Usize.add_spec (x := n) (y := 1#usize) (by simpa using hn))
    intro sum _
    apply (spec_ok _).mpr
    exact (Slice.len_val rest) ▸ (UScalar.lt_equiv _ _).mp h
  · rename_i h
    have enough : n.val ≤ rest.length := by
      rw [UScalar.lt_equiv, Slice.len_val] at h
      exact Nat.le_of_not_lt h
    apply spec_bind (Array.to_slice_mut_spec (Array.repeat n 0#u8))
    rintro ⟨s, back⟩ ⟨hs, rfl⟩
    rw [Slice.index_SliceIndexRangeToUsizeSliceInst]
    apply spec_bind (core.slice.index.SliceIndexRangeToUsizeSlice.index.step_spec _ rest enough)
    rintro part ⟨hpart, hlen⟩
    have same : s.length = part.length := by
      rw [hlen]
      change s.val.length = n.val
      rw [hs, Array.repeat_val, List.length_replicate]
    apply spec_bind (core.slice.Slice.copy_from_slice.step_spec core.marker.CopyU8 s part same)
    rintro _ rfl
    apply (spec_ok _).mpr
    exact ⟨enough, (Array.from_slice_val _ _ hlen).trans (hpart.trans (List.slice_zero_j _))⟩

def byte (x : U8) : UInt8 := UInt8.ofBitVec x.bv

private theorem join_byte {w : Nat} (x : BitVec 8) (y : BitVec w) :
    (x.setWidth (w + 8) ||| (y.setWidth (w + 8) <<< 8)).toNat =
      x.toNat + 256 * y.toNat := by
  have hx : x.toNat < 2 ^ (w + 8) :=
    Nat.lt_of_lt_of_le x.isLt (Nat.pow_le_pow_right (by decide) (by omega))
  have hy : y.toNat < 2 ^ (w + 8) :=
    Nat.lt_of_lt_of_le y.isLt (Nat.pow_le_pow_right (by decide) (by omega))
  have hs : y.toNat <<< 8 < 2 ^ (w + 8) := by
    rw [Nat.shiftLeft_eq, Nat.pow_add]
    exact Nat.mul_lt_mul_of_pos_right y.isLt (by decide)
  rw [BitVec.toNat_or, BitVec.toNat_shiftLeft, BitVec.toNat_setWidth, BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt hx, Nat.mod_eq_of_lt hy, Nat.mod_eq_of_lt hs, Nat.or_comm,
      ← Nat.shiftLeft_add_eq_or_of_lt x.isLt, Nat.shiftLeft_eq, Nat.add_comm, Nat.mul_comm]

private theorem little_endian (xs : List U8) :
    (BitVec.fromLEBytes (xs.map U8.bv)).toNat = Primitives.Varint.leVal (xs.map byte) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rw [List.map_cons, BitVec.fromLEBytes, List.map_cons, Primitives.Varint.leVal]
    exact (join_byte x.bv (BitVec.fromLEBytes (xs.map U8.bv))).trans (by rw [ih]; rfl)

def SplitFirstLaw : Prop :=
  ∀ buf : Slice U8, spec (bitcoin_rs_consensus.core.slice.Slice.split_first buf) fun out =>
    match out with
    | none => buf.val = []
    | some (b, rest) => buf.val = b :: rest.val

def observe : core.result.Result (U64 × Usize) VarintError → Option (Nat × Nat)
  | .Err _ => none
  | .Ok (v, size) => some (v.val, size.val)

private theorem model_fd (xs : List UInt8) :
    Primitives.Varint.decode (0xfd :: xs) =
    if xs.length < 2 then none else
      let v := Primitives.Varint.leVal (xs.take 2)
      if v < 253 then none else some (v, 3) := by
  match xs with
  | [] | [_] => rfl
  | _ :: _ :: _ =>
    rw [ite_eq_right_of_eq_false _ _ (eq_false (by simp only [List.length_cons]; omega))]
    rfl

private theorem model_fe (xs : List UInt8) :
    Primitives.Varint.decode (0xfe :: xs) =
    if xs.length < 4 then none else
      let v := Primitives.Varint.leVal (xs.take 4)
      if v ≤ 65535 then none else some (v, 5) := by
  match xs with
  | [] | [_] | [_, _] | [_, _, _] => rfl
  | _ :: _ :: _ :: _ :: _ =>
    rw [ite_eq_right_of_eq_false _ _ (eq_false (by simp only [List.length_cons]; omega))]
    rfl

private theorem model_ff (xs : List UInt8) :
    Primitives.Varint.decode (0xff :: xs) =
    if xs.length < 8 then none else
      let v := Primitives.Varint.leVal (xs.take 8)
      if v ≤ 4294967295 then none else some (v, 9) := by
  match xs with
  | [] | [_] | [_, _] | [_, _, _] | [_, _, _, _] | [_, _, _, _, _]
  | [_, _, _, _, _, _] | [_, _, _, _, _, _, _] => simp [Primitives.Varint.decode]
  | _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ =>
    rw [ite_eq_right_of_eq_false _ _ (eq_false (by simp only [List.length_cons]; omega))]
    simp [Primitives.Varint.decode]
    rfl

open core.result.Result.Insts

private theorem bind_lift {α β : Type} {x : α} {k : α → Result β} {p : β → Prop}
    (h : spec (k x) p) : spec (Std.bind (lift x) k) p := by
  apply spec_bind (Pₘ := fun y => y = x) ((spec_ok _).mpr rfl)
  rintro _ rfl
  exact h

private theorem propagate (e : VarintError) :
    spec (CoreOpsTry_traitFromResidualResult.from_residual
      (U64 × Usize) (core.convert.FromSame VarintError) (.Err e))
      (fun r => observe r = none) := by
  apply spec_mono (CoreOpsTry_traitFromResidualResult.from_residual_Err.spec
    _ _ e e rfl)
  rintro _ rfl
  rfl

private theorem read_then {n : Usize} {tag : U8} {rest : Slice U8} {available : Usize}
    {k : core.ops.control_flow.ControlFlow (core.result.Result Never VarintError)
      (Std.Array U8 n) → Result (core.result.Result (U64 × Usize) VarintError)}
    {expected : Option (Nat × Nat)}
    (hn : n.val + 1 ≤ Usize.max)
    (short : ∀ e, spec (k (.Break (.Err e))) (fun r => observe r = none))
    (full : ∀ a, a.val = rest.val.take n.val →
      spec (k (.Continue a)) (fun r => observe r = expected)) :
    spec (Std.bind (read_array n tag rest available) fun r => Std.bind (CoreOpsTry.branch r) k)
      (fun out => observe out = if rest.length < n.val then none else expected) := by
  apply spec_bind (read_array_spec n tag rest available hn)
  intro r hr
  cases r with
  | Err e =>
    apply spec_bind (CoreOpsTry.branch_Err.spec e)
    rintro _ rfl
    rw [ite_eq_left_of_eq_true _ _ (eq_true hr)]
    exact short e
  | Ok a =>
    apply spec_bind (CoreOpsTry.branch_Ok.spec a)
    rintro _ rfl
    rw [ite_eq_right_of_eq_false _ _ (eq_false (Nat.not_lt.mpr hr.1))]
    exact full a hr.2

private theorem from16 (a : Std.Array U8 2#usize) :
    (core.convert.num.FromU64U16.from (core.num.U16.from_le_bytes a)).val =
      Primitives.Varint.leVal (a.val.map byte) := by
  rw [core.convert.num.FromU64U16.from_val_eq]
  simpa only [UScalar.val, core.num.U16.from_le_bytes, BitVec.toNat_cast] using little_endian a.val

private theorem from32 (a : Std.Array U8 4#usize) :
    (core.convert.num.FromU64U32.from (core.num.U32.from_le_bytes a)).val =
      Primitives.Varint.leVal (a.val.map byte) := by
  rw [core.convert.num.FromU64U32.from_val_eq]
  simpa only [UScalar.val, core.num.U32.from_le_bytes, BitVec.toNat_cast] using little_endian a.val

private theorem from64 (a : Std.Array U8 8#usize) :
    (core.num.U64.from_le_bytes a).val = Primitives.Varint.leVal (a.val.map byte) := by
  simpa only [UScalar.val, core.num.U64.from_le_bytes, BitVec.toNat_cast] using little_endian a.val

private theorem extended_tag (tag : U8) (large : ¬ tag ≤ 252#u8) :
    tag = 253#u8 ∨ tag = 254#u8 ∨ tag = 255#u8 := by
  have ht : tag.val < 256 := tag.hBounds
  have hlo : ¬ tag.val ≤ 252 := fun le => large ((UScalar.le_equiv _ _).mpr le)
  have : tag.val = 253 ∨ tag.val = 254 ∨ tag.val = 255 := by omega
  rcases this with ht' | ht' | ht'
  · exact .inl (UScalar.eq_of_val_eq ht')
  · exact .inr (.inl (UScalar.eq_of_val_eq ht'))
  · exact .inr (.inr (UScalar.eq_of_val_eq ht'))

theorem decode_spec (splitFirst : SplitFirstLaw) (buf : Slice U8) :
    spec (decode buf) fun out => observe out = Primitives.Varint.decode (buf.val.map byte) := by
  unfold decode
  apply spec_bind (splitFirst buf)
  rintro (_ | ⟨tag, rest⟩) h
  · change buf.val = [] at h
    rw [h]
    exact (spec_ok _).mpr rfl
  · change buf.val = tag :: rest.val at h
    rw [h, List.map_cons]
    have hz : 0#u8 ≤ tag := (UScalar.le_equiv _ _).mpr (Nat.zero_le _)
    simp only [Std.uncurry_apply_pair]
    rw [ite_eq_left_of_eq_true _ _ (eq_true hz)]
    by_cases small : tag ≤ 252#u8
    · rw [ite_eq_left_of_eq_true _ _ (eq_true small)]
      have hs : (byte tag).toNat ≤ 252 := (UScalar.le_equiv _ _).mp small
      simp only [Primitives.Varint.decode, hs, ↓reduceIte]
      apply bind_lift
      apply (spec_ok _).mpr
      exact congrArg (fun v => some (v, 1)) (core.convert.num.FromU64U8.from_val_eq tag)
    rw [ite_eq_right_of_eq_false _ _ (eq_false small)]
    rcases extended_tag tag small with rfl | rfl | rfl
    all_goals
      first
      | rw [show byte 253#u8 = 0xfd from rfl, model_fd, List.length_map]
      | rw [show byte 254#u8 = 0xfe from rfl, model_fe, List.length_map]
      | rw [show byte 255#u8 = 0xff from rfl, model_ff, List.length_map]
      refine read_then (by scalar_tac) (fun e => propagate e) ?_
      intro a ha
      apply bind_lift
      first
      | have hv := from64 a
      | apply bind_lift
        first | have hv := from16 a | have hv := from32 a
      rw [ha, List.map_take] at hv
      split <;> rename_i test <;> apply (spec_ok _).mpr
      all_goals
        simp only [UScalar.lt_equiv, UScalar.le_equiv, hv] at test
        simpa [observe, hv] using test

def written (out : Std.Array U8 9#usize) (len : Usize) : Slice U8 :=
  Slice.from (out.val.take len.val) (by
    rw [List.length_take, Std.Array.property]
    exact Nat.le_trans (Nat.min_le_right _ _) (by scalar_tac))

private theorem written_bytes (out : Std.Array U8 9#usize) (len : Usize) :
    (written out len).val.map byte = Encoding.selected out len.val := by
  have same : byte = Encoding.byte := by
    funext b
    change UInt8.ofBitVec b.bv = UInt8.ofNat (UInt8.ofBitVec b.bv).toNat
    exact UInt8.ofNat_toNat.symm
  rw [written, Slice.from_val, List.map_take, same]
  rfl

theorem roundtrip (splitFirst : SplitFirstLaw) (v : U64) (out : Std.Array U8 9#usize) :
    spec (encode_into v out) fun result =>
      spec (decode (written result.2 result.1)) fun decoded =>
        decoded = .Ok (v, result.1) := by
  apply spec_mono (Encoding.selected_bytes_decode v out)
  intro result expected
  apply spec_mono (decode_spec splitFirst _)
  intro decoded h
  rw [written_bytes, expected] at h
  cases decoded with
  | Err _ => contradiction
  | Ok p =>
    obtain ⟨value, size⟩ := p
    change some (value.val, size.val) = some (v.val, result.1.val) at h
    have hp := Option.some.inj h
    rw [UScalar.eq_of_val_eq (congrArg Prod.fst hp : value.val = v.val),
        UScalar.eq_of_val_eq (congrArg Prod.snd hp : size.val = result.1.val)]

end Bridges.Decoding
